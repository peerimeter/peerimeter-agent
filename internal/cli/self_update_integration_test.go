package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
	"github.com/peerimeter/peerimeter-agent/internal/installstate"
	"github.com/peerimeter/peerimeter-agent/internal/local"
	"github.com/peerimeter/peerimeter-agent/internal/platform"
	"github.com/peerimeter/peerimeter-agent/internal/selfupdate"
	"github.com/peerimeter/peerimeter-agent/internal/service"
)

type selfUpdateFixture struct {
	install string
	doc     string
	data    string
	lock    string
	config  string
	state   string
	runtime string
	old     map[string][]byte
	files   map[string][]byte
}

type countedCloser struct{ closed bool }

func (c *countedCloser) Close() error {
	c.closed = true
	return nil
}

func newSelfUpdateFixture(t *testing.T, serviceProfile bool) selfUpdateFixture {
	t.Helper()
	root := t.TempDir()
	f := selfUpdateFixture{
		install: filepath.Join(root, "programs"),
		doc:     filepath.Join(root, "docs"),
		data:    filepath.Join(root, "data"),
		lock:    filepath.Join(root, "locks"),
		config:  filepath.Join(root, "configuration"),
		state:   filepath.Join(root, "state"),
		runtime: filepath.Join(root, "runtime"),
		old:     make(map[string][]byte),
		files:   make(map[string][]byte),
	}
	for _, dir := range []string{f.install, f.doc, f.data, f.lock, f.config, f.state, f.runtime} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	canonicalize := func(path string) string {
		canonical, err := installstate.Canonical(path)
		if err != nil {
			t.Fatal(err)
		}
		return canonical
	}
	f.install = canonicalize(f.install)
	f.doc = canonicalize(f.doc)
	f.data = canonicalize(f.data)
	f.lock = canonicalize(f.lock)
	f.config = canonicalize(f.config)
	f.state = canonicalize(f.state)
	f.runtime = canonicalize(f.runtime)
	for _, name := range installstate.ProgramNames() {
		contents := []byte("old " + name)
		dir := f.install
		if name == "peerimeter-agent.NOTICES.txt" {
			dir = f.doc
		}
		if err := os.WriteFile(filepath.Join(dir, name), contents, 0700); err != nil {
			t.Fatal(err)
		}
		f.old[name] = contents
		f.files[name] = []byte("new " + name)
	}
	// The Windows runtime dependency is intentionally unchanged by agent updates.
	if runtime.GOOS == "windows" {
		f.files["wireguard.dll"] = append([]byte(nil), f.old["wireguard.dll"]...)
		f.files["wintun.dll"] = append([]byte(nil), f.old["wintun.dll"]...)
	}
	if err := installstate.RegisterWithDirectories(f.install, f.doc, f.data, f.lock, false); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.config, "private.key"), []byte("profile secret"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.state, "state.json"), []byte(`{"keep":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	profile := installstate.Profile{ConfigDir: f.config, StateDir: f.state, RuntimeDir: f.runtime, Service: serviceProfile}
	if err := installstate.RegisterProfile(f.install, profile); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f selfUpdateFixture) deps(tag string, manage updateServiceManager, wait updateServiceWaiter) selfUpdateDeps {
	return selfUpdateDeps{
		latest: func(context.Context) (string, error) { return tag, nil },
		fetch: func(_ context.Context, _ *http.Client, goos, goarch string) (string, map[string][]byte, error) {
			if goos != "linux" || goarch != runtime.GOARCH {
				return "", nil, fmt.Errorf("unexpected target %s/%s", goos, goarch)
			}
			files := make(map[string][]byte, len(f.files))
			for name, data := range f.files {
				files[name] = append([]byte(nil), data...)
			}
			return tag, files, nil
		},
		verify: func(_ context.Context, path, version string) error {
			if filepath.Base(path) != "peerimeter-agent" || version != tag {
				return fmt.Errorf("unexpected verification target %s at %s", path, version)
			}
			return nil
		},
		manage: manage,
		wait:   wait,
		yes:    true,
	}
}

func TestSelfUpdateIntegrationUpdatesOwnedFilesAndPreservesProfileData(t *testing.T) {
	f := newSelfUpdateFixture(t, false)
	var output bytes.Buffer
	var progress bytes.Buffer
	deps := f.deps("v1.2.0", nil, nil)
	deps.progress = newSelfUpdateProgress(&progress)
	confirmCalls := 0
	deps.confirm = func(string, string) (bool, error) {
		confirmCalls++
		return false, nil
	}
	err := selfUpdateAt(selfUpdateOptions{ctx: context.Background(), out: &output, jsonOutput: true, installDir: f.install, currentVersion: "v1.0.0", goos: "linux", goarch: runtime.GOARCH, deps: deps})
	if err != nil {
		t.Fatal(err)
	}
	if confirmCalls != 0 {
		t.Fatal("--yes update requested confirmation")
	}
	var result selfUpdateResult
	if err := json.Unmarshal(output.Bytes(), &result); err != nil {
		t.Fatalf("decode update result %q: %v", output.String(), err)
	}
	if result.State != "updated" || result.PreviousVersion != "v1.0.0" || result.UpdatedVersion != "v1.2.0" || len(result.Files) != len(f.files) {
		t.Fatalf("unexpected result: %+v", result)
	}
	for _, stage := range []string{"Checking the latest stable release", "Downloading and verifying v1.2.0", "Replacing inventoried program files", "Verifying the updated agent binary"} {
		if !strings.Contains(progress.String(), stage) {
			t.Errorf("progress omitted stage %q: %s", stage, progress.String())
		}
	}
	if strings.Contains(output.String(), "Downloading") || strings.Contains(output.String(), "Replacing") {
		t.Fatalf("progress polluted JSON stdout: %s", output.String())
	}
	for name, want := range f.files {
		dir := f.install
		if name == "peerimeter-agent.NOTICES.txt" {
			dir = f.doc
		}
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("program file %s = %q, %v; want %q", name, got, err, want)
		}
	}
	for path, want := range map[string]string{
		filepath.Join(f.config, "private.key"): "profile secret",
		filepath.Join(f.state, "state.json"):   `{"keep":true}`,
	} {
		got, err := os.ReadFile(path)
		if err != nil || string(got) != want {
			t.Fatalf("profile data %s = %q, %v; want %q", path, got, err, want)
		}
	}
	inv, err := installstate.Load(f.install)
	if err != nil {
		t.Fatal(err)
	}
	if inv.DataDir != f.data || inv.DocDir != f.doc || inv.LockDir != f.lock || len(inv.Profiles) != 1 || inv.Profiles[0].ConfigDir != f.config || inv.Profiles[0].StateDir != f.state || inv.Profiles[0].RuntimeDir != f.runtime {
		t.Fatalf("update changed inventory paths: %+v", inv)
	}
	if _, err := os.Stat(filepath.Join(f.lock, selfupdate.JournalFilename)); !os.IsNotExist(err) {
		t.Fatalf("committed update journal remains: %v", err)
	}
}

func TestSelfUpdateIntegrationUsesExactVersionAndPinnedDigest(t *testing.T) {
	f := newSelfUpdateFixture(t, false)
	var output bytes.Buffer
	deps := f.deps("v1.2.0", nil, nil)
	deps.fetch = func(context.Context, *http.Client, string, string) (string, map[string][]byte, error) {
		t.Fatal("latest-release fetcher was used for an explicit version")
		return "", nil, nil
	}
	expectedDigest := "sha256:" + strings.Repeat("a", 64)
	deps.fetchVersion = func(_ context.Context, _ *http.Client, goos, goarch, tag, digest string) (string, map[string][]byte, error) {
		if goos != "linux" || goarch != runtime.GOARCH || tag != "v1.2.0" || digest != expectedDigest {
			t.Fatalf("unexpected exact release request: %s/%s %s %s", goos, goarch, tag, digest)
		}
		return f.deps(tag, nil, nil).fetch(context.Background(), nil, goos, goarch)
	}
	deps.progress = newSelfUpdateProgress(io.Discard)
	if err := selfUpdateAt(selfUpdateOptions{
		ctx: context.Background(), out: &output, jsonOutput: true, installDir: f.install,
		currentVersion: "dev", targetVersion: "v1.2.0", expectedDigest: expectedDigest,
		goos: "linux", goarch: runtime.GOARCH, deps: deps,
	}); err != nil {
		t.Fatal(err)
	}
	var result selfUpdateResult
	if err := json.Unmarshal(output.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.State != "updated" || result.UpdatedVersion != "v1.2.0" {
		t.Fatalf("unexpected exact-version result: %+v", result)
	}
}

func TestSelfUpdateRejectsDigestWithoutVersion(t *testing.T) {
	err := selfUpdateAt(selfUpdateOptions{expectedDigest: "sha256:" + strings.Repeat("a", 64)})
	if err == nil || err.Error() != "--sha256 requires --version" {
		t.Fatalf("selfUpdateAt() error = %v, want --sha256 requires --version", err)
	}
}

func TestSelfUpdateDeclinedBeforeFetchingPackage(t *testing.T) {
	f := newSelfUpdateFixture(t, false)
	deps := f.deps("v1.2.0", nil, nil)
	deps.yes = false
	fetches := 0
	fetch := deps.fetch
	deps.fetch = func(ctx context.Context, client *http.Client, goos, goarch string) (string, map[string][]byte, error) {
		fetches++
		return fetch(ctx, client, goos, goarch)
	}
	var output bytes.Buffer
	deps.confirm = func(current, latest string) (bool, error) {
		if current != "v1.0.0" || latest != "v1.2.0" {
			t.Fatalf("confirmation versions = %s → %s", current, latest)
		}
		return false, nil
	}
	err := selfUpdateAt(selfUpdateOptions{ctx: context.Background(), out: &output, jsonOutput: false, installDir: f.install, currentVersion: "v1.0.0", goos: "linux", goarch: runtime.GOARCH, deps: deps})
	if err != nil {
		t.Fatal(err)
	}
	if fetches != 0 {
		t.Fatalf("declined update fetched package %d times", fetches)
	}
	if !strings.Contains(output.String(), "Current version: v1.0.0") || !strings.Contains(output.String(), "Latest version: v1.2.0") {
		t.Fatalf("update output omitted compared versions: %s", output.String())
	}
	if !strings.Contains(output.String(), "Update cancelled.") {
		t.Fatalf("declined update was not reported: %s", output.String())
	}
}

func TestSelfUpdateAcceptedAfterConfirmation(t *testing.T) {
	f := newSelfUpdateFixture(t, false)
	deps := f.deps("v1.2.0", nil, nil)
	deps.yes = false
	confirmed := false
	deps.confirm = func(current, latest string) (bool, error) {
		confirmed = true
		if current != "v1.0.0" || latest != "v1.2.0" {
			t.Fatalf("confirmation versions = %s → %s", current, latest)
		}
		return true, nil
	}
	var output bytes.Buffer
	if err := selfUpdateAt(selfUpdateOptions{ctx: context.Background(), out: &output, jsonOutput: false, installDir: f.install, currentVersion: "v1.0.0", goos: "linux", goarch: runtime.GOARCH, deps: deps}); err != nil {
		t.Fatal(err)
	}
	if !confirmed || !strings.Contains(output.String(), "Current version: v1.0.0") || !strings.Contains(output.String(), "Latest version: v1.2.0") || !strings.Contains(output.String(), "Updated Peerimeter Agent v1.0.0 → v1.2.0.") {
		t.Fatalf("confirmed update did not show versions and complete: confirmed=%t output=%s", confirmed, output.String())
	}
}

func TestConfirmSelfUpdateAcceptsOnlyExplicitYes(t *testing.T) {
	for _, test := range []struct {
		answer string
		want   bool
	}{
		{answer: "y\n", want: true},
		{answer: "YES\n", want: true},
		{answer: "n\n"},
		{answer: "\n"},
		{answer: ""},
	} {
		var prompt bytes.Buffer
		got, err := confirmSelfUpdate(strings.NewReader(test.answer), &prompt, "v1.0.0", "v1.2.0")
		if err != nil || got != test.want {
			t.Fatalf("confirm %q = %t, %v; want %t", test.answer, got, err, test.want)
		}
		if !strings.Contains(prompt.String(), "v1.0.0 to v1.2.0") {
			t.Fatalf("confirmation prompt omitted versions: %s", prompt.String())
		}
	}
}

func TestSelfUpdateIntegrationServiceReadinessFailureRollsBack(t *testing.T) {
	f := newSelfUpdateFixture(t, true)
	var actions []string
	manage := func(action string, cfg service.Config) error {
		if cfg.ConfigDirectory != f.config || cfg.StateDirectory != f.state || cfg.RuntimeDirectory != f.runtime {
			t.Fatalf("service action received wrong profile paths: %+v", cfg)
		}
		actions = append(actions, action)
		return nil
	}
	waits := 0
	wait := func(context.Context, string) error {
		waits++
		if waits == 1 {
			return errors.New("updated service did not answer status")
		}
		return nil
	}
	var output bytes.Buffer
	err := selfUpdateAt(selfUpdateOptions{ctx: context.Background(), out: &output, jsonOutput: false, installDir: f.install, currentVersion: "v1.0.0", goos: "linux", goarch: runtime.GOARCH, deps: f.deps("v1.2.0", manage, wait)})
	if err == nil || !bytes.Contains([]byte(err.Error()), []byte("previous program files were restored")) {
		t.Fatalf("expected successful rollback error, got %v", err)
	}
	if want := []string{"stop", "start", "stop", "start"}; !reflect.DeepEqual(actions, want) {
		t.Fatalf("service actions = %v; want %v", actions, want)
	}
	for name, want := range f.old {
		dir := f.install
		if name == "peerimeter-agent.NOTICES.txt" {
			dir = f.doc
		}
		got, readErr := os.ReadFile(filepath.Join(dir, name))
		if readErr != nil || !bytes.Equal(got, want) {
			t.Fatalf("rollback did not restore %s: %q, %v", name, got, readErr)
		}
	}
	inv, err := installstate.Load(f.install)
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range inv.Files {
		got, hashErr := installstate.Hash(installstate.ResourcePath(inv, file))
		if hashErr != nil || got != file.SHA256 {
			t.Fatalf("inventory hash for %s was not restored: %s, %v", file.Name, got, hashErr)
		}
	}
}

func TestSelfUpdateIntegrationRefusesProfileChangesDuringReleaseFetch(t *testing.T) {
	f := newSelfUpdateFixture(t, true)
	var actions []string
	manage := func(action string, _ service.Config) error {
		actions = append(actions, action)
		return nil
	}
	deps := f.deps("v1.2.0", manage, func(context.Context, string) error { return nil })
	fetch := deps.fetch
	deps.fetch = func(ctx context.Context, client *http.Client, goos, goarch string) (string, map[string][]byte, error) {
		root := t.TempDir()
		profile := installstate.Profile{
			ConfigDir:  filepath.Join(root, "configuration"),
			StateDir:   filepath.Join(root, "state"),
			RuntimeDir: filepath.Join(root, "runtime"),
			Service:    true,
		}
		for _, dir := range []string{profile.ConfigDir, profile.StateDir, profile.RuntimeDir} {
			if err := os.MkdirAll(dir, 0700); err != nil {
				return "", nil, err
			}
		}
		if err := installstate.RegisterProfile(f.install, profile); err != nil {
			return "", nil, err
		}
		return fetch(ctx, client, goos, goarch)
	}
	var output bytes.Buffer
	err := selfUpdateAt(selfUpdateOptions{ctx: context.Background(), out: &output, jsonOutput: false, installDir: f.install, currentVersion: "v1.0.0", goos: "linux", goarch: runtime.GOARCH, deps: deps})
	if err == nil || !strings.Contains(err.Error(), "changed while the release was being fetched") {
		t.Fatalf("expected changed profile set to abort update, got %v", err)
	}
	if !reflect.DeepEqual(actions, []string{"stop", "start"}) {
		t.Fatalf("service actions after profile change: %v", actions)
	}
	assertSelfUpdateFiles(t, f, f.old)
}

func TestSelfUpdateIntegrationRefusesProfileStartingDuringReleaseFetch(t *testing.T) {
	f := newSelfUpdateFixture(t, false)
	deps := f.deps("v1.2.0", nil, nil)
	fetchCalled := false
	deps.fetch = func(_ context.Context, _ *http.Client, _, _ string) (string, map[string][]byte, error) {
		fetchCalled = true
		// staticCommand holds the persistent state guard while the backend starts,
		// before it owns the runtime guard. Simulate that startup window.
		guard, err := local.Acquire(f.state)
		if err != nil {
			return "", nil, err
		}
		t.Cleanup(func() { _ = guard.Close() })
		return "v1.2.0", f.files, nil
	}
	var output bytes.Buffer
	err := selfUpdateAt(selfUpdateOptions{ctx: context.Background(), out: &output, jsonOutput: true, installDir: f.install, currentVersion: "v1.0.0", goos: "linux", goarch: runtime.GOARCH, deps: deps})
	if err == nil || !strings.Contains(err.Error(), "agent process started while the release was being fetched") || !errors.Is(err, local.ErrBusy) {
		t.Fatalf("expected update to refuse a starting profile (fetch called: %v), got %v", fetchCalled, err)
	}
	if !strings.Contains(err.Error(), "another agent already owns this state directory") {
		t.Fatalf("expected the underlying lock error to be retained, got %v", err)
	}
	if trace, ok := diagnostic.StackTrace(err); !ok || !strings.Contains(trace, "selfUpdateAt") {
		t.Fatalf("expected self-update error stack trace, got %q", trace)
	}
	assertSelfUpdateFiles(t, f, f.old)
}

func TestSelfUpdateProfileLockErrorDistinguishesPermissionErrors(t *testing.T) {
	permissionErr := errors.New("permission denied")
	err := selfUpdateProfileLockError(permissionErr)
	if !strings.Contains(err.Error(), "cannot verify whether an agent profile is stopped") || !errors.Is(err, permissionErr) {
		t.Fatalf("profile permission error was reported as a process conflict or lost its cause: %v", err)
	}
	if strings.Contains(err.Error(), "agent process started") {
		t.Fatalf("permission error was misreported as an agent process conflict: %v", err)
	}

	busyErr := selfUpdateProfileLockError(local.ErrBusy)
	if !strings.Contains(busyErr.Error(), "agent process started while the release was being fetched") || !errors.Is(busyErr, local.ErrBusy) {
		t.Fatalf("busy profile lock did not retain conflict details: %v", busyErr)
	}
}

func TestWindowsUpdateHelperRetainsOriginalServiceProfileForCleanup(t *testing.T) {
	original := installstate.Profile{ID: "original-service", Service: true, StateDir: "old-state", RuntimeDir: "old-runtime"}
	added := installstate.Profile{ID: "new-service", Service: true, StateDir: "new-state", RuntimeDir: "new-runtime"}
	profile, multiple := serviceProfileForHelper([]installstate.Profile{original, added}, []installstate.Profile{original}, true)
	if profile == nil || profile.ID != original.ID || profile.StateDir != original.StateDir || !multiple {
		t.Fatalf("helper cleanup profile = %#v, want original stopped service %#v", profile, original)
	}
	profile, multiple = serviceProfileForHelper([]installstate.Profile{added}, nil, false)
	if profile == nil || profile.ID != added.ID || multiple {
		t.Fatalf("helper fallback profile = %#v, multiple = %v", profile, multiple)
	}
	profile, multiple = serviceProfileForHelper([]installstate.Profile{added}, []installstate.Profile{{ID: "foreground"}}, true)
	if profile != nil || multiple {
		t.Fatalf("helper selected a service that was not stopped before update: %#v, multiple = %v", profile, multiple)
	}
}

func TestSelfUpdateIntegrationDoesNotRollbackUntilUpdatedServiceStops(t *testing.T) {
	f := newSelfUpdateFixture(t, true)
	var actions []string
	stopCalls := 0
	manage := func(action string, _ service.Config) error {
		actions = append(actions, action)
		if action == "stop" {
			stopCalls++
			if stopCalls == 2 {
				return errors.New("service manager refused to stop updated service")
			}
		}
		return nil
	}
	wait := func(context.Context, string) error { return errors.New("updated service did not answer status") }
	var output bytes.Buffer
	err := selfUpdateAt(selfUpdateOptions{ctx: context.Background(), out: &output, jsonOutput: false, installDir: f.install, currentVersion: "v1.0.0", goos: "linux", goarch: runtime.GOARCH, deps: f.deps("v1.2.0", manage, wait)})
	if err == nil || !strings.Contains(err.Error(), "rollback is pending a later update recovery") {
		t.Fatalf("expected rollback to remain pending while service is running, got %v", err)
	}
	if !reflect.DeepEqual(actions, []string{"stop", "start", "stop"}) {
		t.Fatalf("service actions while stop failed: %v", actions)
	}
	assertSelfUpdateFiles(t, f, f.files)
	inv, err := installstate.Load(f.install)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(inv.LockDir, selfupdate.JournalFilename)); err != nil {
		t.Fatalf("rollback journal was removed while the updated service could still be running: %v", err)
	}
}

func TestSelfUpdateIntegrationStopsPartiallyStartedServiceBeforeRollback(t *testing.T) {
	f := newSelfUpdateFixture(t, true)
	var actions []string
	startCalls := 0
	manage := func(action string, _ service.Config) error {
		actions = append(actions, action)
		if action == "start" {
			startCalls++
			if startCalls == 1 {
				return errors.New("service start returned an error after launching")
			}
		}
		return nil
	}
	wait := func(context.Context, string) error { return nil }
	var output bytes.Buffer
	err := selfUpdateAt(selfUpdateOptions{ctx: context.Background(), out: &output, jsonOutput: false, installDir: f.install, currentVersion: "v1.0.0", goos: "linux", goarch: runtime.GOARCH, deps: f.deps("v1.2.0", manage, wait)})
	if err == nil || !strings.Contains(err.Error(), "previous program files were restored") {
		t.Fatalf("expected rollback after stopping partially started service, got %v", err)
	}
	if want := []string{"stop", "start", "stop", "start"}; !reflect.DeepEqual(actions, want) {
		t.Fatalf("service actions = %v; want %v", actions, want)
	}
	assertSelfUpdateFiles(t, f, f.old)
}

func TestSelfUpdateIntegrationKeepsJournalWhenPartiallyStartedServiceWillNotStop(t *testing.T) {
	f := newSelfUpdateFixture(t, true)
	stopCalls := 0
	manage := func(action string, _ service.Config) error {
		if action == "start" {
			return errors.New("service start returned after launching")
		}
		stopCalls++
		if stopCalls == 2 {
			return errors.New("service manager could not stop partially started service")
		}
		return nil
	}
	var output bytes.Buffer
	err := selfUpdateAt(selfUpdateOptions{ctx: context.Background(), out: &output, jsonOutput: false, installDir: f.install, currentVersion: "v1.0.0", goos: "linux", goarch: runtime.GOARCH, deps: f.deps("v1.2.0", manage, func(context.Context, string) error { return nil })})
	if err == nil || !strings.Contains(err.Error(), "rollback is pending a later update recovery") {
		t.Fatalf("expected rollback to remain pending after stop failure, got %v", err)
	}
	assertSelfUpdateFiles(t, f, f.files)
	inv, err := installstate.Load(f.install)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(inv.LockDir, selfupdate.JournalFilename)); err != nil {
		t.Fatalf("rollback journal was not retained: %v", err)
	}
}

func TestSelfUpdateIntegrationLeavesJournalWhenNewProfileStartsBeforeRollback(t *testing.T) {
	f := newSelfUpdateFixture(t, true)
	newState := filepath.Join(t.TempDir(), "new state")
	newRuntime := filepath.Join(t.TempDir(), "new runtime")
	if err := os.Mkdir(newState, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(newRuntime, 0700); err != nil {
		t.Fatal(err)
	}
	var stateGuard *local.Guard
	defer func() {
		if stateGuard != nil {
			_ = stateGuard.Close()
		}
	}()
	manage := func(string, service.Config) error { return nil }
	wait := func(context.Context, string) error {
		if stateGuard != nil {
			return nil
		}
		profile := installstate.Profile{StateDir: newState, RuntimeDir: newRuntime}
		if err := installstate.RegisterProfile(f.install, profile); err != nil {
			return err
		}
		var err error
		stateGuard, err = local.Acquire(newState)
		if err != nil {
			return err
		}
		return errors.New("updated service readiness failed")
	}
	var output bytes.Buffer
	err := selfUpdateAt(selfUpdateOptions{ctx: context.Background(), out: &output, jsonOutput: false, installDir: f.install, currentVersion: "v1.0.0", goos: "linux", goarch: runtime.GOARCH, deps: f.deps("v1.2.0", manage, wait)})
	if err == nil || !strings.Contains(err.Error(), "automatic rollback is pending because an agent profile may still be running") {
		t.Fatalf("expected rollback to remain pending for active profile, got %v", err)
	}
	assertSelfUpdateFiles(t, f, f.files)
	inv, err := installstate.Load(f.install)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(inv.LockDir, selfupdate.JournalFilename)); err != nil {
		t.Fatalf("rollback journal was not retained: %v", err)
	}
}

func TestSelfUpdateIntegrationRestartsManagedServiceAfterReplacement(t *testing.T) {
	f := newSelfUpdateFixture(t, true)
	var actions []string
	manage := func(action string, _ service.Config) error {
		actions = append(actions, action)
		return nil
	}
	var waitedFor []string
	wait := func(_ context.Context, runtimeDir string) error {
		waitedFor = append(waitedFor, runtimeDir)
		inv, err := installstate.Load(f.install)
		if err != nil {
			return err
		}
		concurrent, err := selfupdate.LockUpdate(inv)
		if err == nil {
			_ = concurrent.Close()
			return errors.New("another update acquired ownership before readiness verification completed")
		}
		return nil
	}
	var output bytes.Buffer
	err := selfUpdateAt(selfUpdateOptions{ctx: context.Background(), out: &output, jsonOutput: true, installDir: f.install, currentVersion: "v1.0.0", goos: "linux", goarch: runtime.GOARCH, deps: f.deps("v1.2.0", manage, wait)})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(actions, []string{"stop", "start"}) || !reflect.DeepEqual(waitedFor, []string{f.runtime}) {
		t.Fatalf("managed service lifecycle: actions=%v waits=%v", actions, waitedFor)
	}
	inv, err := installstate.Load(f.install)
	if err != nil {
		t.Fatal(err)
	}
	updateLock, err := selfupdate.LockUpdate(inv)
	if err != nil {
		t.Fatalf("update ownership lock was not released after commit: %v", err)
	}
	if err := updateLock.Close(); err != nil {
		t.Fatal(err)
	}
	var result selfUpdateResult
	if err := json.Unmarshal(output.Bytes(), &result); err != nil || result.State != "updated" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}

func TestSelfUpdateWaitsForStoppedServiceToReleaseProfileLock(t *testing.T) {
	f := newSelfUpdateFixture(t, true)
	var actions []string
	var releaseResult chan error
	manage := func(action string, _ service.Config) error {
		actions = append(actions, action)
		if action == "stop" {
			guard, err := local.Acquire(f.runtime)
			if err != nil {
				return err
			}
			releaseResult = make(chan error, 1)
			go func() {
				time.Sleep(200 * time.Millisecond)
				releaseResult <- guard.Close()
			}()
		}
		return nil
	}
	deps := f.deps("v1.2.0", manage, func(context.Context, string) error { return nil })
	var output bytes.Buffer
	if err := selfUpdateAt(selfUpdateOptions{ctx: context.Background(), out: &output, jsonOutput: true, installDir: f.install, currentVersion: "v1.0.0", goos: "linux", goarch: runtime.GOARCH, deps: deps}); err != nil {
		t.Fatalf("self-update failed while stopped service released its lock: %v", err)
	}
	if err := <-releaseResult; err != nil {
		t.Fatalf("release stopped service lock: %v", err)
	}
	if !reflect.DeepEqual(actions, []string{"stop", "start"}) {
		t.Fatalf("managed service lifecycle = %v", actions)
	}
}

func TestSelfUpdateIntegrationRestoresFilesWhenNewBinaryCannotStart(t *testing.T) {
	f := newSelfUpdateFixture(t, false)
	deps := f.deps("v1.2.0", nil, nil)
	deps.verify = func(context.Context, string, string) error {
		return errors.New("new binary failed to start")
	}
	var output bytes.Buffer
	err := selfUpdateAt(selfUpdateOptions{ctx: context.Background(), out: &output, jsonOutput: false, installDir: f.install, currentVersion: "v1.0.0", goos: "linux", goarch: runtime.GOARCH, deps: deps})
	if err == nil || !bytes.Contains([]byte(err.Error()), []byte("previous program files were restored")) {
		t.Fatalf("expected binary-start failure and rollback, got %v", err)
	}
	assertSelfUpdateFiles(t, f, f.old)
	inv, err := installstate.Load(f.install)
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range inv.Files {
		got, hashErr := installstate.Hash(installstate.ResourcePath(inv, file))
		if hashErr != nil || got != file.SHA256 {
			t.Fatalf("inventory hash for %s was not restored: %s, %v", file.Name, got, hashErr)
		}
	}
}

func TestSelfUpdateIntegrationDoesNotFetchWhenCurrentAndRefusesTampering(t *testing.T) {
	t.Run("already current", func(t *testing.T) {
		f := newSelfUpdateFixture(t, false)
		var output bytes.Buffer
		deps := f.deps("v1.2.0", nil, nil)
		deps.yes = false
		deps.confirm = func(string, string) (bool, error) {
			t.Fatal("confirmation requested when already current")
			return false, nil
		}
		err := selfUpdateAt(selfUpdateOptions{ctx: context.Background(), out: &output, jsonOutput: true, installDir: f.install, currentVersion: "v1.2.0", goos: "linux", goarch: runtime.GOARCH, deps: deps})
		if err != nil {
			t.Fatal(err)
		}
		var result selfUpdateResult
		if err := json.Unmarshal(output.Bytes(), &result); err != nil || result.State != "up_to_date" || result.PreviousVersion != "v1.2.0" || result.UpdatedVersion != "v1.2.0" {
			t.Fatalf("result=%+v err=%v", result, err)
		}
		assertSelfUpdateFiles(t, f, f.old)
	})
	t.Run("modified installed executable", func(t *testing.T) {
		f := newSelfUpdateFixture(t, false)
		path := filepath.Join(f.install, installstate.ProgramNames()[0])
		if err := os.WriteFile(path, []byte("operator-modified"), 0700); err != nil {
			t.Fatal(err)
		}
		deps := f.deps("v1.2.0", nil, nil)
		deps.fetch = func(context.Context, *http.Client, string, string) (string, map[string][]byte, error) {
			t.Fatal("release was fetched for a modified installation")
			return "", nil, nil
		}
		var output bytes.Buffer
		err := selfUpdateAt(selfUpdateOptions{ctx: context.Background(), out: &output, jsonOutput: true, installDir: f.install, currentVersion: "v1.0.0", goos: "linux", goarch: runtime.GOARCH, deps: deps})
		if err == nil || !bytes.Contains([]byte(err.Error()), []byte("was modified")) {
			t.Fatalf("expected modified-file refusal, got %v", err)
		}
	})
}

func TestSelfUpdateIntegrationRecoversInterruptedTransactionBeforeFetching(t *testing.T) {
	f := newSelfUpdateFixture(t, false)
	inv, err := installstate.Load(f.install)
	if err != nil {
		t.Fatal(err)
	}
	updateLock, err := selfupdate.LockUpdate(inv)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := installstate.Lock(f.install)
	if err != nil {
		_ = updateLock.Close()
		t.Fatal(err)
	}
	if _, _, _, err := selfupdate.Apply(inv, f.files); err != nil {
		_ = lock.Close()
		_ = updateLock.Close()
		t.Fatal(err)
	}
	if err := lock.Close(); err != nil {
		_ = updateLock.Close()
		t.Fatal(err)
	}
	if err := updateLock.Close(); err != nil {
		t.Fatal(err)
	}
	deps := f.deps("v1.2.0", nil, nil)
	deps.fetch = func(context.Context, *http.Client, string, string) (string, map[string][]byte, error) {
		t.Fatal("release fetched before interrupted transaction recovery")
		return "", nil, nil
	}
	var output bytes.Buffer
	if err := selfUpdateAt(selfUpdateOptions{ctx: context.Background(), out: &output, jsonOutput: true, installDir: f.install, currentVersion: "v1.0.0", goos: "linux", goarch: runtime.GOARCH, deps: deps}); err != nil {
		t.Fatal(err)
	}
	var result selfUpdateResult
	if err := json.Unmarshal(output.Bytes(), &result); err != nil || result.State != "recovered" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	assertSelfUpdateFiles(t, f, f.old)
}

func TestSelfUpdateIntegrationLeavesRecoveryPendingWhileProfileIsActive(t *testing.T) {
	f := newSelfUpdateFixture(t, false)
	inv, err := installstate.Load(f.install)
	if err != nil {
		t.Fatal(err)
	}
	updateLock, err := selfupdate.LockUpdate(inv)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := installstate.Lock(f.install)
	if err != nil {
		_ = updateLock.Close()
		t.Fatal(err)
	}
	if _, _, _, err := selfupdate.Apply(inv, f.files); err != nil {
		_ = lock.Close()
		_ = updateLock.Close()
		t.Fatal(err)
	}
	if err := lock.Close(); err != nil {
		_ = updateLock.Close()
		t.Fatal(err)
	}
	if err := updateLock.Close(); err != nil {
		t.Fatal(err)
	}
	active, err := local.Acquire(f.state)
	if err != nil {
		t.Fatal(err)
	}
	defer active.Close()
	deps := f.deps("v1.2.0", nil, nil)
	deps.fetch = func(context.Context, *http.Client, string, string) (string, map[string][]byte, error) {
		t.Fatal("release fetched while an agent profile was active during recovery")
		return "", nil, nil
	}
	var output bytes.Buffer
	err = selfUpdateAt(selfUpdateOptions{ctx: context.Background(), out: &output, jsonOutput: true, installDir: f.install, currentVersion: "v1.0.0", goos: "linux", goarch: runtime.GOARCH, deps: deps})
	if err == nil || !strings.Contains(err.Error(), "agent profile is active") {
		t.Fatalf("expected recovery to remain pending while the profile is active, got %v", err)
	}
	for name, want := range f.files {
		path := filepath.Join(f.install, name)
		if name == "peerimeter-agent.NOTICES.txt" {
			path = filepath.Join(f.doc, name)
		}
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("active profile recovery unexpectedly changed %s: got %q err=%v", name, got, err)
		}
	}
}

func TestRecoveryAbortRestartsManagedServiceAfterReleasingInstallLock(t *testing.T) {
	cause := errors.New("profile became active during recovery")
	profile := &installstate.Profile{RuntimeDir: "service-runtime", Service: true}
	lock := &countedCloser{}
	started, waited := 0, 0
	err := restartServiceAfterRecoveryAbort(recoveryAbortOptions{ctx: context.Background(), profile: profile, lock: lock, cause: cause,
		start: func(got installstate.Profile) error {
			started++
			if got.RuntimeDir != profile.RuntimeDir {
				t.Fatalf("service restarted with wrong profile: %+v", got)
			}
			if !lock.closed {
				t.Fatal("service was restarted before releasing the installation lock")
			}
			return nil
		},
		wait: func(_ context.Context, runtimeDir string) error {
			waited++
			if runtimeDir != profile.RuntimeDir {
				t.Fatalf("waited for wrong service runtime %q", runtimeDir)
			}
			return nil
		}})
	if !errors.Is(err, cause) || !lock.closed || started != 1 || waited != 1 {
		t.Fatalf("recovery abort cleanup incomplete: err=%v closed=%v starts=%d waits=%d", err, lock.closed, started, waited)
	}
}

func TestWindowsUpdateHelperWaitsUntilUpdateOwnershipIsAvailable(t *testing.T) {
	f := newSelfUpdateFixture(t, false)
	inv, err := installstate.Load(f.install)
	if err != nil {
		t.Fatal(err)
	}
	holder, err := selfupdate.LockUpdate(inv)
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		lock io.Closer
		err  error
	}
	acquired := make(chan result, 1)
	go func() {
		lock, err := acquireWindowsUpdateLock(context.Background(), inv, 0)
		acquired <- result{lock: lock, err: err}
	}()
	select {
	case got := <-acquired:
		if got.lock != nil {
			_ = got.lock.Close()
		}
		t.Fatalf("helper stopped waiting while update ownership was held: %v", got.err)
	case <-time.After(350 * time.Millisecond):
	}
	if err := holder.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-acquired:
		if got.err != nil {
			t.Fatal(got.err)
		}
		if got.lock == nil {
			t.Fatal("helper acquired no update lock")
		}
		if err := got.lock.Close(); err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("helper did not acquire update ownership after it became available")
	}
}

func TestSelfUpdateStopsManagedServiceBeforeCheckingSharedRuntimeProfile(t *testing.T) {
	f := newSelfUpdateFixture(t, true)
	nonServiceState := filepath.Join(t.TempDir(), "non-service-state")
	if err := os.MkdirAll(nonServiceState, 0700); err != nil {
		t.Fatal(err)
	}
	if err := installstate.RegisterProfile(f.install, installstate.Profile{
		StateDir:   nonServiceState,
		RuntimeDir: f.runtime,
		Service:    false,
	}); err != nil {
		t.Fatal(err)
	}

	serviceRuntimeLock, err := local.Acquire(f.runtime)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if serviceRuntimeLock != nil {
			_ = serviceRuntimeLock.Close()
		}
	})

	var actions []string
	manage := func(action string, _ service.Config) error {
		actions = append(actions, action)
		if action == "stop" && serviceRuntimeLock != nil {
			err := serviceRuntimeLock.Close()
			serviceRuntimeLock = nil
			return err
		}
		return nil
	}
	deps := f.deps("v1.2.0", manage, func(context.Context, string) error { return nil })
	var output bytes.Buffer
	if err := selfUpdateAt(selfUpdateOptions{
		ctx:            context.Background(),
		out:            &output,
		jsonOutput:     true,
		installDir:     f.install,
		currentVersion: "v1.0.0",
		goos:           "linux",
		goarch:         runtime.GOARCH,
		deps:           deps,
	}); err != nil {
		t.Fatalf("selfUpdateAt() failed with shared runtime lock held by running service: %v", err)
	}
	if !reflect.DeepEqual(actions, []string{"stop", "start"}) {
		t.Fatalf("service actions = %v, want [stop start]", actions)
	}
	assertSelfUpdateFiles(t, f, f.files)
}

func TestWaitForServiceDetectsNetworkSubdirRuntime(t *testing.T) {
	baseRuntime, err := os.MkdirTemp("", "pma-wait-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(baseRuntime) })
	networkRuntime := filepath.Join(baseRuntime, "networks", "net-1")
	if err := os.MkdirAll(networkRuntime, 0700); err != nil {
		t.Fatal(err)
	}
	closeServer, err := local.Serve(context.Background(), networkRuntime, local.Operations{
		Snapshot: func(context.Context) (platform.Snapshot, error) {
			return platform.Snapshot{}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer closeServer()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := waitForService(ctx, baseRuntime); err != nil {
		t.Fatalf("waitForService() error = %v, want nil for network subdir runtime", err)
	}
}

func assertSelfUpdateFiles(t *testing.T, f selfUpdateFixture, want map[string][]byte) {
	t.Helper()
	for name, contents := range want {
		dir := f.install
		if name == "peerimeter-agent.NOTICES.txt" {
			dir = f.doc
		}
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || !bytes.Equal(got, contents) {
			t.Fatalf("file %s = %q, %v; want %q", name, got, err, contents)
		}
	}
}
