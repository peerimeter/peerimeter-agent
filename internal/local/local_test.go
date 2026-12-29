package local

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
	"github.com/peerimeter/peerimeter-agent/internal/platform"
)

func TestPrepareDirectoryErrorIncludesPath(t *testing.T) {
	root := t.TempDir()
	parent := filepath.Join(root, "file")
	if err := os.WriteFile(parent, []byte("occupied"), 0600); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(parent, "agent-state")
	err := PrepareDirectory(stateDir)
	if err == nil || !strings.Contains(err.Error(), stateDir) {
		t.Fatalf("expected state directory error to include %q, got %v", stateDir, err)
	}
}

func TestExclusiveAndPersistedChoice(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	guard, err := Acquire(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer guard.Close()
	if other, err := Acquire(dir); err == nil {
		other.Close()
		t.Fatal("two managers accepted")
	}
	name, err := guard.InterfaceChoice("id-a", "production", "")
	if err != nil || name != "production" {
		t.Fatalf("%s %v", name, err)
	}
	name, err = guard.InterfaceChoice("id-a", "renamed", "")
	if err != nil || name != "production" {
		t.Fatal("persisted choice changed")
	}
	if _, err := guard.InterfaceChoice("id-a", "renamed", "wg-new"); err == nil {
		t.Fatal("implicit rename accepted")
	}
	if _, err := guard.InterfaceChoice("id-b", "other", ""); err == nil {
		t.Fatal("another network accepted")
	}
}
func TestLocalChannel(t *testing.T) {
	dir, err := os.MkdirTemp("", "pmipc-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	guard, err := Acquire(filepath.Join(dir, "persistent"))
	if err != nil {
		t.Fatal(err)
	}
	defer guard.Close()
	ctx := context.Background()
	var reloaded atomic.Bool
	var stopped atomic.Bool
	var appliedConfig string
	closeServer, err := Serve(ctx, dir, Operations{InstanceID: "instance", NetworkID: "test", ConfigPath: filepath.Join(dir, "service.yaml"), AgentUpdateSupported: true, RuntimeDescription: platform.BackendDescription{Name: "linux-wireguard-go", WireGuardEngine: "userspace", STUNSocket: "shared-wireguard-socket"}, TermuxAppVersion: "0.118.0", Config: func() ([]byte, error) {
		return []byte(`{"network":{"id":"test"}}`), nil
	}, ApplyConfig: func(_ context.Context, data []byte) error {
		appliedConfig = string(data)
		reloaded.Store(true)
		return nil
	}, Snapshot: func(context.Context) (platform.Snapshot, error) {
		return platform.Snapshot{NetworkID: "test", State: "running", Peers: []platform.PeerState{}}, nil
	}, Reload: func(context.Context) error { reloaded.Store(true); return nil }, Stop: func() { stopped.Store(true) }})
	if err != nil {
		t.Fatal(err)
	}
	defer closeServer()
	identity, err := GetIdentity(ctx, dir)
	if err != nil || identity.InstanceID != "instance" || identity.RuntimeID == "" || identity.NetworkID != "test" || identity.ConfigPath != filepath.Join(dir, "service.yaml") || !identity.AgentUpdateSupported || identity.WireGuardEngine != "userspace" || identity.WireGuardBackend != "linux-wireguard-go" || identity.STUNSocket != "shared-wireguard-socket" || identity.TermuxAppVersion != "0.118.0" {
		t.Fatalf("GetIdentity() = %+v, %v", identity, err)
	}
	config, err := GetConfig(ctx, dir, identity)
	if err != nil || string(config) != `{"network":{"id":"test"}}` {
		t.Fatalf("GetConfig() = %s, %v", config, err)
	}
	staleIdentity := identity
	staleIdentity.RuntimeID = "previous-runtime"
	var staleOutput bytes.Buffer
	if err := ApplyConfig(ctx, dir, staleIdentity, []byte("stale-config"), &staleOutput); err == nil || appliedConfig != "" {
		t.Fatalf("ApplyConfig accepted stale runtime identity: error = %v, config = %q", err, appliedConfig)
	}
	var applied bytes.Buffer
	if err := ApplyConfig(ctx, dir, identity, []byte("new-config"), &applied); err != nil || appliedConfig != "new-config" || !reloaded.Load() {
		t.Fatalf("ApplyConfig() = %v, config = %q, reloaded = %t", err, appliedConfig, reloaded.Load())
	}
	var out bytes.Buffer
	if err = Request(ctx, dir, "status", &out); err != nil || !bytes.Contains(out.Bytes(), []byte(`"state":"running"`)) {
		t.Fatalf("%s %v", out.String(), err)
	}
	out.Reset()
	if err = Request(ctx, dir, "reload", &out); err != nil || !reloaded.Load() {
		t.Fatal(err)
	}
	out.Reset()
	if err = Request(ctx, dir, "stop", &out); err != nil || !stopped.Load() {
		t.Fatal(err)
	}
}

func TestExistingGuardNeverCreatesMissingStateAndBlocksLiveManager(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent-state")
	guard, err := TryAcquireExisting(missing)
	if err != nil || guard != nil {
		t.Fatal("absent state was not recognized")
	}
	if _, err := os.Lstat(missing); !os.IsNotExist(err) {
		t.Fatal("quiescence check created state directory")
	}
	dir := filepath.Join(t.TempDir(), "state")
	active, err := Acquire(dir)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := TryAcquireExisting(dir); err == nil {
		if second != nil {
			second.Close()
		}
		t.Fatal("live state owner was accepted as stopped")
	}
	active.Close()
	stopped, err := TryAcquireExisting(dir)
	if err != nil || stopped == nil {
		t.Fatalf("stopped state could not be locked: %v", err)
	}
	stopped.Close()
}

func TestProfileCallbackRunsOnlyAfterExclusiveRuntimeOwnership(t *testing.T) {
	dir, err := os.MkdirTemp("", "pmready-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	var callbacks atomic.Int32
	ops := Operations{BeforeServe: func() error { callbacks.Add(1); return nil }, Snapshot: func(context.Context) (platform.Snapshot, error) { return platform.Snapshot{State: "running"}, nil }, Reload: func(context.Context) error { return nil }, Stop: func() {}}
	closeServer, err := Serve(context.Background(), dir, ops)
	if err != nil {
		t.Fatal(err)
	}
	defer closeServer()
	if callbacks.Load() != 1 {
		t.Fatal("owned runtime did not reach inventory callback")
	}
	if second, err := Serve(context.Background(), dir, ops); err == nil {
		second()
		t.Fatal("second profile claimed an active runtime")
	}
	if callbacks.Load() != 1 {
		t.Fatal("failed runtime acquisition still changed profile ownership")
	}
	var status bytes.Buffer
	if err := Request(context.Background(), dir, "status", &status); err != nil {
		t.Fatal("failed competing listener disturbed active instance", err)
	}
}
func TestProfileCallbackFailureReleasesOnlyItsOwnedRuntime(t *testing.T) {
	dir, err := os.MkdirTemp("", "pmready-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	failure := errors.New("profile cannot claim runtime")
	if closeServer, err := Serve(context.Background(), dir, Operations{BeforeServe: func() error { return failure }}); !errors.Is(err, failure) || closeServer != nil {
		t.Fatal("profile callback failure was not returned before serving")
	}
	closeServer, err := Serve(context.Background(), dir, Operations{Snapshot: func(context.Context) (platform.Snapshot, error) { return platform.Snapshot{State: "running"}, nil }, Reload: func(context.Context) error { return nil }, Stop: func() {}})
	if err != nil {
		t.Fatal("failed callback leaked runtime ownership", err)
	}
	closeServer()
}

func TestRuntimeCloseCallbackRunsOnceAndErrorIsReported(t *testing.T) {
	dir, err := os.MkdirTemp("", "pmclose-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	failure := errors.New("runtime marker cleanup failed")
	var closed atomic.Int32
	closeServer, err := Serve(context.Background(), dir, Operations{OnClose: func() error { closed.Add(1); return failure }, Snapshot: func(context.Context) (platform.Snapshot, error) { return platform.Snapshot{State: "running"}, nil }, Reload: func(context.Context) error { return nil }, Stop: func() {}})
	if err != nil {
		t.Fatal(err)
	}
	if err := closeServer(); !errors.Is(err, failure) {
		t.Fatalf("listener callback error was hidden by HTTP shutdown: %v", err)
	}
	if err := closeServer(); !errors.Is(err, failure) {
		t.Fatal("repeated close forgot original cleanup error")
	}
	if closed.Load() != 1 {
		t.Fatal("runtime cleanup callback ran more than once")
	}
}

func TestRuntimeCloseWaitsForActiveReloadAndRejectsNewOperations(t *testing.T) {
	dir, err := os.MkdirTemp(os.TempDir(), "pmreload-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	reloadStarted := make(chan struct{})
	releaseReload := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseReload) }) }
	defer release()
	var reloadCalls atomic.Int32
	closeServer, err := Serve(context.Background(), dir, Operations{
		Reload: func(context.Context) error {
			if reloadCalls.Add(1) == 1 {
				close(reloadStarted)
				<-releaseReload
			}
			return nil
		},
		Snapshot: func(context.Context) (platform.Snapshot, error) { return platform.Snapshot{State: "running"}, nil },
		Stop:     func() {},
	})
	if err != nil {
		t.Fatal(err)
	}
	requestDone := make(chan error, 1)
	go func() { requestDone <- Request(context.Background(), dir, "reload", io.Discard) }()
	<-reloadStarted

	closeDone := make(chan error, 1)
	go func() { closeDone <- closeServer() }()
	requestCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for {
		err := Request(requestCtx, dir, "reload", io.Discard)
		if err != nil {
			if !strings.Contains(err.Error(), "agent is stopping") {
				t.Fatalf("reload during shutdown = %v, want agent-stopping error", err)
			}
			break
		}
		if err := requestCtx.Err(); err != nil {
			t.Fatalf("shutdown did not reject reload before timeout: %v", err)
		}
		runtime.Gosched()
	}
	callsWhenStopping := reloadCalls.Load()
	release()
	if err := <-requestDone; err != nil {
		t.Fatal(err)
	}
	if err := <-closeDone; err != nil {
		t.Fatal(err)
	}
	if got := reloadCalls.Load(); got != callsWhenStopping {
		t.Fatalf("reload calls changed after shutdown began: %d -> %d", callsWhenStopping, got)
	}
}

func TestRuntimeCloseCancelsActiveSnapshotBeforeDraining(t *testing.T) {
	dir, err := os.MkdirTemp(os.TempDir(), "pmsnapshot-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	snapshotStarted := make(chan struct{})
	closeServer, err := Serve(context.Background(), dir, Operations{
		Snapshot: func(ctx context.Context) (platform.Snapshot, error) {
			close(snapshotStarted)
			<-ctx.Done()
			return platform.Snapshot{}, ctx.Err()
		},
		Reload: func(context.Context) error { return nil },
		Stop:   func() {},
	})
	if err != nil {
		t.Fatal(err)
	}
	requestDone := make(chan error, 1)
	go func() { requestDone <- Request(context.Background(), dir, "status", io.Discard) }()
	<-snapshotStarted
	closeDone := make(chan error, 1)
	go func() { closeDone <- closeServer() }()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("runtime close did not cancel the active snapshot")
	}
	if err := <-requestDone; err == nil {
		t.Fatal("snapshot request unexpectedly succeeded after operation cancellation")
	}
}

func TestControlIOErrorKeepsSafeFailureDetails(t *testing.T) {
	tests := []struct {
		name    string
		cause   error
		message string
		reason  string
	}{
		{"permission", os.ErrPermission, "access to local agent control was denied", "access_denied"},
		{"timeout", context.DeadlineExceeded, "did not respond in time", "timeout"},
		{"interrupted", io.ErrUnexpectedEOF, "closed the control connection early", "interrupted"},
		{"unreadable", errors.New("private-response-value"), "could not read", "unreadable"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := controlIOError(test.cause, "status", "control-endpoint", "request")
			resource, detail, ok := diagnostic.Resource(err)
			if !strings.Contains(err.Error(), test.message) || !ok || resource != "control-endpoint" || !strings.Contains(detail, "reason="+test.reason) {
				t.Fatalf("error = %q, diagnostic = %q, %q", err, resource, detail)
			}
			if strings.Contains(err.Error()+detail, "private-response-value") {
				t.Fatal("response details leaked in diagnostics")
			}
		})
	}
}
