package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/local"
	"github.com/peerimeter/peerimeter-agent/internal/platform"
	"github.com/peerimeter/peerimeter-agent/internal/secret"
	"github.com/peerimeter/peerimeter-agent/internal/stunprobe"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	_ = os.Setenv("PEERIMETER_WG_BACKEND", "native")
	_ = os.Unsetenv("TERMUX_APP__PACKAGE_NAME")
	os.Exit(m.Run())
}

func TestBackendSelectionErrorsUseConfiguredJSONFormat(t *testing.T) {
	t.Setenv("PEERIMETER_WG_BACKEND", "invalid")
	var out, errOut bytes.Buffer
	code := ExecuteWithEnvironment(context.Background(), nil, &out, &errOut, config.Environment{LogFormat: "json"})
	if code != 2 {
		t.Fatalf("ExecuteWithEnvironment() code = %d, want 2", code)
	}
	var record map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(errOut.Bytes()), &record); err != nil {
		t.Fatalf("backend selection error was not JSON: %v (%q)", err, errOut.String())
	}
	message, ok := record["msg"].(string)
	if record["level"] != "ERROR" || !ok || !strings.Contains(message, "PEERIMETER_WG_BACKEND") {
		t.Fatalf("unexpected structured error record: %#v", record)
	}
}

func TestBackendSelectionErrorsHonorJSONFlag(t *testing.T) {
	t.Setenv("PEERIMETER_WG_BACKEND", "invalid")
	var out, errOut bytes.Buffer
	code := ExecuteWithEnvironment(context.Background(), []string{"--json", "status"},
		&out, &errOut, config.Environment{LogFormat: "console"})
	if code != 2 {
		t.Fatalf("ExecuteWithEnvironment() code = %d, want 2", code)
	}
	var record map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(errOut.Bytes()), &record); err != nil {
		t.Fatalf("--json backend selection error was not JSON: %v (%q)", err, errOut.String())
	}
	if record["level"] != "ERROR" {
		t.Fatalf("unexpected structured error record: %#v", record)
	}
}

func TestHelpAndVersionIgnoreInvalidEngineSelection(t *testing.T) {
	t.Setenv("PEERIMETER_WG_ENGINE", "invalid")
	for _, args := range [][]string{
		{"--help"}, {"help"}, {"version"},
		{"--debug=false", "help", "status"},
		{"completion", "bash", "--help"},
		{"status", "--help"}, {"status", "--help=true"}, {"status", "-h=true"}, {"run", "-h"}, {"wg", "--help"},
	} {
		code, out, errOut := invoke(t, args...)
		if code != 0 || errOut != "" {
			t.Fatalf("%q returned code=%d stderr=%q", args, code, errOut)
		}
		if len(out) == 0 {
			t.Fatalf("%q produced no output", args)
		}
	}

	if code, _, errOut := invoke(t, "status"); code != 2 || !strings.Contains(errOut, "PEERIMETER_WG_ENGINE") {
		t.Fatalf("backend command with invalid engine returned code=%d stderr=%q", code, errOut)
	}
	if code, _, errOut := invoke(t, "run", "--help", "--help=false"); code != 2 || !strings.Contains(errOut, "PEERIMETER_WG_ENGINE") {
		t.Fatalf("command with final help=false returned code=%d stderr=%q", code, errOut)
	}
	if code, _, errOut := invoke(t, "status", "--help", "-h=false"); code != 2 || !strings.Contains(errOut, "PEERIMETER_WG_ENGINE") {
		t.Fatalf("command with final shorthand help=false returned code=%d stderr=%q", code, errOut)
	}
	if code, _, errOut := invoke(t, "run", "--config", "--help"); code != 2 || !strings.Contains(errOut, "PEERIMETER_WG_ENGINE") {
		t.Fatalf("config value that equals --help returned code=%d stderr=%q", code, errOut)
	}
}

func TestRequestedJSONOutputUsesPflagBooleanValuesAndLastFlag(t *testing.T) {
	for _, test := range []struct {
		args []string
		want bool
	}{
		{args: []string{"--json=1"}, want: true},
		{args: []string{"--json=t"}, want: true},
		{args: []string{"--json=TRUE"}, want: true},
		{args: []string{"--json", "--json=false"}, want: false},
		{args: []string{"--json=false", "--json"}, want: true},
		{args: []string{"--", "--json"}, want: false},
	} {
		if got := requestedJSONOutput(test.args); got != test.want {
			t.Errorf("requestedJSONOutput(%q) = %t, want %t", test.args, got, test.want)
		}
	}
}

func invoke(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, err bytes.Buffer
	code := Execute(context.Background(), args, &out, &err)
	return code, out.String(), err.String()
}
func TestExampleValidatesAndRefusesOverwrite(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "example")
	if c, _, e := invoke(t, "generate-example", "--directory", dir); c != 0 {
		t.Fatal(e)
	}
	for _, name := range []string{"a", "b"} {
		if c, o, e := invoke(t, "validate-config", "--config", filepath.Join(dir, "peer-"+name+".yaml")); c != 0 || !strings.Contains(o, "valid") || !strings.Contains(o, "State") {
			t.Fatalf("%d %s %s", c, o, e)
		}
	}
	keyPath := filepath.Join(dir, "peer-a.key")
	before, _ := os.ReadFile(keyPath)
	if c, _, _ := invoke(t, "generate-example", "--directory", dir); c == 0 {
		t.Fatal("overwrote existing example")
	}
	after, _ := os.ReadFile(keyPath)
	if !bytes.Equal(before, after) {
		t.Fatal("private key replaced")
	}
	// Unit tests must never call a privileged real backend.
	var out, errOut bytes.Buffer
	state := filepath.Join(t.TempDir(), "state")
	code := execute(context.Background(), []string{"run", "--config", filepath.Join(dir, "peer-a.yaml"), "--state-dir", state}, &out, &errOut, rejectBackend{})
	if code != 3 || out.Len() != 0 || strings.Contains(errOut.String(), strings.TrimSpace(string(before))) {
		t.Fatalf("unsafe backend failure: %d %s", code, errOut.String())
	}

}

func TestGenerateThreePeerMeshWithLocalSTUNMapping(t *testing.T) {
	previous := probeExampleEndpoint
	probeExampleEndpoint = func(port int, server string) (stunprobe.Result, error) {
		if port != 51821 || server != "stun.example:3478" {
			t.Fatalf("unexpected STUN request: %d %s", port, server)
		}
		return stunprobe.Result{MappedAddress: "203.0.113.5:62000"}, nil
	}
	defer func() { probeExampleEndpoint = previous }()
	dir := filepath.Join(t.TempDir(), "mesh")
	if code, _, stderr := invoke(t, "generate-example", "--directory", dir, "--peers", "3", "--stun-peer", "2", "--stun-server", "stun.example:3478"); code != 0 {
		t.Fatal(stderr)
	}
	for i, name := range []string{"a", "b", "c"} {
		path := filepath.Join(dir, "peer-"+name+".yaml")
		cfg, err := config.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if len(cfg.Peers) != 2 || cfg.Interface.ListenPort != 51820+i {
			t.Fatalf("unexpected peer %s config: %+v", name, cfg)
		}
		if code, _, stderr := invoke(t, "validate-config", "--config", path); code != 0 {
			t.Fatal(stderr)
		}
		for _, peer := range cfg.Peers {
			if peer.AllowedIPs[0] == "10.80.0.2/32" && peer.Endpoint != "203.0.113.5:62000" {
				t.Fatalf("STUN endpoint missing from %s", name)
			}
		}
	}
}

func TestGenerateRejectsInvalidCountBeforeCreatingDirectory(t *testing.T) {
	for _, count := range []string{"1", "254"} {
		dir := filepath.Join(t.TempDir(), "mesh")
		if code, _, _ := invoke(t, "generate-example", "--directory", dir, "--peers", count); code == 0 {
			t.Fatalf("accepted %s peers", count)
		}
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Fatalf("created directory for invalid peer count %s", count)
		}
	}
}
func TestSelfPeerRejected(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "example")
	if c, _, e := invoke(t, "generate-example", "--directory", dir); c != 0 {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "peer-a.yaml")
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	key, err := secret.Load(cfg.Interface.PrivateKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := secret.Public(key)
	cfg.Peers[0].PublicKey = base64.StdEncoding.EncodeToString(pub[:])
	data, _ := json.Marshal(cfg)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	c, _, e := invoke(t, "validate-config", "--config", path)
	if c == 0 || !strings.Contains(e, "matches the local") {
		t.Fatalf("%d %s", c, e)
	}
}
func TestErrorRedaction(t *testing.T) {
	for _, args := range [][]string{{"SECRET-UNKNOWN-COMMAND"}, {"run", "--private-key", "SUPERSECRET"}} {
		c, _, e := invoke(t, args...)
		if c == 0 || strings.Contains(e, "SECRET") {
			t.Fatalf("unsafe error %d %s", c, e)
		}
	}
}

func TestSelfUpdateHasExplicitHelp(t *testing.T) {
	code, out, stderr := invoke(t, "self-update", "--help")
	if code != 0 || stderr != "" || !strings.Contains(out, "latest stable release") || !strings.Contains(out, "SHA256SUMS") || !strings.Contains(out, "--yes") || !strings.Contains(out, "--version") || !strings.Contains(out, "--sha256") {
		t.Fatalf("unexpected update help: %d %q %s", code, out, stderr)
	}
	if code, _, _ := invoke(t, "update", "--help"); code == 0 {
		t.Fatal("legacy update command unexpectedly remains available")
	}
}

func TestHelpAllListsHiddenCommands(t *testing.T) {
	for _, args := range [][]string{{"help", "--all"}, {"--help", "--all"}} {
		code, out, stderr := invoke(t, args...)
		if code != 0 || stderr != "" {
			t.Fatalf("%v failed: %d %q %s", args, code, out, stderr)
		}
		for _, description := range []string{
			"Complete a Windows self-update file replacement",
			"Recover an interrupted Windows self-update",
			"Register an installed program and its resource directories",
		} {
			if !strings.Contains(out, description) {
				t.Errorf("%v output does not include %q: %s", args, description, out)
			}
		}
	}

	code, out, stderr := invoke(t, "--help")
	if code != 0 || stderr != "" {
		t.Fatalf("default help failed: %d %q %s", code, out, stderr)
	}
	for _, command := range []string{"__update-helper", "__recover-helper", "__managed-update-runner", "register-installation"} {
		if strings.Contains(out, command) {
			t.Errorf("default help unexpectedly lists hidden command %q", command)
		}
	}
	for _, item := range []string{"Environment", "Directories", "PEERIMETER_LOG_FORMAT", "DIRECTORY"} {
		if strings.Contains(out, item) {
			t.Errorf("root help unexpectedly includes info table item %q: %s", item, out)
		}
	}
	previousLatestReleaseURL := latestReleaseURL
	latestReleaseServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintln(w, `{"tag_name":"not-a-version"}`)
	}))
	latestReleaseURL = latestReleaseServer.URL
	t.Cleanup(func() {
		latestReleaseURL = previousLatestReleaseURL
		latestReleaseServer.Close()
	})
	if code, noArgs, noArgsErr := invoke(t, []string{}...); code != 0 || noArgsErr != "" {
		t.Fatalf("argument-free command failed: %d %q %s", code, noArgs, noArgsErr)
	} else {
		for _, item := range []string{"Directories", "PEERIMETER_LOG_FORMAT", "DIRECTORY"} {
			if strings.Contains(noArgs, item) {
				t.Errorf("argument-free command unexpectedly includes info table item %q: %s", item, noArgs)
			}
		}
	}
	if code, info, infoErr := invoke(t, "info"); code != 0 || infoErr != "" || !strings.Contains(info, "╭") || !strings.Contains(info, "Version") || !strings.Contains(info, Version) || !strings.Contains(info, "PEERIMETER_LOG_FORMAT") || !strings.Contains(info, "DIRECTORY") || !strings.Contains(info, "runtime") {
		t.Fatalf("info command did not render environment and directory tables: %d %q %s", code, info, infoErr)
	}
	code, infoJSON, infoErr := invoke(t, "info", "--json")
	var infoData struct {
		Version     [][]string `json:"version"`
		Environment [][]string `json:"environment"`
		Directories [][]string `json:"directories"`
	}
	if code != 0 || infoErr != "" || json.Unmarshal([]byte(infoJSON), &infoData) != nil || len(infoData.Version) != 3 || len(infoData.Environment) == 0 || len(infoData.Directories) < 4 {
		t.Fatalf("info --json omitted version, environment or directory data: %d %q %s", code, infoJSON, infoErr)
	}
	if code, joinHelp, joinErr := invoke(t, "join", "--help"); code != 0 || joinErr != "" || !strings.Contains(joinHelp, "--token-file -") || !strings.Contains(joinHelp, "hostname") || !strings.Contains(joinHelp, "--api-url") || !strings.Contains(joinHelp, "--allow-insecure-http") || strings.Contains(joinHelp, "--run ") {
		t.Fatalf("join help has unexpected arguments or is missing stdin/hostname behavior: %d %q %s", code, joinHelp, joinErr)
	}
	if code, leaveHelp, leaveErr := invoke(t, "leave", "--help"); code != 0 || leaveErr != "" || !strings.Contains(leaveHelp, "--local-only") || !strings.Contains(leaveHelp, "dashboard") {
		t.Fatalf("leave help omitted local-only behavior: %d %q %s", code, leaveHelp, leaveErr)
	}
}

func TestConfigLoadErrorDiagnostics(t *testing.T) {
	for _, format := range []string{"console", "text", "json"} {
		t.Run(format, func(t *testing.T) {
			t.Setenv("PEERIMETER_LOG_FORMAT", format)
			path := filepath.Join(t.TempDir(), "missing-config.json")
			for _, debug := range []bool{false, true} {
				args := []string{"validate-config", "--config", path}
				if debug {
					args = append(args, "--debug")
				}
				code, out, stderr := invoke(t, args...)
				message := stderr
				trace := ""
				if format == "json" {
					var entry struct {
						Message    string `json:"msg"`
						StackTrace string `json:"stacktrace"`
					}
					if err := json.Unmarshal([]byte(stderr), &entry); err != nil {
						t.Fatal(err)
					}
					message, trace = entry.Message, entry.StackTrace
				} else if strings.Contains(stderr, "stacktrace=") {
					trace = stderr
				}
				if code != 1 || out != "" || !strings.Contains(message, "open static config") || !strings.Contains(message, strconv.Quote(path)) {
					t.Fatalf("missing config context: %d %q %s", code, out, stderr)
				}
				if debug {
					if !strings.Contains(trace, "internal/config.Load") || !strings.Contains(trace, "config.go:") {
						t.Fatalf("missing source stack: %s", stderr)
					}
				} else if trace != "" {
					t.Fatalf("stack shown without --debug: %s", stderr)
				}
			}
		})
	}
}

func TestDebugErrorRedaction(t *testing.T) {
	path := filepath.Join(t.TempDir(), "invalid.yaml")
	for _, data := range []string{
		`{"private_key":"SUPERSECRET"}`,
		`{"version":"SUPERSECRET"}`,
		`{"secret":"SUPERSECRET"`,
	} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		for _, debug := range []bool{false, true} {
			args := []string{"validate-config", "--config", path}
			if debug {
				args = append(args, "--debug")
			}
			if code, _, stderr := invoke(t, args...); code != 1 || strings.Contains(stderr, "SUPERSECRET") {
				t.Fatalf("unsafe config error: %d %s", code, stderr)
			}
		}
	}
}

func TestMalformedYAMLDebugShowsSafeLocation(t *testing.T) {
	t.Setenv("PEERIMETER_LOG_FORMAT", "json")
	path := filepath.Join(t.TempDir(), "invalid.yaml")
	if err := os.WriteFile(path, []byte("version: 1\nmode: static\nnetwork: [SECRET-VALUE\n"), 0600); err != nil {
		t.Fatal(err)
	}
	resourcePath, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	resourcePath, err = filepath.Abs(resourcePath)
	if err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := invoke(t, "validate-config", "--config", path); code != 1 || !strings.Contains(stderr, "static config contains invalid YAML") || strings.Contains(stderr, "resource") {
		t.Fatalf("default YAML error = %d, %s", code, stderr)
	}
	code, _, stderr := invoke(t, "validate-config", "--config", path, "--debug")
	var entry struct {
		Message  string `json:"msg"`
		Resource string `json:"resource"`
		Detail   string `json:"detail"`
	}
	if err := json.Unmarshal([]byte(stderr), &entry); err != nil {
		t.Fatalf("decode debug YAML error: %v (%s)", err, stderr)
	}
	if code != 1 || entry.Message != "static config contains invalid YAML" || entry.Resource != resourcePath || entry.Detail != "YAML line 2" || strings.Contains(stderr, "SECRET-VALUE") {
		t.Fatalf("debug YAML error = %d, %s", code, stderr)
	}
}

type rejectBackend struct{}

func (rejectBackend) Start(context.Context, platform.Desired) (platform.Session, error) {
	return nil, platform.ErrUnavailable
}
func (rejectBackend) Inspect(context.Context) (platform.Snapshot, error) {
	return platform.Snapshot{}, platform.ErrUnavailable
}

func TestCobraHelpAndCompletion(t *testing.T) {
	previousClient := http.DefaultClient
	client := *previousClient
	release, marshalErr := json.Marshal(latestRelease{TagName: Version})
	if marshalErr != nil {
		t.Fatal(marshalErr)
	}
	client.Transport = updateTestRoundTripper(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(bytes.NewReader(release)),
			Request:    req,
		}, nil
	})
	http.DefaultClient = &client
	t.Cleanup(func() { http.DefaultClient = previousClient })

	for _, args := range [][]string{{}, {"--help"}, {"run", "--help"}, {"service", "install", "--help"}, {"completion", "bash"}} {
		code, out, err := invoke(t, args...)
		if code != 0 || out == "" || err != "" {
			t.Fatalf("%v: %d %s %s", args, code, out, err)
		}
		if len(args) == 0 && (!strings.Contains(out, "Usage:") || !strings.Contains(out, "Available Commands")) {
			t.Fatalf("bare invocation did not print root help: %s", out)
		}
		if len(args) == 0 && (strings.Index(out, versionLogo) < 0 || strings.Index(out, versionLogo) > strings.Index(out, "Usage:")) {
			t.Fatalf("bare invocation should print version before help: %s", out)
		}
	}
	code, out, err := invoke(t, "run", "--config")
	if code == 0 || out != "" || err == "" {
		t.Fatal("missing flag value accepted")
	}
	code, out, err = invoke(t, "service")
	if code == 0 || !strings.Contains(out, "status      Show whether") || !strings.Contains(err, "requires at least 1 arg(s)") {
		t.Fatalf("missing service action should show help and preserve the error: %d %q %q", code, out, err)
	}
	code, out, err = invoke(t, "generate-example", "--peers", "3")
	if code == 0 || !strings.Contains(out, "--directory") || !strings.Contains(err, "required flag(s)") {
		t.Fatalf("missing required flag should show help and preserve the error: %d %q %q", code, out, err)
	}
	code, out, err = invoke(t, "service", "unknown-action")
	if code == 0 || out != "" || !strings.Contains(err, "unknown subcommand") || strings.Contains(err, "unknown-action") {
		t.Fatalf("unknown service action should fail without help: %d %q %q", code, out, err)
	}
	code, out, err = invoke(t, "unknown-command")
	if code == 0 || out != "" || !strings.Contains(err, "unknown command") || strings.Contains(err, "unknown-command") {
		t.Fatalf("unknown command should preserve its error without help: %d %q %q", code, out, err)
	}
	code, out, err = invoke(t, "--not-a-real-flag", "FLAG-SECRET")
	if code == 0 || out != "" || !strings.Contains(err, "unknown flag --not-a-real-flag") || strings.Contains(err, "FLAG-SECRET") {
		t.Fatalf("unknown flag should identify flag without echoing input: %d %q %q", code, out, err)
	}
	code, out, err = invoke(t, "-zFLAG-SECRET")
	if code == 0 || out != "" || !strings.Contains(err, "unknown flag -z") || strings.Contains(err, "FLAG-SECRET") {
		t.Fatalf("unknown shorthand flag should identify flag without echoing input: %d %q %q", code, out, err)
	}
	code, out, err = invoke(t, "join", "--listen-port", "SECRET-PORT")
	if code == 0 || out != "" || !strings.Contains(err, "--listen-port") || !strings.Contains(err, "expected integer") || strings.Contains(err, "SECRET-PORT") {
		t.Fatalf("invalid int flag should identify flag and expected form without echoing value: %d %q %q", code, out, err)
	}
	code, out, err = invoke(t, "run", "--config")
	if code == 0 || out != "" || !strings.Contains(err, "--config") || !strings.Contains(err, "expected string") {
		t.Fatalf("missing flag value should identify flag and expected form: %d %q %q", code, out, err)
	}
	code, _, err = invoke(t, "version", "SECRET-POSITIONAL")
	if code == 0 || !strings.Contains(err, "unexpected positional arguments") || strings.Contains(err, "SECRET") {
		t.Fatal("positional error leaked input")
	}
}

func TestStatusAndWGUseSamePublicSnapshot(t *testing.T) {
	base := ""
	if runtime.GOOS != "windows" {
		base = "/tmp"
	}
	dir, err := os.MkdirTemp(base, "pmpeer-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	configDir := filepath.Join(dir, "config")
	stateDir := filepath.Join(dir, "state")
	runtimeDir := filepath.Join(dir, "control")
	closeServer, err := local.Serve(context.Background(), runtimeDir, local.Operations{Snapshot: func(context.Context) (platform.Snapshot, error) {
		return platform.Snapshot{NetworkID: "mesh-test", InterfaceName: "pm-test", ListenPort: 51820, Peers: []platform.PeerState{{
			PublicKey: "public-test", AllowedIPs: []string{"10.80.0.2/32"}, PersistentKeepaliveSeconds: 25,
			PathHealth: &platform.PeerPathHealth{State: "unknown", Evidence: "insufficient_evidence"},
		}}}, nil
	}, Reload: func(context.Context) error { return nil }, Stop: func() {}})
	if err != nil {
		t.Fatal(err)
	}
	defer closeServer()

	for _, operation := range []string{"status", "sync"} {
		for _, machine := range []bool{false, true} {
			args := []string{
				operation,
				"--config-dir", configDir,
				"--state-dir", stateDir,
				"--runtime-dir", runtimeDir,
			}
			if machine {
				args = append(args, "--json")
			}
			code, out, stderr := invoke(t, args...)
			if code != 0 || stderr != "" || out == "" || (machine && !json.Valid([]byte(out))) || (!machine && json.Valid([]byte(out))) {
				t.Fatalf("%s JSON=%t: %d %s %s", operation, machine, code, out, stderr)
			}
		}
	}
	code, out, stderr := invoke(t, "status", "--runtime-dir", runtimeDir, "--color", "never")
	if code != 0 || stderr != "" || !strings.Contains(out, "Connection") || strings.Contains(out, "PEERIMETER /") || !strings.Contains(out, "public-test") || !strings.Contains(out, "Handshake") {
		t.Fatalf("human output: %d %s %s", code, out, stderr)
	}

	var wgOutput string
	for _, args := range [][]string{
		{"wg", "--runtime-dir", runtimeDir, "--color", "never"},
		{"wg", "show", "--runtime-dir", runtimeDir, "--color", "never"},
		{"wg", "--runtime-dir", runtimeDir, "--color", "never", "show"},
	} {
		code, out, stderr := invoke(t, args...)
		if code != 0 || stderr != "" || !strings.Contains(out, "peer: public-test") || !strings.Contains(out, "private key: (hidden)") {
			t.Fatalf("%v: %d %s %s", args, code, out, stderr)
		}
		if wgOutput != "" && out != wgOutput {
			t.Fatal("wg and wg show differ")
		}
		wgOutput = out
	}
	for _, args := range [][]string{
		{"wg", "--json", "--runtime-dir", runtimeDir},
		{"wg", "show", "--json", "--runtime-dir", runtimeDir},
		{"--json", "wg", "--runtime-dir", runtimeDir},
	} {
		code, out, stderr := invoke(t, args...)
		if code != 0 || stderr != "" || !json.Valid([]byte(out)) || strings.Contains(out, "\x1b") {
			t.Fatalf("%v: %d %s %s", args, code, out, stderr)
		}
	}
	code, out, stderr = invoke(t, "wg", "--runtime-dir", runtimeDir, "--json")
	var peers []platform.PeerState
	if code != 0 || stderr != "" || json.Unmarshal([]byte(out), &peers) != nil || len(peers) != 1 || peers[0].PublicKey != "public-test" {
		t.Fatalf("JSON output: %d %s %s", code, out, stderr)
	}
	code, out, stderr = invoke(t, "status", "--runtime-dir", runtimeDir, "--json")
	var snapshot platform.Snapshot
	if code != 0 || stderr != "" || json.Unmarshal([]byte(out), &snapshot) != nil || len(snapshot.Peers) != 1 {
		t.Fatalf("status JSON output: %d %s %s", code, out, stderr)
	}
	if peers[0].PathHealth == nil || snapshot.Peers[0].PathHealth == nil ||
		*snapshot.Peers[0].PathHealth != *peers[0].PathHealth || peers[0].PathHealth.State != "unknown" {
		t.Fatalf("status and wg must expose the same path health: status=%+v, wg=%+v", snapshot.Peers[0].PathHealth, peers[0].PathHealth)
	}
	if code, _, _ := invoke(t, "peers"); code == 0 {
		t.Fatal("removed peers command is still available")
	}
}

func TestCommandResultsDefaultToConsoleWithJSONOptIn(t *testing.T) {
	for _, machine := range []bool{false, true} {
		dir := filepath.Join(t.TempDir(), "examples")
		args := []string{"generate-example", "--directory", dir, "--peers", "3"}
		if machine {
			args = append(args, "--json")
		}
		code, out, stderr := invoke(t, args...)
		if code != 0 || stderr != "" {
			t.Fatalf("%d %s", code, stderr)
		}
		if machine {
			var result map[string]string
			if err := json.Unmarshal([]byte(out), &result); err != nil || result["state"] != "example_generated" {
				t.Fatalf("invalid JSON: %s", out)
			}
		} else if !strings.Contains(out, "Example configuration generated") || !strings.Contains(out, "keep private") || strings.Contains(out, "{") || strings.Contains(out, "\n\n") {
			t.Fatalf("invalid console output: %s", out)
		}
		args = []string{"validate-config", "--config", filepath.Join(dir, "peer-a.yaml")}
		if machine {
			args = append(args, "--json")
		}
		code, out, stderr = invoke(t, args...)
		if code != 0 || stderr != "" || (machine && !json.Valid([]byte(out))) || (!machine && (!strings.Contains(out, "Peer count") || !strings.Contains(out, "2"))) {
			t.Fatalf("validation: %d %s %s", code, out, stderr)
		}
	}
}

func TestSingleFieldConsoleOutputSanitizesControlCharacters(t *testing.T) {
	var out strings.Builder
	if err := renderResponse(&out, []byte(`{"\u001bresult":"first\nsecond\u001b[2J"}`), false, 80); err != nil {
		t.Fatal(err)
	}
	if got, want := out.String(), "Result: first\nsecond[2J\n"; got != want {
		t.Fatalf("renderResponse() = %q, want %q", got, want)
	}
}

func TestServiceActionConsoleOutputUsesCompleteSentences(t *testing.T) {
	for action, result := range map[string]struct {
		state    string
		sentence string
	}{
		"start":   {state: "started", sentence: "The service has started."},
		"stop":    {state: "stopped", sentence: "The service has stopped."},
		"restart": {state: "restarted", sentence: "The service has restarted."},
	} {
		t.Run(action, func(t *testing.T) {
			var out strings.Builder
			raw, err := json.Marshal(map[string]string{"state": result.state, "service_action": action})
			if err != nil {
				t.Fatal(err)
			}
			if err := renderResponse(&out, raw, false, 80); err != nil {
				t.Fatal(err)
			}
			if got, want := out.String(), result.sentence+"\n"; got != want {
				t.Fatalf("renderResponse() = %q, want %q", got, want)
			}
		})
	}
	var out strings.Builder
	if err := renderResponse(&out, []byte(`{"state":"stopped"}`), false, 80); err != nil {
		t.Fatal(err)
	}
	if got, want := out.String(), "State: stopped\n"; got != want {
		t.Fatalf("renderResponse() for a non-service stop = %q, want %q", got, want)
	}
}

func TestSTUNConsoleAndJSON(t *testing.T) {
	previous := probeSTUN
	defer func() { probeSTUN = previous }()
	probeSTUN = func(port int, server string) (stunprobe.Result, error) {
		return stunprobe.Result{Server: server, LocalAddress: "0.0.0.0:51820", MappedAddress: "203.0.113.1:62000"}, nil
	}
	for _, machine := range []bool{false, true} {
		args := []string{"stun", "51820", "--server", "stun.example:3478"}
		if machine {
			args = append(args, "--json")
		}
		code, out, stderr := invoke(t, args...)
		if code != 0 || stderr != "" || !strings.Contains(out, "203.0.113.1:62000") || strings.Contains(out, "\x1b") {
			t.Fatalf("%d %s %s", code, out, stderr)
		}
		if machine && !json.Valid([]byte(out)) {
			t.Fatal(out)
		}
		if !machine && !strings.Contains(out, "STUN SERVER") {
			t.Fatal(out)
		}
	}
	m := stunModel{}
	next, cmd := m.Update(stunResultMsg{result: stunprobe.Result{MappedAddress: "203.0.113.1:62000"}})
	if !next.(stunModel).done || cmd == nil {
		t.Fatal("STUN completion did not exit UI")
	}
}

func TestDebugIncludesResourceDetailsOnPermissionError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission test")
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "insecure.key")
	if err := os.WriteFile(keyPath, []byte("not-a-valid-key\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyPath, 0644); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "static.yaml")
	cfg := "version: 1\nmode: static\nnetwork:\n  id: net-1\n  name: home-test\ninterface:\n  address:\n    - 10.10.0.2/24\n  listen_port: 51820\n  private_key_file: " + keyPath + "\npeers: []\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"console", "text", "json"} {
		t.Run(format, func(t *testing.T) {
			t.Setenv("PEERIMETER_LOG_FORMAT", format)
			code, _, stderr := invoke(t, "validate-config", "--config", cfgPath)
			if code != 1 || strings.Contains(stderr, keyPath) {
				t.Fatalf("unexpected non-debug output: %d %s", code, stderr)
			}
			code, _, debugStderr := invoke(t, "validate-config", "--config", cfgPath, "--debug")
			if code != 1 || !strings.Contains(debugStderr, keyPath) || !strings.Contains(debugStderr, "mode=0644") {
				t.Fatalf("missing resource details with --debug: %d %s", code, debugStderr)
			}
		})
	}
}

func TestWriteCLIErrorFormatsJoinedErrorsWithoutEscapedNewlines(t *testing.T) {
	joined := errors.Join(errors.New("stop installed service before update: missing unit"), errors.New("restart installed service after update failure: missing unit"))

	var consoleOut bytes.Buffer
	writeCLIError(&consoleOut, "console", joined)
	if got := consoleOut.String(); got != "ERROR stop installed service before update: missing unit; restart installed service after update failure: missing unit\n" {
		t.Fatalf("console writeCLIError() = %q", got)
	}

	var jsonOut bytes.Buffer
	writeCLIError(&jsonOut, "json", joined)
	var record map[string]any
	if err := json.Unmarshal(jsonOut.Bytes(), &record); err != nil {
		t.Fatalf("json writeCLIError() invalid JSON: %v (%s)", err, jsonOut.String())
	}
	if got, _ := record["msg"].(string); got != joined.Error() {
		t.Fatalf("json msg = %q, want %q", got, joined.Error())
	}
}

func TestServiceRestartCommandHelp(t *testing.T) {
	code, out, stderr := invoke(t, "service", "--help")
	if code != 0 || stderr != "" || !strings.Contains(out, "restart") {
		t.Fatalf("service --help missing restart: %d %q %s", code, out, stderr)
	}
	code, out, stderr = invoke(t, "service", "restart", "--help")
	if code != 0 || stderr != "" || !strings.Contains(out, "Restart the installed native service") {
		t.Fatalf("service restart --help unexpected: %d %q %s", code, out, stderr)
	}
}
