package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/peerimeter/peerimeter-agent/internal/local"
	"github.com/peerimeter/peerimeter-agent/internal/paths"
	"github.com/peerimeter/peerimeter-agent/internal/platform"
)

func TestStatusWatchJSONStreamsSnapshotsUntilCanceled(t *testing.T) {
	base := ""
	if runtime.GOOS != "windows" {
		base = "/tmp"
	}
	dir, err := os.MkdirTemp(base, "pmwatch-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	runtimeDir := filepath.Join(dir, "runtime")
	closeServer, err := local.Serve(context.Background(), runtimeDir, local.Operations{
		Snapshot: func(context.Context) (platform.Snapshot, error) {
			return platform.Snapshot{NetworkID: "watch-test", InterfaceName: "pm-test", State: "running"}, nil
		},
		Reload: func(context.Context) error { return nil },
		Stop:   func() {},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer closeServer()

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	var out, stderr bytes.Buffer
	code := execute(ctx, []string{"status", "--watch", "--interval", "10ms", "--runtime-dir", runtimeDir, "--json"}, &out, &stderr, platform.Native())
	if code != 0 || stderr.Len() != 0 {
		t.Fatalf("status watch returned %d: stdout=%s stderr=%s", code, out.String(), stderr.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) < 2 {
		t.Fatalf("watch should emit repeated snapshots, got %d: %s", len(lines), out.String())
	}
	for _, line := range lines {
		var snapshot platform.Snapshot
		if err := json.Unmarshal([]byte(line), &snapshot); err != nil || snapshot.NetworkID != "watch-test" {
			t.Fatalf("invalid watched JSON snapshot %q: %v", line, err)
		}
	}
}

func TestStatusIntervalRequiresWatch(t *testing.T) {
	code, _, stderr := invoke(t, "status", "--interval", "1s")
	if code == 0 || !strings.Contains(stderr, "--interval requires --watch") {
		t.Fatalf("expected interval validation error, got code=%d stderr=%q", code, stderr)
	}
}

func TestAndroidVPNCommandsPreferRunningDaemonSnapshot(t *testing.T) {
	tempDir := os.TempDir()
	if runtime.GOOS != "windows" {
		tempDir = "/tmp"
	}
	root, err := os.MkdirTemp(tempDir, "pma-android-status-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	runtimeDir := filepath.Join(root, "runtime")
	if err := os.MkdirAll(filepath.Join(runtimeDir, "networks", "home-test"), 0o700); err != nil {
		t.Fatal(err)
	}
	peer := platform.PeerState{PublicKey: "peer-public", AllowedIPs: []string{"10.80.0.2/32"}}
	closeServer, err := local.Serve(context.Background(), runtimeDir, local.Operations{
		NetworkID: "home-test",
		Snapshot: func(context.Context) (platform.Snapshot, error) {
			return platform.Snapshot{NetworkID: "home-test", NetworkName: "Home", InterfaceName: "pm-home-test", ListenPort: 51820, State: "connected", Peers: []platform.PeerState{peer}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer closeServer()

	fallbackCalled := false
	snapshot, err := readAndroidVPNSnapshot(context.Background(), paths.Layout{RuntimeDir: runtimeDir}, func(context.Context) (platform.Snapshot, error) {
		fallbackCalled = true
		return platform.Snapshot{State: "connected"}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if fallbackCalled {
		t.Fatal("Android companion status was used despite an active local agent daemon")
	}
	if snapshot.NetworkID != "home-test" || snapshot.InterfaceName != "pm-home-test" || snapshot.ListenPort != 51820 || len(snapshot.Peers) != 1 || snapshot.Peers[0].PublicKey != peer.PublicKey {
		t.Fatalf("daemon status snapshot = %#v; want network, interface, port, and peer from daemon", snapshot)
	}
}

func TestAndroidVPNWGUsesRunningDaemonPeers(t *testing.T) {
	tempDir := os.TempDir()
	if runtime.GOOS != "windows" {
		tempDir = "/tmp"
	}
	root, err := os.MkdirTemp(tempDir, "pmwg-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	runtimeDir := filepath.Join(root, "runtime")
	if err := os.MkdirAll(filepath.Join(runtimeDir, "networks", "home-test"), 0o700); err != nil {
		t.Fatal(err)
	}
	peer := platform.PeerState{PublicKey: "peer-public", AllowedIPs: []string{"10.80.0.2/32"}}
	closeServer, err := local.Serve(context.Background(), runtimeDir, local.Operations{
		NetworkID: "home-test",
		Snapshot: func(context.Context) (platform.Snapshot, error) {
			return platform.Snapshot{NetworkID: "home-test", InterfaceName: "pm-home-test", ListenPort: 51820, State: "connected", Peers: []platform.PeerState{peer}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer closeServer()

	var out, stderr bytes.Buffer
	code := execute(context.Background(), []string{"wg", "--json", "--runtime-dir", runtimeDir}, &out, &stderr, platform.AndroidVPN())
	var peers []platform.PeerState
	if code != 0 || stderr.Len() != 0 || json.Unmarshal(out.Bytes(), &peers) != nil || len(peers) != 1 || peers[0].PublicKey != peer.PublicKey {
		t.Fatalf("Android wg output: code=%d stdout=%s stderr=%s", code, out.String(), stderr.String())
	}
}

func TestAndroidVPNStatusFallsBackWhenNoLocalDaemonRuns(t *testing.T) {
	called := false
	want := platform.Snapshot{State: "connected"}
	snapshot, err := readAndroidVPNSnapshot(context.Background(), paths.Layout{RuntimeDir: filepath.Join(t.TempDir(), "runtime")}, func(context.Context) (platform.Snapshot, error) {
		called = true
		return want, nil
	})
	if err != nil || !called || snapshot.State != want.State {
		t.Fatalf("Android companion fallback snapshot = %#v, %v; called=%t", snapshot, err, called)
	}
}

func TestStatusWatchConsoleRequiresInteractiveTerminal(t *testing.T) {
	code, _, stderr := invoke(t, "status", "--watch", "--color", "never")
	if code == 0 || !strings.Contains(stderr, "use --json for a snapshot stream") {
		t.Fatalf("expected non-interactive watch guidance, got code=%d stderr=%q", code, stderr)
	}
}

func TestStatusWatchViewportScrollsToLaterPeers(t *testing.T) {
	model := statusWatchModel{
		interval: time.Second,
		width:    100,
		height:   10,
		updated:  time.Now(),
		snapshot: platform.Snapshot{NetworkID: "watch-test", InterfaceName: "pm-test", State: "running", Peers: []platform.PeerState{
			{PublicKey: "peer-a", AllowedIPs: []string{"10.0.0.1/32"}},
			{PublicKey: "peer-b", AllowedIPs: []string{"10.0.0.2/32"}},
			{PublicKey: "peer-c", AllowedIPs: []string{"10.0.0.3/32"}},
			{PublicKey: "peer-d", AllowedIPs: []string{"10.0.0.4/32"}},
			{PublicKey: "peer-e", AllowedIPs: []string{"10.0.0.5/32"}},
			{PublicKey: "peer-f", AllowedIPs: []string{"10.0.0.6/32"}},
		}},
	}
	if view := model.View().Content; !strings.Contains(view, "Network") || !strings.Contains(view, "q to quit") {
		t.Fatalf("initial view omitted status summary or footer: %s", view)
	}
	updated, _ := model.Update(tea.KeyPressMsg{Code: tea.KeyEnd})
	view := updated.(statusWatchModel).View().Content
	if !strings.Contains(view, "peer-f") || strings.Contains(view, "peer-a") {
		t.Fatalf("end key did not scroll to the last peer: %s", view)
	}
}

func TestStatusExplainsMissingSavedConfiguration(t *testing.T) {
	root := t.TempDir()
	layout := paths.Layout{ConfigDir: filepath.Join(root, "config")}
	for _, runtimeErr := range []error{local.ErrNotReachable, errRuntimeUnavailable} {
		err := explainMissingAgentConfig(layout, "test-network", runtimeErr)
		if !strings.Contains(err.Error(), "no saved agent configuration") {
			t.Fatalf("status without configuration = %v", err)
		}
	}
	if err := os.Mkdir(layout.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(layout.ConfigDir, "test-network.yaml"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := explainMissingAgentConfig(layout, "test-network", errRuntimeUnavailable); got != errRuntimeUnavailable {
		t.Fatalf("status with saved configuration = %v, want missing runtime", got)
	}
}
