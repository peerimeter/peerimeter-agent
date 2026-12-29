package cli

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/logging"
	"github.com/peerimeter/peerimeter-agent/internal/paths"
)

func TestDaemonSyncIntervalDefaultsToFiveMinutes(t *testing.T) {
	if defaultDaemonSyncInterval != 5*time.Minute {
		t.Fatalf("default sync interval = %s; want 5m", defaultDaemonSyncInterval)
	}
}

func TestLogChangedDaemonConfigWarningsSuppressesUnchangedErrors(t *testing.T) {
	var output bytes.Buffer
	previousLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, nil)))
	defer slog.SetDefault(previousLogger)

	previous := make(map[string]string)
	warnings := map[string]daemonConfigWarning{
		"scan": {message: "could not scan network configurations", err: errors.New("permission denied")},
	}
	logChangedDaemonConfigWarnings(previous, warnings)
	logChangedDaemonConfigWarnings(previous, warnings)
	if got := strings.Count(output.String(), "could not scan network configurations"); got != 1 {
		t.Fatalf("unchanged scan warning count = %d; want 1; output = %q", got, output.String())
	}

	warnings["scan"] = daemonConfigWarning{message: "could not scan network configurations", err: errors.New("directory unavailable")}
	logChangedDaemonConfigWarnings(previous, warnings)
	logChangedDaemonConfigWarnings(previous, nil)
	logChangedDaemonConfigWarnings(previous, warnings)
	if got := strings.Count(output.String(), "could not scan network configurations"); got != 3 {
		t.Fatalf("changed and recovered scan warning count = %d; want 3; output = %q", got, output.String())
	}
}

func TestDaemonSyncArgsTargetActiveNetworkAndCarryDirectoryOverrides(t *testing.T) {
	got := daemonSyncArgs(paths.Options{ConfigDir: "/config", StateDir: "/state", RuntimeDir: "/runtime"}, "network-1", false)
	want := []string{"sync", "--network-id", "network-1", "--config-dir", "/config", "--state-dir", "/state", "--runtime-dir", "/runtime"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("daemonSyncArgs() = %#v; want %#v", got, want)
	}
	localOnly := daemonSyncArgs(paths.Options{}, "", false)
	if !reflect.DeepEqual(localOnly, []string{"sync"}) {
		t.Fatalf("daemonSyncArgs() without a joined network = %#v; want local sync", localOnly)
	}
}

func TestDaemonSyncOptionsFindsSudoNetworkAlongsideSystemNetworks(t *testing.T) {
	rootStateDir := t.TempDir()
	sudoStateDir := t.TempDir()
	writeManagedToken(t, rootStateDir, "system-network")
	writeManagedToken(t, sudoStateDir, "user-network")
	layout := paths.Layout{StateDir: rootStateDir}

	options, joined, err := daemonSyncOptions(layout, paths.Options{}, "user-network", sudoStateDir, false)
	if err != nil {
		t.Fatal(err)
	}
	if !joined || options.StateDir != sudoStateDir {
		t.Fatalf("daemonSyncOptions() = %#v, %t; want sudo state %q and joined", options, joined, sudoStateDir)
	}

	options, joined, err = daemonSyncOptions(layout, paths.Options{StateDir: rootStateDir}, "user-network", sudoStateDir, false)
	if err != nil {
		t.Fatal(err)
	}
	if joined || options.StateDir != rootStateDir {
		t.Fatalf("explicit state directory was not respected: %#v, %t", options, joined)
	}

	writeManagedToken(t, rootStateDir, "same-network")
	writeManagedToken(t, sudoStateDir, "same-network")
	options, joined, err = daemonSyncOptions(layout, paths.Options{}, "same-network", sudoStateDir, true)
	if err != nil {
		t.Fatal(err)
	}
	if !joined || options.StateDir != sudoStateDir {
		t.Fatalf("sudo config selected root enrollment: %#v, %t", options, joined)
	}
}

func writeManagedToken(t *testing.T, stateDir, networkID string) {
	t.Helper()
	managedDir := filepath.Join(stateDir, "managed")
	if err := os.MkdirAll(managedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(managedDir, networkID+".token"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestDaemonSyncResultUsesTimestampedInfoLog(t *testing.T) {
	var output bytes.Buffer
	handler, err := logging.NewDaemonHandler("console", &output)
	if err != nil {
		t.Fatal(err)
	}
	previous := slog.Default()
	slog.SetDefault(slog.New(handler))
	defer slog.SetDefault(previous)

	if err := logDaemonSyncResult("Synced 1 network and 3 peers: home.\n"); err != nil {
		t.Fatal(err)
	}
	line := output.String()
	if !strings.Contains(line, " INFO Synced 1 network and 3 peers: home.\n") {
		t.Fatalf("daemon sync log = %q; want timestamped INFO summary", line)
	}
	timestamp, _, _ := strings.Cut(line, " ")
	if _, err := time.Parse(time.RFC3339, timestamp); err != nil {
		t.Fatalf("daemon sync log timestamp %q is not RFC3339: %v", timestamp, err)
	}
}

func TestDaemonSyncResultRejectsEmptyOutput(t *testing.T) {
	if err := logDaemonSyncResult(" \n"); err == nil {
		t.Fatal("logDaemonSyncResult() should reject an empty summary")
	}
}

func TestPeriodicSyncRepeatsAndStopsWithContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	calls := make(chan struct{}, 4)
	done := make(chan struct{})
	go func() {
		runPeriodicSync(ctx, 10*time.Millisecond, func(context.Context) error {
			calls <- struct{}{}
			return errors.New("temporary failure")
		})
		close(done)
	}()
	for i := 0; i < 2; i++ {
		select {
		case <-calls:
		case <-time.After(time.Second):
			t.Fatal("periodic sync did not run")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("periodic sync did not stop after cancellation")
	}
}

func TestPeriodicSyncRunsImmediately(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	calls := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		runPeriodicSync(ctx, time.Hour, func(context.Context) error {
			calls <- struct{}{}
			return nil
		})
		close(done)
	}()

	select {
	case <-calls:
	case <-time.After(time.Second):
		cancel()
		t.Fatal("periodic sync did not run immediately")
	}

	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("periodic sync did not stop after cancellation")
	}
}
