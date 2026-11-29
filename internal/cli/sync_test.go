package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/peerimeter/peerimeter-agent/internal/paths"
)

func TestWriteSyncResultUsesSingleLineSummary(t *testing.T) {
	var output bytes.Buffer
	if err := writeSyncResult(&output, false, []string{"home", "work"}, 3); err != nil {
		t.Fatal(err)
	}
	if got, want := output.String(), "Synced 2 networks and 3 peers: home, work.\n"; got != want {
		t.Fatalf("sync summary = %q, want %q", got, want)
	}
}

func TestWriteSyncResultIncludesPeerCountInJSON(t *testing.T) {
	var output bytes.Buffer
	if err := writeSyncResult(&output, true, []string{"home"}, 3); err != nil {
		t.Fatal(err)
	}
	var result map[string]any
	if err := json.Unmarshal(output.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result["state"] != "reconciled" || result["peer_count"] != float64(3) {
		t.Fatalf("sync result = %#v", result)
	}
}

func TestSelectManagedNetwork(t *testing.T) {
	stateDir := t.TempDir()
	tokenDir := filepath.Join(stateDir, "managed")
	if err := os.MkdirAll(tokenDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeToken := func(id string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(tokenDir, id+".token"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	writeToken("network-a")
	t.Run("one network is selected by default", func(t *testing.T) {
		got, err := selectManagedNetworkIDs([]string{"network-a"}, "")
		if err != nil || !reflect.DeepEqual(got, []string{"network-a"}) {
			t.Fatalf("selectManagedNetworkIDs() = %#v, %v; want network-a", got, err)
		}
	})
	writeToken("network-b")
	t.Run("all networks are selected by default", func(t *testing.T) {
		got, err := selectManagedNetworkIDs([]string{"network-a", "network-b"}, "")
		if err != nil || !reflect.DeepEqual(got, []string{"network-a", "network-b"}) {
			t.Fatalf("selectManagedNetworkIDs() = %#v, %v; want both networks", got, err)
		}
	})
	t.Run("unknown explicit network is rejected", func(t *testing.T) {
		_, err := selectManagedNetworkIDs([]string{"network-a", "network-b"}, "network-c")
		if err == nil || err.Error() != "no saved credential found for --network-id" {
			t.Fatalf("selectManagedNetworkIDs() error = %v", err)
		}
	})
}

func TestSyncRejectsNetworkSelectionWithoutSavedCredentials(t *testing.T) {
	root := t.TempDir()
	app := &application{out: io.Discard}
	err := runSync(context.Background(), app, syncOptions{networkID: "network-missing", dirs: paths.Options{
		ConfigDir:  filepath.Join(root, "config"),
		StateDir:   filepath.Join(root, "state"),
		RuntimeDir: filepath.Join(root, "runtime"),
	}})
	if err == nil || err.Error() != "no joined network credentials found; run join before syncing Service API peers" {
		t.Fatalf("runSync() error = %v; want missing joined credential error", err)
	}
}

func TestSudoUserStateDir(t *testing.T) {
	home := t.TempDir()
	xdgStateHome := t.TempDir()
	tests := []struct {
		name         string
		home         string
		xdgStateHome string
		want         string
		ok           bool
	}{
		{name: "default state directory", home: home, want: filepath.Join(home, ".local", "state", "peerimeter-agent"), ok: true},
		{name: "custom XDG state directory", home: home, xdgStateHome: xdgStateHome, want: filepath.Join(xdgStateHome, "peerimeter-agent"), ok: true},
		{name: "relative home is rejected", home: "pi", ok: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, ok := sudoUserStateDir(test.home, test.xdgStateHome)
			if got != test.want || ok != test.ok {
				t.Fatalf("sudoUserStateDir(%q, %q) = %q, %t; want %q, %t", test.home, test.xdgStateHome, got, ok, test.want, test.ok)
			}
		})
	}
}

func TestSyncStateLayoutFindsSudoUserNetworks(t *testing.T) {
	rootStateDir := t.TempDir()
	sudoStateDir := t.TempDir()
	managedDir := filepath.Join(sudoStateDir, "managed")
	if err := os.MkdirAll(managedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(managedDir, "home-test.token"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	layout := paths.Layout{ConfigDir: t.TempDir(), StateDir: rootStateDir, RuntimeDir: t.TempDir()}

	gotLayout, networks, err := syncStateLayout(layout, false, sudoStateDir)
	if err != nil {
		t.Fatal(err)
	}
	if gotLayout.StateDir != sudoStateDir || !reflect.DeepEqual(networks, []string{"home-test"}) {
		t.Fatalf("syncStateLayout() = state %q, networks %#v; want caller state %q with home-test", gotLayout.StateDir, networks, sudoStateDir)
	}
}
