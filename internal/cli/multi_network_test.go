package cli

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/local"
	"github.com/peerimeter/peerimeter-agent/internal/paths"
	"github.com/peerimeter/peerimeter-agent/internal/platform"
)

func TestDiscoverManagedConfigsWithoutServiceYAML(t *testing.T) {
	root := t.TempDir()
	layout := paths.Layout{ConfigDir: filepath.Join(root, "config"), StateDir: filepath.Join(root, "state"), RuntimeDir: filepath.Join(root, "runtime")}
	if err := os.MkdirAll(layout.ConfigDir, 0700); err != nil {
		t.Fatal(err)
	}
	for i, id := range []string{"network-a", "network-b"} {
		writeManagedConfigFixture(t, layout, id, 51820+i, []string{configAddress(i)})
	}
	configs, err := discoverManagedConfigs(layout)
	if err != nil {
		t.Fatal(err)
	}
	if len(configs) != 2 || configs[0].networkID != "network-a" || configs[1].networkID != "network-b" {
		t.Fatalf("discoverManagedConfigs() = %#v; want both sorted registered networks", configs)
	}
	if configs[0].path == configs[1].path || configs[0].path != filepath.Join(layout.ConfigDir, "network-a.yaml") {
		t.Fatalf("config paths = %q, %q; want per-network YAML paths", configs[0].path, configs[1].path)
	}
}

func TestDiscoverManagedConfigsPrefersCanonicalFileToServiceAlias(t *testing.T) {
	root := t.TempDir()
	layout := paths.Layout{ConfigDir: filepath.Join(root, "config"), StateDir: filepath.Join(root, "state"), RuntimeDir: filepath.Join(root, "runtime")}
	if err := os.MkdirAll(layout.ConfigDir, 0700); err != nil {
		t.Fatal(err)
	}
	writeManagedConfigFixture(t, layout, "team", 51820, []string{"10.80.0.1/32"})
	legacy := config.Config{Version: 1, Mode: "static", Network: config.Network{ID: "team", Name: "old snapshot"}, Interface: config.Interface{PrivateKeyFile: filepath.Join(layout.ConfigDir, "team.key"), Address: []string{"10.80.0.2/32"}, ListenPort: 51821}}
	data, err := config.MarshalYAML(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(layout.ConfigDir, "service.yaml"), data, 0600); err != nil {
		t.Fatal(err)
	}
	configs, err := discoverManagedConfigs(layout)
	if err != nil || len(configs) != 1 || configs[0].path != filepath.Join(layout.ConfigDir, "team.yaml") {
		t.Fatalf("discoverManagedConfigs() = %#v, %v; want canonical team.yaml", configs, err)
	}
}

func TestNetworkProfilesHaveDistinctStateAndRuntime(t *testing.T) {
	base := paths.Layout{ConfigDir: "/config", StateDir: "/state", RuntimeDir: "/runtime"}
	a := networkLayout(base, "network-a")
	b := networkLayout(base, "network-b")
	if a.StateDir == b.StateDir || a.RuntimeDir == b.RuntimeDir || a.ConfigDir != b.ConfigDir {
		t.Fatalf("network layouts are not isolated: %#v %#v", a, b)
	}
}

func TestValidateNetworkConflictsRejectsDuplicatePortsAndRoutes(t *testing.T) {
	a := managedConfig{networkID: "network-a", config: config.Config{Network: config.Network{ID: "network-a", Name: "first"}, Interface: config.Interface{ListenPort: 51820}, Peers: []config.Peer{{AllowedIPs: []string{"10.80.0.2/32"}}}}}
	b := managedConfig{networkID: "network-b", config: config.Config{Network: config.Network{ID: "network-b", Name: "second"}, Interface: config.Interface{ListenPort: 51820}, Peers: []config.Peer{{AllowedIPs: []string{"10.80.0.3/32"}}}}}
	if err := validateNetworkConflicts([]managedConfig{a, b}, paths.Layout{}); err == nil {
		t.Fatal("duplicate listen ports were accepted")
	}
	b.config.Interface.ListenPort++
	b.config.Peers[0].AllowedIPs = []string{"10.80.0.2/32"}
	if err := validateNetworkConflicts([]managedConfig{a, b}, paths.Layout{}); err == nil {
		t.Fatal("overlapping peer routes were accepted")
	}
}

func TestValidateNetworkConflictsUsesPersistedInterfaceName(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux interface names are platform-specific")
	}
	layout := paths.Layout{StateDir: t.TempDir()}
	stateLayout := networkLayout(layout, "network-a")
	guard, err := local.Acquire(stateLayout.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := guard.InterfaceChoice("network-a", "old display name", "shared-name"); err != nil {
		_ = guard.Close()
		t.Fatal(err)
	}
	if err := guard.Close(); err != nil {
		t.Fatal(err)
	}
	configs := []managedConfig{
		{networkID: "network-a", profileScoped: true, config: config.Config{Network: config.Network{ID: "network-a", Name: "old display name"}, Interface: config.Interface{ListenPort: 51820}}},
		{networkID: "network-b", profileScoped: true, config: config.Config{Network: config.Network{ID: "network-b", Name: "shared-name"}, Interface: config.Interface{ListenPort: 51821}}},
	}
	if err := validateNetworkConflicts(configs, layout); err == nil || !strings.Contains(err.Error(), `use the same Linux interface name "shared-name"`) {
		t.Fatalf("validateNetworkConflicts() error = %v; want persisted interface-name conflict", err)
	}
}

func TestRunManagedConfigsRequiresNetworkForInterfaceOverride(t *testing.T) {
	configs := []managedConfig{{networkID: "network-a"}, {networkID: "network-b"}}
	err := runManagedConfigs(managedConfigsRunOptions{ctx: context.Background(), commandName: "run", override: "wg-test", layout: paths.Layout{}, configs: configs, out: io.Discard, backend: rejectBackend{}})
	if err == nil || err.Error() != "--interface requires selecting one network with --network" {
		t.Fatalf("runManagedConfigs() error = %v", err)
	}
}

func TestAllocateListenPortPreservesExistingAndFindsRandomFreePort(t *testing.T) {
	root := t.TempDir()
	layout := paths.Layout{ConfigDir: filepath.Join(root, "config"), StateDir: filepath.Join(root, "state"), RuntimeDir: filepath.Join(root, "runtime")}
	if err := os.MkdirAll(layout.ConfigDir, 0700); err != nil {
		t.Fatal(err)
	}
	writeManagedConfigFixture(t, layout, "network-a", 51820, []string{configAddress(0)})
	writeManagedConfigFixture(t, layout, "network-b", 51821, []string{configAddress(1)})
	port, err := allocateListenPort(layout.ConfigDir, layout.StateDir, "network-c")
	if err != nil || port == 0 || port == 51820 || port == 51821 {
		t.Fatalf("allocateListenPort() = %d, %v; want an unassigned random port", port, err)
	}
	port, err = allocateListenPort(layout.ConfigDir, layout.StateDir, "network-a")
	if err != nil || port != 51820 {
		t.Fatalf("allocateListenPort() existing = %d, %v; want 51820", port, err)
	}
}

func TestStatusAndStopDefaultToEveryConfiguredNetwork(t *testing.T) {
	tempDir := os.TempDir()
	if runtime.GOOS != "windows" {
		tempDir = "/tmp"
	}
	root, err := os.MkdirTemp(tempDir, "pma-multi-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	layout := paths.Layout{ConfigDir: filepath.Join(root, "config"), StateDir: filepath.Join(root, "state"), RuntimeDir: filepath.Join(root, "runtime")}
	if err := os.MkdirAll(layout.ConfigDir, 0700); err != nil {
		t.Fatal(err)
	}
	var stopped [2]atomic.Int32
	var closers []func() error
	for i, id := range []string{"network-a", "network-b"} {
		writeManagedConfigFixture(t, layout, id, 51820+i, []string{configAddress(i)})
		runtimeDir := networkLayout(layout, id).RuntimeDir
		index := i
		closeServer, err := local.Serve(context.Background(), runtimeDir, local.Operations{
			Snapshot: func(context.Context) (platform.Snapshot, error) {
				return platform.Snapshot{NetworkID: id, InterfaceName: "pm-" + id, Peers: []platform.PeerState{}}, nil
			},
			Stop: func() { stopped[index].Add(1) },
		})
		if err != nil {
			t.Fatal(err)
		}
		closers = append(closers, closeServer)
	}
	t.Cleanup(func() {
		for _, closeServer := range closers {
			_ = closeServer()
		}
	})
	code, output, stderr := invoke(t, "status", "--config-dir", layout.ConfigDir, "--state-dir", layout.StateDir, "--runtime-dir", layout.RuntimeDir, "--json")
	var result networkSnapshots
	if code != 0 || stderr != "" || json.Unmarshal([]byte(output), &result) != nil || len(result.Networks) != 2 {
		t.Fatalf("all-network status = %d %q %q; want two snapshots", code, output, stderr)
	}
	code, output, stderr = invoke(t, "status", "--config-dir", layout.ConfigDir, "--state-dir", layout.StateDir, "--runtime-dir", layout.RuntimeDir, "--network", "network-b", "--json")
	var selected platform.Snapshot
	if code != 0 || stderr != "" || json.Unmarshal([]byte(output), &selected) != nil || selected.NetworkID != "network-b" {
		t.Fatalf("selected-network status = %d %q %q; want network-b snapshot", code, output, stderr)
	}
	code, output, stderr = invoke(t, "stop", "--config-dir", layout.ConfigDir, "--state-dir", layout.StateDir, "--runtime-dir", layout.RuntimeDir, "--network", "network-b")
	if code != 0 || stderr != "" || stopped[0].Load() != 0 || stopped[1].Load() != 1 {
		t.Fatalf("selected-network stop = %d %q %q; stopped callbacks = %d, %d", code, output, stderr, stopped[0].Load(), stopped[1].Load())
	}
	code, output, stderr = invoke(t, "stop", "--config-dir", layout.ConfigDir, "--state-dir", layout.StateDir, "--runtime-dir", layout.RuntimeDir)
	if code != 0 || stderr != "" || !strings.Contains(output, "Network count") || stopped[0].Load() != 1 || stopped[1].Load() != 2 {
		t.Fatalf("all-network stop = %d %q %q; stopped callbacks = %d, %d", code, output, stderr, stopped[0].Load(), stopped[1].Load())
	}
}

func TestStatusIgnoresEmptyRuntimeProfilesAndKeepsRunningNetworksVisible(t *testing.T) {
	tempDir := os.TempDir()
	if runtime.GOOS != "windows" {
		tempDir = "/tmp"
	}
	root, err := os.MkdirTemp(tempDir, "pma-partial-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	layout := paths.Layout{ConfigDir: filepath.Join(root, "config"), StateDir: filepath.Join(root, "state"), RuntimeDir: filepath.Join(root, "runtime")}
	stoppedRuntime := networkLayout(layout, "network-a").RuntimeDir
	if err := os.MkdirAll(stoppedRuntime, 0700); err != nil {
		t.Fatal(err)
	}
	runningRuntime := networkLayout(layout, "network-b").RuntimeDir
	closeServer, err := local.Serve(context.Background(), runningRuntime, local.Operations{
		Snapshot: func(context.Context) (platform.Snapshot, error) {
			return platform.Snapshot{NetworkID: "network-b", NetworkName: "network-b", InterfaceName: "pm-network-b", Peers: []platform.PeerState{}}, nil
		},
		Stop: func() {},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = closeServer() })
	args := []string{"--config-dir", layout.ConfigDir, "--state-dir", layout.StateDir, "--runtime-dir", layout.RuntimeDir}
	code, output, stderr := invoke(t, append([]string{"status"}, args...)...)
	if code != 0 || !strings.Contains(output, "network-b") || stderr != "" {
		t.Fatalf("status with an empty runtime profile = %d %q %q; want network-b data without a stale-profile error", code, output, stderr)
	}
	code, output, stderr = invoke(t, append([]string{"wg"}, append(args, "--json")...)...)
	if code != 0 || output != "[]\n" || stderr != "" {
		t.Fatalf("wg JSON with an empty runtime profile = %d %q %q; want empty peers without a stale-profile error", code, output, stderr)
	}
	code, _, stderr = invoke(t, append([]string{"stop"}, args...)...)
	if code == 0 || !strings.Contains(stderr, "network-a") || !strings.Contains(stderr, local.ErrNotReachable.Error()) {
		t.Fatalf("partial stop = %d %q; want network-a control failure", code, stderr)
	}
}

func writeManagedConfigFixture(t *testing.T, layout paths.Layout, id string, port int, addresses []string) {
	t.Helper()
	tokenDir := filepath.Join(layout.StateDir, "managed")
	if err := os.MkdirAll(tokenDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tokenDir, id+".token"), []byte("token"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{Version: 1, Mode: "static", Network: config.Network{ID: id, Name: id}, Interface: config.Interface{PrivateKeyFile: filepath.Join(layout.ConfigDir, id+".key"), Address: addresses, ListenPort: port}}
	data, err := config.MarshalYAML(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(layout.ConfigDir, id+".yaml"), data, 0600); err != nil {
		t.Fatal(err)
	}
}

func configAddress(index int) string {
	return []string{"10.80.0.1/32", "10.80.0.2/32"}[index%2]
}

func TestDiscoverManagedConfigsReportsActionableFileRecovery(t *testing.T) {
	root := t.TempDir()
	layout := paths.Layout{
		ConfigDir:  filepath.Join(root, "config"),
		StateDir:   filepath.Join(root, "state"),
		RuntimeDir: filepath.Join(root, "runtime"),
	}
	if err := os.MkdirAll(layout.ConfigDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(layout.StateDir, "managed"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(layout.StateDir, "managed", "network-a.token"), []byte("token"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := discoverManagedConfigs(layout)
	if err == nil || !strings.Contains(err.Error(), "network-a.yaml") || !strings.Contains(err.Error(), "peerimeter-agent sync --network-id network-a") || !strings.Contains(err.Error(), "peerimeter-agent leave network-a --local-only") || !strings.Contains(err.Error(), "--config-dir") {
		t.Fatalf("missing registered network error = %v", err)
	}

	writeManagedConfigFixture(t, layout, "network-a", 51820, []string{"10.80.0.1/32"})
	wrongPath := filepath.Join(layout.ConfigDir, "wrong-name.yaml")
	if err := os.Rename(filepath.Join(layout.ConfigDir, "network-a.yaml"), wrongPath); err != nil {
		t.Fatal(err)
	}
	_, err = discoverManagedConfigs(layout)
	if err == nil || !strings.Contains(err.Error(), "wrong-name.yaml") || !strings.Contains(err.Error(), "network-a.yaml") {
		t.Fatalf("filename mismatch error = %v", err)
	}

	dupErr := duplicateConfigError("network-a", filepath.Join(layout.ConfigDir, "network-a.yaml"), filepath.Join(layout.ConfigDir, "extra.yaml"), "extra.yaml")
	if dupErr == nil || !strings.Contains(dupErr.Error(), "network-a.yaml") || !strings.Contains(dupErr.Error(), "extra.yaml") || !strings.Contains(dupErr.Error(), "remove or merge") {
		t.Fatalf("duplicateConfigError() = %v", dupErr)
	}
}
