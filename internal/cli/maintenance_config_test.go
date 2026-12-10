package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveManagedMaintenanceConfigPath(t *testing.T) {
	stateDir := t.TempDir()
	configPath := writeManagedMaintenanceConfig(t, stateDir, "network-a")

	got, err := resolveManagedMaintenanceConfigPath("/var/lib/peerimeter-agent/pm-support.conf", stateDir, []string{"network-a"}, "")
	if err != nil {
		t.Fatalf("resolveManagedMaintenanceConfigPath() error = %v", err)
	}
	if got != configPath {
		t.Fatalf("resolveManagedMaintenanceConfigPath() = %q, want %q", got, configPath)
	}
}

func TestResolveManagedMaintenanceConfigPathRequiresSelectionForMultipleNetworks(t *testing.T) {
	stateDir := t.TempDir()
	writeManagedMaintenanceConfig(t, stateDir, "network-a")
	writeManagedMaintenanceConfig(t, stateDir, "network-b")

	_, err := resolveManagedMaintenanceConfigPath("/var/lib/peerimeter-agent/pm-support.conf", stateDir, []string{"network-a", "network-b"}, "")
	if err == nil || !strings.Contains(err.Error(), "pass --network-id") {
		t.Fatalf("resolveManagedMaintenanceConfigPath() error = %v, want network selection guidance", err)
	}
}

func TestResolveManagedMaintenanceConfigPathUsesSelectedNetwork(t *testing.T) {
	stateDir := t.TempDir()
	writeManagedMaintenanceConfig(t, stateDir, "network-a")
	want := writeManagedMaintenanceConfig(t, stateDir, "network-b")

	got, err := resolveManagedMaintenanceConfigPath("/var/lib/peerimeter-agent/pm-support.conf", stateDir, []string{"network-a", "network-b"}, "network-b")
	if err != nil {
		t.Fatalf("resolveManagedMaintenanceConfigPath() error = %v", err)
	}
	if got != want {
		t.Fatalf("resolveManagedMaintenanceConfigPath() = %q, want %q", got, want)
	}
}

func TestResolveManagedMaintenanceConfigPathExplainsMissingConfig(t *testing.T) {
	stateDir := t.TempDir()

	_, err := resolveManagedMaintenanceConfigPath("/var/lib/peerimeter-agent/pm-support.conf", stateDir, []string{"network-a"}, "network-a")
	if err == nil || !strings.Contains(err.Error(), "run `pma sync`") {
		t.Fatalf("resolveManagedMaintenanceConfigPath() error = %v, want sync guidance", err)
	}
}

func TestManagedMaintenanceConfigPathsRejectsNonRegularPath(t *testing.T) {
	stateDir := t.TempDir()
	configPath := managedMaintenanceConfigPath(stateDir, "network-a")
	if err := os.MkdirAll(configPath, 0o700); err != nil {
		t.Fatal(err)
	}

	_, err := managedMaintenanceConfigPaths(stateDir, []string{"network-a"})
	if err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("managedMaintenanceConfigPaths() error = %v, want non-regular file error", err)
	}
}

func writeManagedMaintenanceConfig(t *testing.T, stateDir, networkID string) string {
	t.Helper()
	configPath := managedMaintenanceConfigPath(stateDir, networkID)
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte("[Interface]\nPrivateKey = placeholder\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return configPath
}
