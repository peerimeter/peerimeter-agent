package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
	"github.com/peerimeter/peerimeter-agent/internal/paths"
	"github.com/peerimeter/peerimeter-agent/internal/secret"
)

func TestDaemonRecoveryClientReloadsRotatedCredential(t *testing.T) {
	authorization := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authorization <- r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"version":1,"id":"network-a","name":"A","cidr":"10.80.0.0/24"}`)
	}))
	defer server.Close()
	stateDir := t.TempDir()
	if err := saveManagedNetworkMetadata(stateDir, managedNetworkMetadata{Version: 1, APIURL: server.URL, NetworkID: "network-a", NodeID: "agent-a", CLIManaged: true}); err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(stateDir, "managed", "network-a.token")
	if err := saveManagedToken(tokenPath, "pmcli_old"); err != nil {
		t.Fatal(err)
	}
	layout := paths.Layout{StateDir: stateDir}
	oldClient, err := managedServiceClient(serviceConfigOptions{networkID: "network-a"}, layout)
	if err != nil {
		t.Fatal(err)
	}
	recovery := daemonRecovery{client: oldClient}
	if err := secret.ReplaceProtectedText(tokenPath, "pmcli_new"); err != nil {
		t.Fatal(err)
	}
	if err := refreshDaemonRecoveryClient(&recovery, serviceConfigOptions{networkID: "network-a"}, layout); err != nil {
		t.Fatal(err)
	}
	if _, err := recovery.client.GetNetwork(context.Background(), "network-a"); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-authorization:
		if got != "Bearer pmcli_new" {
			t.Fatalf("recovery request authorization = %q, want rotated credential", got)
		}
	case <-time.After(time.Second):
		t.Fatal("recovery request authorization was not captured")
	}
}

func TestManagedMetadataInterimSavePreservesPendingCLIOwnership(t *testing.T) {
	stateDir := t.TempDir()
	initial := managedNetworkMetadata{Version: 1, APIURL: "https://api.example.test", NetworkID: "network-a", NodeID: "agent-a", CLIManaged: true, CLIDeviceID: "device-a", CLICredentialID: "credential-a", CLIPending: true, CLIKeyOwned: true, CLIConfigOwned: true, CLIKeyFingerprint: strings.Repeat("a", 64), CLIConfigFingerprint: strings.Repeat("b", 64)}
	if err := saveManagedNetworkMetadata(stateDir, initial); err != nil {
		t.Fatal(err)
	}
	if err := saveManagedNetworkMetadata(stateDir, managedNetworkMetadata{Version: 1, APIURL: initial.APIURL, NetworkID: initial.NetworkID, NodeID: initial.NodeID}); err != nil {
		t.Fatal(err)
	}
	got, err := readManagedNetworkMetadata(stateDir, initial.NetworkID)
	if err != nil {
		t.Fatal(err)
	}
	if !got.CLIManaged || !got.CLIPending || got.CLIDeviceID != initial.CLIDeviceID || got.CLICredentialID != initial.CLICredentialID || !got.CLIKeyOwned || !got.CLIConfigOwned || got.CLIKeyFingerprint != initial.CLIKeyFingerprint || got.CLIConfigFingerprint != initial.CLIConfigFingerprint {
		t.Fatalf("interim metadata lost browser enrollment state: %#v", got)
	}
}

func TestSyncConfigPathMatchesRunningAgent(t *testing.T) {
	runtimePath := filepath.Join(t.TempDir(), "active.yaml")
	if err := os.WriteFile(runtimePath, []byte("version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var err error
	runtimePath, err = filepath.EvalSymlinks(runtimePath)
	if err != nil {
		t.Fatal(err)
	}
	got, err := syncConfigPath("", runtimePath)
	if err != nil || got != runtimePath {
		t.Fatalf("syncConfigPath() = %q, %v; want %q", got, err, runtimePath)
	}
	got, err = syncConfigPath(runtimePath, runtimePath)
	if err != nil || got != runtimePath {
		t.Fatalf("syncConfigPath(explicit active path) = %q, %v", got, err)
	}
	otherPath := filepath.Join(t.TempDir(), "other.yaml")
	if err := os.WriteFile(otherPath, []byte("version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := syncConfigPath(otherPath, runtimePath); err == nil {
		t.Fatal("syncConfigPath accepted a file other than the running agent's configuration")
	}
	if _, err := syncConfigPath("", ""); err == nil {
		t.Fatal("syncConfigPath accepted an unknown running configuration path")
	}
}

func TestWriteConfigFileUsesPrivateMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pulled.yaml")
	if err := writeConfigFile(path, []byte("version: 1\n")); err != nil {
		t.Fatal(err)
	}
	if err := writeConfigFile(path, []byte("version: 1\nname: updated\n")); err != nil {
		t.Fatalf("replace existing config: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "version: 1\nname: updated\n" {
		t.Fatalf("pulled file = %q, %v", data, err)
	}
	if mode := mustStat(t, path).Mode().Perm(); runtime.GOOS != "windows" && mode != 0600 {
		t.Fatalf("file permissions = %04o, want 0600", mode)
	}
	if _, err := secret.ReadProtectedText(path, 1<<20); err != nil {
		t.Fatalf("pulled file failed protected ACL/permission validation: %v", err)
	}
}

func TestPrivateConfigTempFileIsProtectedBeforeWrite(t *testing.T) {
	f, path, err := createPrivateConfigTempFile(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(path)
	defer f.Close()
	if err := secret.VerifyProtectedFile(f); err != nil {
		t.Fatalf("temporary file is not private before writing: %v", err)
	}
}

func mustStat(t *testing.T, path string) os.FileInfo {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func TestManagedNetworkReadErrorsIncludeSafeDebugContext(t *testing.T) {
	managedDir := filepath.Join(t.TempDir(), "managed")
	err := managedNetworkDirectoryError(managedDir, os.ErrPermission)
	if err == nil || err.Error() != "cannot read managed network credentials" {
		t.Fatalf("managed network directory error = %v", err)
	}
	resource, detail, ok := diagnostic.Resource(err)
	if !ok || resource != managedDir || !strings.Contains(detail, "operation=read_directory") || !strings.Contains(detail, "reason=permission_denied") {
		t.Fatalf("managed network directory diagnostic = %q, %q, %v", resource, detail, ok)
	}
	if got := managedReadReason(errors.New("unexpected filesystem failure")); got != "filesystem_error" {
		t.Fatalf("managedReadReason() = %q, want filesystem_error", got)
	}
}

func TestManagedMetadataDecodeErrorDoesNotExposeYAMLValues(t *testing.T) {
	stateDir := t.TempDir()
	managedDir := filepath.Join(stateDir, "managed")
	if err := os.Mkdir(managedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	metadataPath := filepath.Join(managedDir, "home.yaml")
	if err := os.WriteFile(metadataPath, []byte("version: [PRIVATE-YAML-VALUE\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := readManagedNetworkMetadata(stateDir, "home")
	if err == nil || err.Error() != "managed service metadata is invalid; rejoin this network" {
		t.Fatalf("readManagedNetworkMetadata() error = %v", err)
	}
	if strings.Contains(err.Error(), "PRIVATE-YAML-VALUE") {
		t.Fatalf("metadata error leaked a YAML value: %v", err)
	}
	resource, detail, ok := diagnostic.Resource(err)
	if !ok || resource != metadataPath || detail != "operation=decode" {
		t.Fatalf("metadata diagnostic = %q, %q, %v", resource, detail, ok)
	}
}

func TestManagedMetadataReadErrorIncludesPathWithoutSecret(t *testing.T) {
	stateDir := t.TempDir()
	metadataPath := filepath.Join(stateDir, "managed", "home.yaml")
	_, err := readManagedNetworkMetadata(stateDir, "home")
	if err == nil || strings.Contains(err.Error(), metadataPath) {
		t.Fatalf("metadata read error should stay concise: %v", err)
	}
	resource, detail, ok := diagnostic.Resource(err)
	if !ok || resource != metadataPath || detail != "operation=read; reason=missing_or_unsafe_file" {
		t.Fatalf("metadata diagnostic = %q, %q, %v", resource, detail, ok)
	}
}

func TestManagedCredentialReadErrorIncludesPathWithoutToken(t *testing.T) {
	stateDir := t.TempDir()
	tokenPath := filepath.Join(stateDir, "managed", "home.token")
	_, err := managedServiceClient(serviceConfigOptions{networkID: "home", apiURL: "https://service.example"}, paths.Layout{StateDir: stateDir})
	if err == nil || err.Error() != "managed network credential is missing or unreadable; authorize this network again" || strings.Contains(err.Error(), tokenPath) {
		t.Fatalf("credential read error should stay concise: %v", err)
	}
	resource, detail, ok := diagnostic.Resource(err)
	if !ok || resource != tokenPath || detail != "operation=read; reason=missing_or_unsafe_file" {
		t.Fatalf("credential diagnostic = %q, %q, %v", resource, detail, ok)
	}
}
