package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
	"github.com/peerimeter/peerimeter-agent/internal/local"
	"github.com/peerimeter/peerimeter-agent/internal/paths"
	"github.com/peerimeter/peerimeter-agent/internal/platform"
	"github.com/peerimeter/peerimeter-agent/internal/secret"
)

func TestRunLeaveLocalOnlyRemovesLocalEnrollmentWithoutServiceCredentials(t *testing.T) {
	root := t.TempDir()
	layout := paths.Layout{
		ConfigDir:  filepath.Join(root, "config"),
		StateDir:   filepath.Join(root, "state"),
		RuntimeDir: filepath.Join(root, "runtime"),
	}
	if err := os.MkdirAll(layout.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	const networkID = "network-a"
	keyPath := filepath.Join(layout.ConfigDir, networkID+".key")
	privateKey, err := secret.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if err := secret.WriteNew(keyPath, privateKey); err != nil {
		t.Fatal(err)
	}
	managedDir := filepath.Join(layout.StateDir, "managed")
	if err := os.MkdirAll(managedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	stateDir := networkLayout(layout, networkID).StateDir
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ownershipPath := filepath.Join(stateDir, "ownership")
	if err := os.WriteFile(ownershipPath, []byte(strings.Repeat("a", 64)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := saveManagedToken(filepath.Join(managedDir, networkID+".token"), "pmcli_revoked"); err != nil {
		t.Fatal(err)
	}
	if err := saveManagedNetworkMetadata(layout.StateDir, managedNetworkMetadata{
		Version: 1, APIURL: "https://api.example.test", NetworkID: networkID, NodeID: "agent-a",
	}); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{
		Version:   1,
		Mode:      "static",
		Network:   config.Network{ID: networkID, Name: "Network A", CIDR: "10.80.0.0/24"},
		Interface: config.Interface{PrivateKeyFile: keyPath, Address: []string{"10.80.0.2/32"}, ListenPort: 51820},
	}
	data, err := config.MarshalYAML(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeConfigFile(filepath.Join(layout.ConfigDir, networkID+".yaml"), data); err != nil {
		t.Fatal(err)
	}

	var output bytes.Buffer
	if err := runLeave(context.Background(), networkID, "", "", false, true, paths.Options{
		ConfigDir: layout.ConfigDir, StateDir: layout.StateDir, RuntimeDir: layout.RuntimeDir,
	}, &output, false); err != nil {
		t.Fatalf("runLeave(local-only) error = %v", err)
	}
	var result map[string]string
	if err := json.Unmarshal(output.Bytes(), &result); err != nil {
		t.Fatalf("decode leave response: %v", err)
	}
	if result["state"] != "left_local_only" || result["remote_node_record"] != "unknown" || result["network_id"] != networkID || !strings.Contains(result["next_action"], "did not contact the service") {
		t.Fatalf("local-only response = %#v", result)
	}
	for _, path := range []string{
		filepath.Join(layout.ConfigDir, networkID+".yaml"),
		keyPath,
		filepath.Join(managedDir, networkID+".token"),
		filepath.Join(managedDir, networkID+".yaml"),
		ownershipPath,
	} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("local enrollment file %q still exists (err=%v)", path, err)
		}
	}
}

func TestRemoveLeaveDirectoryReportsFailureAndAllowsRetry(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "network-state")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(directory, "unexpected-state")
	if err := os.WriteFile(child, []byte("state"), 0o600); err != nil {
		t.Fatal(err)
	}

	err := removeLeaveDirectory(directory)
	if err == nil || !strings.Contains(err.Error(), "retry leave") {
		t.Fatalf("remove non-empty leave directory error = %v, want actionable retry guidance", err)
	}
	resource, detail, ok := diagnostic.Resource(err)
	if !ok || resource != directory || !strings.Contains(detail, "operation=remove") {
		t.Fatalf("leave cleanup diagnostic = (%q, %q, %t), want directory resource and remove operation", resource, detail, ok)
	}
	if err := os.Remove(child); err != nil {
		t.Fatal(err)
	}
	if err := removeLeaveDirectory(directory); err != nil {
		t.Fatalf("retry removal of empty directory: %v", err)
	}
	if err := removeLeaveDirectory(directory); err != nil {
		t.Fatalf("repeated removal should be idempotent: %v", err)
	}
}

func TestRemoveLeaveDirectoryPreservesPlatformLockFiles(t *testing.T) {
	for _, name := range []string{"agent.lock", "runtime.lock"} {
		t.Run(name, func(t *testing.T) {
			directory := filepath.Join(t.TempDir(), "network-state")
			if err := os.Mkdir(directory, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(directory, name), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := removeLeaveDirectory(directory); err != nil {
				t.Fatalf("preserve platform lock file: %v", err)
			}
			if _, err := os.Stat(directory); err != nil {
				t.Fatalf("directory with a platform lock file was removed: %v", err)
			}
		})
	}
}

func TestLeaveKeyReadErrorPreservesSafeResourceDetails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "managed", "network.revoke")
	err := leaveKeyReadError(path, diagnostic.WithResource(errors.New("protected key is unavailable"), path, "operation=open; reason=permission_denied"))
	if err == nil || !strings.Contains(err.Error(), "self-unregistration key is unavailable") || strings.Contains(err.Error(), path) {
		t.Fatalf("normal leave key error = %v, want safe recovery text without the path", err)
	}
	resource, detail, ok := diagnostic.Resource(err)
	if !ok || resource != path || !strings.Contains(detail, "operation=open") {
		t.Fatalf("leave key diagnostic = (%q, %q, %t), want path and open operation", resource, detail, ok)
	}
}

func TestRunLeaveLocalOnlyHonorsNodeIDOverride(t *testing.T) {
	root := t.TempDir()
	layout := paths.Layout{ConfigDir: filepath.Join(root, "config"), StateDir: filepath.Join(root, "state"), RuntimeDir: filepath.Join(root, "runtime")}
	if err := saveManagedNetworkMetadata(layout.StateDir, managedNetworkMetadata{Version: 1, APIURL: "https://api.example.test", NetworkID: "network-a", NodeID: "agent-a"}); err != nil {
		t.Fatal(err)
	}
	managedDir := filepath.Join(layout.StateDir, "managed")
	if err := saveManagedToken(filepath.Join(managedDir, "network-a.token"), "join-token"); err != nil {
		t.Fatal(err)
	}
	err := runLocalOnlyLeaveWithNodeID(context.Background(), layout, "network-a", managedDir, "agent-b", io.Discard)
	if err == nil || !strings.Contains(err.Error(), "--node-id does not match") {
		t.Fatalf("local-only node ID error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(managedDir, "network-a.token")); err != nil {
		t.Fatalf("mismatched node ID removed enrollment: %v", err)
	}
}

func TestRunLeaveLocalOnlyRetainsConfigWithOnlyRevocationEvidence(t *testing.T) {
	root := t.TempDir()
	layout := paths.Layout{ConfigDir: filepath.Join(root, "config"), StateDir: filepath.Join(root, "state"), RuntimeDir: filepath.Join(root, "runtime")}
	if err := os.MkdirAll(layout.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	const networkID = "revocation-only"
	keyPath := filepath.Join(layout.ConfigDir, networkID+".key")
	key, err := secret.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if err := secret.WriteNew(keyPath, key); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(layout.ConfigDir, networkID+".yaml")
	data, err := config.MarshalYAML(config.Config{Version: 1, Mode: "static", Network: config.Network{ID: networkID, Name: "Offline", CIDR: "10.95.0.0/24"}, Interface: config.Interface{PrivateKeyFile: keyPath, Address: []string{"10.95.0.2/32"}, ListenPort: 51820}})
	if err != nil {
		t.Fatal(err)
	}
	if err := writeConfigFile(configPath, data); err != nil {
		t.Fatal(err)
	}
	managedDir := filepath.Join(layout.StateDir, "managed")
	if err := os.MkdirAll(managedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(managedDir, networkID+".revoke"), []byte("revocation only"), 0o600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := runLocalOnlyLeave(context.Background(), layout, networkID, managedDir, &output); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(configPath); err != nil {
		t.Fatalf("unowned config was removed: %v", err)
	}
	var result map[string]string
	if err := json.Unmarshal(output.Bytes(), &result); err != nil || result["local_config"] != "retained" || !strings.Contains(result["next_action"], "ownership could not be verified") {
		t.Fatalf("revocation-only cleanup = %#v, %v", result, err)
	}
}

func TestRunLeaveLocalOnlyRemovesTokenFromPartialEnrollment(t *testing.T) {
	root := t.TempDir()
	layout := paths.Layout{
		ConfigDir:  filepath.Join(root, "config"),
		StateDir:   filepath.Join(root, "state"),
		RuntimeDir: filepath.Join(root, "runtime"),
	}
	if err := os.MkdirAll(layout.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	managedDir := filepath.Join(layout.StateDir, "managed")
	if err := os.MkdirAll(managedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(managedDir, "network-partial.token")
	if err := saveManagedToken(tokenPath, "pmcli_partial"); err != nil {
		t.Fatal(err)
	}

	var output bytes.Buffer
	if err := runLeave(context.Background(), "network-partial", "", "", false, true, paths.Options{
		ConfigDir: layout.ConfigDir, StateDir: layout.StateDir, RuntimeDir: layout.RuntimeDir,
	}, &output, false); err != nil {
		t.Fatalf("runLeave(local-only) for partial enrollment error = %v", err)
	}
	if _, err := os.Lstat(tokenPath); !os.IsNotExist(err) {
		t.Fatalf("partial enrollment credential still exists (err=%v)", err)
	}
	var result map[string]string
	if err := json.Unmarshal(output.Bytes(), &result); err != nil {
		t.Fatalf("decode leave response: %v", err)
	}
	if result["remote_node_record"] != "unknown" {
		t.Fatalf("remote node record status = %q, want unknown", result["remote_node_record"])
	}
}

func TestRunLeaveLocalOnlyCleansVerifiedLegacyEnrollment(t *testing.T) {
	root := t.TempDir()
	layout := paths.Layout{ConfigDir: filepath.Join(root, "config"), StateDir: filepath.Join(root, "state"), RuntimeDir: filepath.Join(root, "runtime")}
	if err := os.MkdirAll(layout.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	const networkID = "legacy-network"
	keyPath := filepath.Join(layout.ConfigDir, networkID+".key")
	privateKey, err := secret.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if err := secret.WriteNew(keyPath, privateKey); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{Version: 1, Mode: "static", Network: config.Network{ID: networkID, Name: "Legacy", CIDR: "10.92.0.0/24"}, Interface: config.Interface{PrivateKeyFile: keyPath, Address: []string{"10.92.0.2/32"}, ListenPort: 51820}}
	data, err := config.MarshalYAML(cfg)
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(layout.ConfigDir, networkID+".yaml")
	if err := writeConfigFile(configPath, data); err != nil {
		t.Fatal(err)
	}
	managedDir := filepath.Join(layout.StateDir, "managed")
	tokenPath := filepath.Join(managedDir, networkID+".token")
	if err := saveManagedToken(tokenPath, "legacy-token"); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := runLocalOnlyLeave(context.Background(), layout, networkID, managedDir, &output); err != nil {
		t.Fatalf("runLocalOnlyLeave() error = %v", err)
	}
	for _, path := range []string{configPath, keyPath, tokenPath} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("verified legacy file %s remains: %v", path, err)
		}
	}
	var result map[string]string
	if err := json.Unmarshal(output.Bytes(), &result); err != nil || result["local_config"] != "removed" {
		t.Fatalf("legacy cleanup response = %#v, %v", result, err)
	}
}

func TestRunLeaveLocalOnlyPreservesAmbiguousLegacyConfig(t *testing.T) {
	root := t.TempDir()
	layout := paths.Layout{ConfigDir: filepath.Join(root, "config"), StateDir: filepath.Join(root, "state"), RuntimeDir: filepath.Join(root, "runtime")}
	if err := os.MkdirAll(layout.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	const networkID = "ambiguous-network"
	configPath := filepath.Join(layout.ConfigDir, networkID+".yaml")
	keyPath := filepath.Join(layout.ConfigDir, networkID+".key")
	if err := os.WriteFile(configPath, []byte("not valid config"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("unverified key"), 0o600); err != nil {
		t.Fatal(err)
	}
	managedDir := filepath.Join(layout.StateDir, "managed")
	tokenPath := filepath.Join(managedDir, networkID+".token")
	if err := saveManagedToken(tokenPath, "legacy-token"); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := runLocalOnlyLeave(context.Background(), layout, networkID, managedDir, &output); err != nil {
		t.Fatalf("runLocalOnlyLeave() error = %v", err)
	}
	for _, path := range []string{configPath, keyPath} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("ambiguous file %s was removed: %v", path, err)
		}
	}
	if _, err := os.Lstat(tokenPath); !os.IsNotExist(err) {
		t.Fatalf("managed token remains after local-only cleanup: %v", err)
	}
	var result map[string]string
	if err := json.Unmarshal(output.Bytes(), &result); err != nil || result["local_config"] != "retained" || !strings.Contains(result["next_action"], "retained") {
		t.Fatalf("ambiguous cleanup response = %#v, %v", result, err)
	}
}

func TestRunLeaveLocalOnlyDoesNotTrustPartialCLITokenForStaticFiles(t *testing.T) {
	root := t.TempDir()
	layout := paths.Layout{ConfigDir: filepath.Join(root, "config"), StateDir: filepath.Join(root, "state"), RuntimeDir: filepath.Join(root, "runtime")}
	if err := os.MkdirAll(layout.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	const networkID = "offline-static"
	keyPath := filepath.Join(layout.ConfigDir, networkID+".key")
	key, err := secret.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if err := secret.WriteNew(keyPath, key); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{Version: 1, Mode: "static", Network: config.Network{ID: networkID, Name: "Offline", CIDR: "10.93.0.0/24"}, Interface: config.Interface{PrivateKeyFile: keyPath, Address: []string{"10.93.0.2/32"}, ListenPort: 51820}}
	data, err := config.MarshalYAML(cfg)
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(layout.ConfigDir, networkID+".yaml")
	if err := writeConfigFile(configPath, data); err != nil {
		t.Fatal(err)
	}
	managedDir := filepath.Join(layout.StateDir, "managed")
	if err := saveManagedToken(filepath.Join(managedDir, networkID+".token"), "pmcli_partial"); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := runLocalOnlyLeave(context.Background(), layout, networkID, managedDir, &output); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{configPath, keyPath} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("offline file %s was removed: %v", path, err)
		}
	}
	var result map[string]string
	if err := json.Unmarshal(output.Bytes(), &result); err != nil || result["local_config"] != "retained" || !strings.Contains(result["next_action"], "dashboard") {
		t.Fatalf("partial CLI cleanup response = %#v, %v", result, err)
	}
}

func TestRunLeaveLocalOnlyRetriesVerifiedLegacyCleanup(t *testing.T) {
	root := t.TempDir()
	layout := paths.Layout{ConfigDir: filepath.Join(root, "config"), StateDir: filepath.Join(root, "state"), RuntimeDir: filepath.Join(root, "runtime")}
	if err := os.MkdirAll(layout.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	const networkID = "retry-legacy"
	keyPath := filepath.Join(layout.ConfigDir, networkID+".key")
	key, err := secret.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if err := secret.WriteNew(keyPath, key); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{Version: 1, Mode: "static", Network: config.Network{ID: networkID, Name: "Legacy", CIDR: "10.94.0.0/24"}, Interface: config.Interface{PrivateKeyFile: keyPath, Address: []string{"10.94.0.2/32"}, ListenPort: 51820}}
	data, err := config.MarshalYAML(cfg)
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(layout.ConfigDir, networkID+".yaml")
	if err := writeConfigFile(configPath, data); err != nil {
		t.Fatal(err)
	}
	marker, err := createLegacyCleanupMarker(layout.ConfigDir, networkID)
	if err != nil {
		t.Fatal(err)
	}
	managedDir := filepath.Join(layout.StateDir, "managed")
	if err := saveLegacyCleanupMarker(filepath.Join(managedDir, networkID+".leave.yaml"), marker); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(configPath); err != nil {
		t.Fatal(err)
	}
	if err := saveManagedToken(filepath.Join(managedDir, networkID+".token"), "legacy-token"); err != nil {
		t.Fatal(err)
	}
	if err := runLocalOnlyLeave(context.Background(), layout, networkID, managedDir, io.Discard); err != nil {
		t.Fatalf("retry cleanup: %v", err)
	}
	for _, path := range []string{keyPath, filepath.Join(managedDir, networkID+".leave.yaml"), filepath.Join(managedDir, networkID+".token")} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("retry left %s: %v", path, err)
		}
	}
}

func TestLegacyCleanupMarkerDoesNotCollideWithDottedNetworkMetadata(t *testing.T) {
	stateDir := t.TempDir()
	const networkID = "office.edge"
	if !config.ValidIdentifier(networkID) {
		t.Fatal("test network ID is not a valid dotted identifier")
	}
	if err := saveManagedNetworkMetadata(stateDir, managedNetworkMetadata{Version: 1, APIURL: "https://api.example.test", NetworkID: networkID, NodeID: "agent-a", CLIManaged: true, CLIDeviceID: "device-a"}); err != nil {
		t.Fatal(err)
	}
	markerPath := filepath.Join(stateDir, "managed", networkID+".leave-state")
	if err := saveLegacyCleanupMarker(markerPath, legacyCleanupMarker{NetworkID: networkID, ConfigHash: "config", KeyHash: "key"}); err != nil {
		t.Fatal(err)
	}
	legacyMarkerPath := filepath.Join(stateDir, "managed", networkID+".leave.yaml")
	if err := saveLegacyCleanupMarker(legacyMarkerPath, legacyCleanupMarker{NetworkID: networkID, ConfigHash: "old-config", KeyHash: "old-key"}); err != nil {
		t.Fatal(err)
	}
	networks, err := sameServiceManagedCLINetworks(stateDir, "https://api.example.test", "device-a")
	if err != nil || len(networks) != 1 || networks[0] != networkID {
		t.Fatalf("dotted network metadata scan = %v, %v", networks, err)
	}
	if _, err := os.Stat(markerPath); err != nil {
		t.Fatalf("cleanup marker not saved outside YAML namespace: %v", err)
	}
}

func TestRunLeaveLocalOnlyTokenOnlyDoesNotStopOfflineTunnel(t *testing.T) {
	root := shortLeaveTestDir(t, "pm-leave-token-")
	layout := paths.Layout{ConfigDir: filepath.Join(root, "config"), StateDir: filepath.Join(root, "state"), RuntimeDir: filepath.Join(root, "runtime")}
	if err := os.MkdirAll(layout.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	const networkID = "offline-network"
	managedDir := filepath.Join(layout.StateDir, "managed")
	if err := saveManagedToken(filepath.Join(managedDir, networkID+".token"), "pmcli_partial"); err != nil {
		t.Fatal(err)
	}
	var stopped atomic.Int32
	closeServer, err := local.Serve(context.Background(), layout.RuntimeDir, local.Operations{
		Snapshot: func(context.Context) (platform.Snapshot, error) { return platform.Snapshot{NetworkID: networkID}, nil },
		Stop:     func() { stopped.Add(1) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer closeServer()
	if err := runLocalOnlyLeave(context.Background(), layout, networkID, managedDir, io.Discard); err != nil {
		t.Fatalf("runLocalOnlyLeave() error = %v", err)
	}
	if stopped.Load() != 0 {
		t.Fatal("token-only partial leave stopped the offline tunnel")
	}
}

func TestRunLeaveLocalOnlyPendingEnrollmentDoesNotStopOfflineTunnel(t *testing.T) {
	root := shortLeaveTestDir(t, "pm-leave-pending-")
	layout := paths.Layout{ConfigDir: filepath.Join(root, "config"), StateDir: filepath.Join(root, "state"), RuntimeDir: filepath.Join(root, "runtime")}
	if err := os.MkdirAll(layout.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	const networkID = "offline-pending"
	managedDir := filepath.Join(layout.StateDir, "managed")
	if err := saveManagedNetworkMetadata(layout.StateDir, managedNetworkMetadata{Version: 1, APIURL: "https://api.example.test", NetworkID: networkID, NodeID: "agent-a", CLIManaged: true, CLIDeviceID: "device-a", CLICredentialID: "credential-a", CLIPending: true}); err != nil {
		t.Fatal(err)
	}
	if err := saveManagedToken(filepath.Join(managedDir, networkID+".token"), "pmcli_pending"); err != nil {
		t.Fatal(err)
	}
	var stopped atomic.Int32
	closeServer, err := local.Serve(context.Background(), layout.RuntimeDir, local.Operations{
		Snapshot: func(context.Context) (platform.Snapshot, error) { return platform.Snapshot{NetworkID: networkID}, nil },
		Stop:     func() { stopped.Add(1) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer closeServer()
	if err := runLocalOnlyLeave(context.Background(), layout, networkID, managedDir, io.Discard); err != nil {
		t.Fatalf("runLocalOnlyLeave() error = %v", err)
	}
	if stopped.Load() != 0 {
		t.Fatal("pending enrollment with no owned config/key stopped the offline tunnel")
	}
}

func TestRunLeaveLocalOnlyPreservesReplacementForPendingOwnedKey(t *testing.T) {
	root := t.TempDir()
	layout := paths.Layout{ConfigDir: filepath.Join(root, "config"), StateDir: filepath.Join(root, "state"), RuntimeDir: filepath.Join(root, "runtime")}
	if err := os.MkdirAll(layout.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	const networkID = "pending-key"
	keyPath := filepath.Join(layout.ConfigDir, networkID+".key")
	originalKey, err := secret.Generate()
	if err != nil {
		t.Fatal(err)
	}
	replacementKey, err := secret.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if err := secret.WriteNew(keyPath, replacementKey); err != nil {
		t.Fatal(err)
	}
	originalFingerprint := sha256.Sum256(originalKey[:])
	if err := saveManagedNetworkMetadata(layout.StateDir, managedNetworkMetadata{Version: 1, APIURL: "https://api.example.test", NetworkID: networkID, NodeID: "agent-a", CLIManaged: true, CLIPending: true, CLIKeyOwned: true, CLIKeyFingerprint: hex.EncodeToString(originalFingerprint[:])}); err != nil {
		t.Fatal(err)
	}
	if err := saveManagedToken(filepath.Join(layout.StateDir, "managed", networkID+".token"), "pmcli_pending"); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := runLocalOnlyLeave(context.Background(), layout, networkID, filepath.Join(layout.StateDir, "managed"), &output); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatalf("replacement private key was removed: %v", err)
	}
	var result map[string]string
	if err := json.Unmarshal(output.Bytes(), &result); err != nil || result["local_config"] != "retained" {
		t.Fatalf("replacement-key cleanup response = %#v, %v", result, err)
	}
}

func shortLeaveTestDir(t *testing.T, prefix string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		return t.TempDir()
	}
	root, err := os.MkdirTemp("/tmp", prefix)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	return root
}

func TestRunLeaveLocalOnlyRefusesStaticConfigWithoutManagedEvidence(t *testing.T) {
	root := t.TempDir()
	layout := paths.Layout{ConfigDir: filepath.Join(root, "config"), StateDir: filepath.Join(root, "state"), RuntimeDir: filepath.Join(root, "runtime")}
	if err := os.MkdirAll(layout.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	managedDir := filepath.Join(layout.StateDir, "managed")
	if err := os.MkdirAll(managedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	const networkID = "static-network"
	keyPath := filepath.Join(layout.ConfigDir, networkID+".key")
	privateKey, err := secret.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if err := secret.WriteNew(keyPath, privateKey); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{Version: 1, Mode: "static", Network: config.Network{ID: networkID, Name: "Static", CIDR: "10.90.0.0/24"}, Interface: config.Interface{PrivateKeyFile: keyPath, Address: []string{"10.90.0.2/32"}, ListenPort: 51820}}
	data, err := config.MarshalYAML(cfg)
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(layout.ConfigDir, networkID+".yaml")
	if err := writeConfigFile(configPath, data); err != nil {
		t.Fatal(err)
	}
	err = runLocalOnlyLeave(context.Background(), layout, networkID, managedDir, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "no managed enrollment evidence") {
		t.Fatalf("runLocalOnlyLeave() error = %v, want static config protection", err)
	}
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatalf("static private key was removed: %v", err)
	}
}

func TestRunLeaveLocalOnlyAttachesMetadataInspectionResource(t *testing.T) {
	root := t.TempDir()
	layout := paths.Layout{ConfigDir: filepath.Join(root, "config"), StateDir: filepath.Join(root, "state"), RuntimeDir: filepath.Join(root, "runtime")}
	if err := os.MkdirAll(layout.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	managedDir := filepath.Join(layout.StateDir, "managed")
	if err := os.MkdirAll(layout.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(managedDir, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := runLocalOnlyLeave(context.Background(), layout, "network-a", managedDir, io.Discard)
	if err == nil || strings.Contains(err.Error(), managedDir) {
		t.Fatalf("metadata inspection error = %v, want concise message without path", err)
	}
	resource, detail, ok := diagnostic.Resource(err)
	metadataPath := filepath.Join(managedDir, "network-a.yaml")
	if !ok || resource != metadataPath || detail != "operation=inspect; reason=metadata_path_unavailable" {
		t.Fatalf("metadata diagnostic = %q, %q, %t", resource, detail, ok)
	}
}

func TestRunLeaveLocalOnlyPreservesFilesNotOwnedByPendingEnrollment(t *testing.T) {
	root := t.TempDir()
	layout := paths.Layout{ConfigDir: filepath.Join(root, "config"), StateDir: filepath.Join(root, "state"), RuntimeDir: filepath.Join(root, "runtime")}
	if err := os.MkdirAll(layout.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	const networkID = "network-pending"
	configPath := filepath.Join(layout.ConfigDir, networkID+".yaml")
	keyPath := filepath.Join(layout.ConfigDir, networkID+".key")
	if err := os.WriteFile(configPath, []byte("offline config"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("offline key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := saveManagedNetworkMetadata(layout.StateDir, managedNetworkMetadata{Version: 1, APIURL: "https://api.example.test", NetworkID: networkID, NodeID: "agent-a", CLIManaged: true, CLIDeviceID: "device-a", CLICredentialID: "credential-a", CLIPending: true}); err != nil {
		t.Fatal(err)
	}
	managedDir := filepath.Join(layout.StateDir, "managed")
	if err := saveManagedToken(filepath.Join(managedDir, networkID+".token"), "pmcli_pending"); err != nil {
		t.Fatal(err)
	}
	if err := runLocalOnlyLeave(context.Background(), layout, networkID, managedDir, io.Discard); err != nil {
		t.Fatalf("runLocalOnlyLeave() error = %v", err)
	}
	for _, path := range []string{configPath, keyPath} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("pending cleanup removed unowned static file %s: %v", path, err)
		}
	}
}
