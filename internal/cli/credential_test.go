package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/peerimeter/peerimeter-agent/internal/secret"
)

func TestReplaceRenewedCLICredentialUpdatesEveryMatchingNetwork(t *testing.T) {
	stateDir := t.TempDir()
	for _, networkID := range []string{"network-a", "network-b"} {
		if err := saveManagedNetworkMetadata(stateDir, managedNetworkMetadata{
			Version: 1, APIURL: "https://api.example.test", NetworkID: networkID, NodeID: "agent-a",
			CLIManaged: true, CLIDeviceID: "device-a", CLICredentialID: "credential-a",
		}); err != nil {
			t.Fatal(err)
		}
		if err := saveManagedToken(filepath.Join(stateDir, "managed", networkID+".token"), "pmcli_old"); err != nil {
			t.Fatal(err)
		}
	}
	for _, networkID := range []string{"network-a", "network-b"} {
		if err := replaceRenewedCLICredential(stateDir, networkID, "device-a", "credential-a", "pmcli_old", "pmcli_new"); err != nil {
			t.Fatalf("replace network %s credential: %v", networkID, err)
		}
		got, err := secret.ReadProtectedText(filepath.Join(stateDir, "managed", networkID+".token"), maxCredentialFileBytes)
		if err != nil || strings.TrimSpace(got) != "pmcli_new" {
			t.Fatalf("network %s token = %q, err=%v", networkID, got, err)
		}
	}
}

func TestLoadOrCreateCredentialRotationResumesPendingRequest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "managed", ".cli-credential-rotation.json")
	want := pendingCLICredentialRotation{Version: 1, NetworkID: "network-a", OldCredential: "pmcli_old", NewCredential: "pmcli_new", RotationID: "0123456789abcdef01234567", APIURL: "https://api.example.test", DeviceID: "device-a", CredentialID: "credential-a", NetworkIDs: []string{"network-a"}, Completed: true}
	if err := secret.ReplaceProtectedText(path, `{"version":1,"network_id":"network-a","old_credential":"pmcli_old","new_credential":"pmcli_new","rotation_id":"0123456789abcdef01234567","api_url":"https://api.example.test","device_id":"device-a","credential_id":"credential-a","network_ids":["network-a"],"completed":true}`); err != nil {
		t.Fatal(err)
	}
	metadata := managedNetworkMetadata{APIURL: "https://api.example.test", CLIDeviceID: "device-a", CLICredentialID: "credential-a"}
	got, err := loadOrCreateCredentialRotation(path, "network-a", metadata, "pmcli_new")
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("pending rotation = %#v, err=%v", got, err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("pending record disappeared: %v", err)
	}
}

func TestCredentialRotationRecordIsScopedToServiceDeviceAndCredential(t *testing.T) {
	first := credentialRotationRecordName("https://service.example", "device-a", "credential-a")
	if first == credentialRotationRecordName("https://service.example", "device-b", "credential-a") ||
		first == credentialRotationRecordName("https://service.example", "device-a", "credential-b") ||
		first == credentialRotationRecordName("https://other.example", "device-a", "credential-a") {
		t.Fatal("different credential scopes share a pending rotation record")
	}
}

func TestReplaceRenewedCLICredentialRejectsDifferentDevice(t *testing.T) {
	stateDir := t.TempDir()
	if err := saveManagedNetworkMetadata(stateDir, managedNetworkMetadata{
		Version: 1, APIURL: "https://api.example.test", NetworkID: "network-a", NodeID: "agent-a",
		CLIManaged: true, CLIDeviceID: "different-device", CLICredentialID: "credential-a",
	}); err != nil {
		t.Fatal(err)
	}
	if err := saveManagedToken(filepath.Join(stateDir, "managed", "network-a.token"), "pmcli_old"); err != nil {
		t.Fatal(err)
	}
	if err := replaceRenewedCLICredential(stateDir, "network-a", "device-a", "credential-a", "pmcli_old", "pmcli_new"); err == nil {
		t.Fatal("updated a network belonging to a different CLI device")
	}
	got, err := secret.ReadProtectedText(filepath.Join(stateDir, "managed", "network-a.token"), maxCredentialFileBytes)
	if err != nil || strings.TrimSpace(got) != "pmcli_old" {
		t.Fatalf("rejected network token = %q, err=%v", got, err)
	}
}

func TestMatchingLocalCredentialNetworkSkipsUnenrolledScope(t *testing.T) {
	stateDir := t.TempDir()
	if eligible, err := matchingLocalCredentialNetwork(stateDir, "network-b", "device-a", "credential-a"); err != nil || eligible {
		t.Fatalf("unenrolled scoped network eligible=%t err=%v", eligible, err)
	}
	if err := saveManagedNetworkMetadata(stateDir, managedNetworkMetadata{
		Version: 1, APIURL: "https://api.example.test", NetworkID: "network-b", NodeID: "agent-b", CLIManaged: false,
	}); err != nil {
		t.Fatal(err)
	}
	if eligible, err := matchingLocalCredentialNetwork(stateDir, "network-b", "device-a", "credential-a"); err != nil || eligible {
		t.Fatalf("non-CLI local network eligible=%t err=%v", eligible, err)
	}
}

func TestNewCLICredentialRotationUsesOpaqueValues(t *testing.T) {
	token, rotationID, err := newCLICredentialRotation()
	if err != nil {
		t.Fatal(err)
	}
	if len(token) != len("pmcli_")+43 || len(rotationID) != 24 || token == "" {
		t.Fatalf("credential rotation values have unexpected lengths: token=%d rotation=%d", len(token), len(rotationID))
	}
	secondToken, secondRotationID, err := newCLICredentialRotation()
	if err != nil {
		t.Fatal(err)
	}
	if token == secondToken || rotationID == secondRotationID {
		t.Fatal("credential rotation reused random values")
	}
}

func TestImplicitJoinTokenReadinessDoesNotConsumeOrTruncateInput(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	if ready, err := implicitJoinTokenReady(reader); err != nil || ready {
		t.Fatalf("empty pipe readiness = %t, err=%v", ready, err)
	}
	if _, err := writer.Write([]byte("join-token-")); err != nil {
		t.Fatal(err)
	}
	if ready, err := implicitJoinTokenReady(reader); err != nil || !ready {
		t.Fatalf("ready pipe readiness = %t, err=%v", ready, err)
	}
	if _, err := writer.Write([]byte("value\n")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	token, err := readJoinToken("", "-", reader)
	if err != nil || token != "join-token-value" {
		t.Fatalf("streamed pipe token = %q, err=%v", token, err)
	}
	file, err := os.CreateTemp(t.TempDir(), "join-token")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, err := file.WriteString("redirected-token\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := file.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	if ready, err := implicitJoinTokenReady(file); err != nil || !ready {
		t.Fatalf("redirected file readiness = %t, err=%v", ready, err)
	}
	if token, err := readJoinToken("", "-", file); err != nil || token != "redirected-token" {
		t.Fatalf("redirected file token = %q, err=%v", token, err)
	}
	if ready, err := implicitJoinTokenReady(bytes.NewBufferString("buffered-token\n")); err != nil || !ready {
		t.Fatalf("buffered input readiness = %t, err=%v", ready, err)
	}
}
