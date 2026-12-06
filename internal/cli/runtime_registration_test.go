package cli

import (
	"path/filepath"
	"testing"

	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
	"github.com/peerimeter/peerimeter-agent/internal/platform"
)

func TestManagedSyncAuthIdentityKeepsSafeCredentialDiagnostics(t *testing.T) {
	stateDir := t.TempDir()
	_, _, err := managedSyncAuthIdentity(stateDir, "net-a", managedNetworkMetadata{}, nil)
	if err == nil {
		t.Fatal("managedSyncAuthIdentity() accepted a missing credential")
	}
	resource, detail, ok := diagnostic.Resource(err)
	wantPath := filepath.Join(stateDir, "managed", "net-a.token")
	if !ok || resource != wantPath || detail != "operation=read; reason=credential_unavailable" {
		t.Fatalf("credential diagnostic = %q, %q, %v", resource, detail, ok)
	}
}

func TestCurrentManagedRuntimeTelemetry(t *testing.T) {
	t.Setenv("TERMUX_APP__VERSION_NAME", "0.118.0")

	backend := platform.Native()
	got := currentManagedRuntimeTelemetry(backend)
	want := platform.DescribeBackend(backend)
	if got.wireGuardEngine != want.WireGuardEngine || got.wireGuardBackend != want.Name || got.stunSocket != want.STUNSocket {
		t.Fatalf("runtime telemetry = %+v, want backend description %+v", got, want)
	}
	if got.termuxAppVersion != "0.118.0" {
		t.Fatalf("Termux app version = %q", got.termuxAppVersion)
	}

	t.Setenv("TERMUX_APP__VERSION_NAME", "bad\nvalue")
	if got := termuxAppVersion(); got != "" {
		t.Fatalf("unsafe Termux app version = %q, want omitted", got)
	}
}

func TestManagedAuthTypeReportsCredentialKindOnly(t *testing.T) {
	if got := managedAuthType(false); got != enrollmentTokenAuthType {
		t.Fatalf("enrollment auth type = %q", got)
	}
	if got := managedAuthType(true); got != cliCredentialAuthType {
		t.Fatalf("CLI auth type = %q", got)
	}
	metadata := managedNetworkMetadata{CLIManaged: true, CLIDeviceID: "device-id"}
	if got := managedCLIDeviceID(metadata, true); got != "device-id" {
		t.Fatalf("CLI device ID = %q", got)
	}
	if got := managedCLIDeviceID(metadata, false); got != "" {
		t.Fatalf("unavailable CLI metadata leaked a device ID: %q", got)
	}
	if got := managedCLIDeviceID(managedNetworkMetadata{CLIDeviceID: "device-id"}, true); got != "" {
		t.Fatalf("non-CLI metadata leaked a device ID: %q", got)
	}
}
