package cli

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/peerimeter/peerimeter-agent/internal/maintenance"
)

func testMaintenanceKey(t *testing.T) string {
	t.Helper()
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b[:])
}

func TestMaintenanceCLIHelpAndSubcommands(t *testing.T) {
	code, out, stderr := invoke(t, "maintenance", "--help")
	if code != 0 || stderr != "" {
		t.Fatalf("maintenance --help failed: code=%d stderr=%q", code, stderr)
	}
	for _, want := range []string{"preflight", "start", "stop", "status", "confirm-ssh", "update", "recover"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in maintenance help, got:\n%s", want, out)
		}
	}
}

func TestMaintenanceCLIPreflightStatusAndConfirmSSH(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "pm-support.conf")
	stateDir := filepath.Join(tmp, "state")
	cfgContent := "[Interface]\n" +
		"PrivateKey = " + testMaintenanceKey(t) + "\n" +
		"Address = 10.250.0.2/24\n" +
		"ListenPort = 51829\n\n" +
		"[Peer]\n" +
		"PublicKey = " + testMaintenanceKey(t) + "\n" +
		"AllowedIPs = 10.250.0.1/32\n" +
		"Endpoint = 203.0.113.10:51829\n" +
		"PersistentKeepalive = 25\n"
	if err := os.WriteFile(cfgPath, []byte(cfgContent), 0600); err != nil {
		t.Fatal(err)
	}

	if os.Getenv("TERMUX_APP__PACKAGE_NAME") == "" {
		code, out, stderr := invoke(t, "--json", "maintenance", "preflight", "--config", cfgPath, "--state-dir", stateDir)
		if code != 0 || stderr != "" {
			t.Fatalf("maintenance preflight failed: code=%d out=%q stderr=%q", code, out, stderr)
		}
		var payload map[string]any
		if err := json.Unmarshal([]byte(out), &payload); err != nil {
			t.Fatalf("unmarshal preflight json: %v", err)
		}
		if payload["state"] != "ok" || payload["interface"] != "pm-support" {
			t.Fatalf("unexpected preflight payload: %+v", payload)
		}
	}

	// Seed a pending state and verify confirm-ssh + status --json.
	store := maintenance.NewStateStore(stateDir)
	if err := store.Save(maintenance.PendingUpdate{
		Version:               maintenance.StateSchemaVersion,
		ID:                    "testrun1",
		Phase:                 maintenance.PhaseAwaitingMaintenanceSSH,
		MaintenanceConfigPath: cfgPath,
		InterfaceName:         "pm-support",
		MaintenanceIP:         "10.250.0.2",
	}); err != nil {
		t.Fatal(err)
	}

	t.Setenv("SSH_CONNECTION", "10.250.0.1 50000 10.250.0.2 22")
	code, out, stderr := invoke(t, "--json", "maintenance", "confirm-ssh", "--channel", "maintenance", "--state-dir", stateDir)
	if code != 0 || stderr != "" {
		t.Fatalf("confirm-ssh failed: code=%d out=%q stderr=%q", code, out, stderr)
	}
	var updated maintenance.PendingUpdate
	if err := json.Unmarshal([]byte(out), &updated); err != nil {
		t.Fatalf("unmarshal confirm-ssh: %v", err)
	}
	if updated.MaintenanceSSHConfirmedAt == nil {
		t.Fatalf("expected MaintenanceSSHConfirmedAt to be set")
	}

	code, out, stderr = invoke(t, "--json", "maintenance", "status", "--config", cfgPath, "--state-dir", stateDir)
	if code != 0 || stderr != "" {
		t.Fatalf("status failed: code=%d out=%q stderr=%q", code, out, stderr)
	}
	if !strings.Contains(out, "testrun1") {
		t.Fatalf("expected testrun1 in status output, got %s", out)
	}
}
