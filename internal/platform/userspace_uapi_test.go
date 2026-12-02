package platform

import (
	"strings"
	"testing"

	"github.com/peerimeter/peerimeter-agent/internal/config"
)

func TestUserspaceRollbackIPCMessageRestoresPortWhenRuntimeMatchesAttempt(t *testing.T) {
	attempted := Desired{Config: config.Config{Interface: config.Interface{ListenPort: 51820}}}
	rollback := Desired{Config: config.Config{Interface: config.Interface{ListenPort: 51820}}}

	got := userspaceRollbackIPCMessage(attempted, rollback, true)
	if !strings.HasPrefix(got, "listen_port=51820\n") {
		t.Fatalf("rollback IPC = %q, want explicit listen port restore", got)
	}
}

func TestUserspaceRollbackIPCMessageDoesNotRebindUnchangedPort(t *testing.T) {
	desired := Desired{Config: config.Config{Interface: config.Interface{ListenPort: 51820}}}

	if got := userspaceRollbackIPCMessage(desired, desired, false); strings.Contains(got, "listen_port=") {
		t.Fatalf("rollback IPC unexpectedly changes unchanged listen port: %q", got)
	}
}
