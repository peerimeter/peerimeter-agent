package platform

import (
	"context"
	"errors"
	"strings"
	"syscall"
	"testing"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
)

func TestAndroidUserspaceSessionRestartsForCompanionRouteChanges(t *testing.T) {
	previous := Desired{
		InterfaceName: "pm-agent",
		Config: config.Config{
			Interface: config.Interface{Address: []string{"10.20.0.1/32"}},
			Peers:     []config.Peer{{PublicKey: "peer", AllowedIPs: []string{"10.20.0.2/32"}}},
		},
	}
	newRoute := previous
	newRoute.Config.Peers = []config.Peer{{PublicKey: "peer", AllowedIPs: []string{"10.20.0.2/32", "10.20.0.3/32"}}}
	newAddress := previous
	newAddress.Config.Interface.Address = []string{"10.20.0.9/32"}

	for _, test := range []struct {
		name string
		next Desired
		want bool
	}{
		{name: "unchanged tunnel", next: previous},
		{name: "new peer route", next: newRoute, want: true},
		{name: "new tunnel address", next: newAddress, want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := androidUserspaceSessionRequiresRestart(previous, test.next); got != test.want {
				t.Fatalf("restart required = %t, want %t", got, test.want)
			}
		})
	}
}

func TestAndroidUserspaceUpdateErrorsDoNotExposeRawUAPI(t *testing.T) {
	cause := errors.New("private_key=secret invalid update")
	updateErr := androidUserspaceUpdateFailure(51820, cause, nil)
	if !strings.Contains(updateErr.Error(), "listen port 51820") || strings.Contains(updateErr.Error(), "secret") {
		t.Fatalf("unsafe or incomplete update diagnostic: %v", updateErr)
	}
	_, detail, ok := diagnostic.Resource(updateErr)
	if !ok || !strings.Contains(detail, "private_key=secret") {
		t.Fatalf("debug diagnostic omitted the update cause: %q, %t", detail, ok)
	}
	collisionErr := androidUserspaceUpdateFailure(51820, errors.Join(cause, syscall.EADDRINUSE), nil)
	if !strings.Contains(collisionErr.Error(), "already in use") || !errors.Is(collisionErr, syscall.EADDRINUSE) {
		t.Fatalf("listen-port collision diagnostic lost its safe detail or error identity: %v", collisionErr)
	}
	rollbackErr := androidUserspaceUpdateFailure(51820, cause, errors.New("private_key=rollback-secret"))
	if strings.Contains(rollbackErr.Error(), "secret") {
		t.Fatalf("unsafe rollback diagnostic: %v", rollbackErr)
	}
	_, detail, ok = diagnostic.Resource(rollbackErr)
	if !ok || !strings.Contains(detail, "rollback-secret") {
		t.Fatalf("debug diagnostic omitted the rollback cause: %q, %t", detail, ok)
	}
}

func TestAndroidVPNCompanionOwnsUserspaceSession(t *testing.T) {
	for _, test := range []struct {
		name     string
		snapshot Snapshot
		want     bool
	}{
		{name: "active status without identity", snapshot: Snapshot{State: "connected"}, want: true},
		{name: "active matching network", snapshot: Snapshot{State: "connected", NetworkID: "network-a"}, want: true},
		{name: "active different network", snapshot: Snapshot{State: "connected", NetworkID: "network-b"}},
		{name: "revoked VPN", snapshot: Snapshot{State: "disconnected", NetworkID: "network-a"}},
		{name: "legacy active state", snapshot: Snapshot{State: "up", NetworkID: "network-a"}, want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := androidVPNCompanionOwnsSession(test.snapshot, "network-a"); got != test.want {
				t.Fatalf("androidVPNCompanionOwnsSession(%+v) = %t, want %t", test.snapshot, got, test.want)
			}
		})
	}
}

func TestAndroidUserspaceSnapshotRejectsMissingDevice(t *testing.T) {
	session := &androidVPNSession{backend: androidVPNBackend{userspace: true}}
	if _, err := session.Snapshot(context.Background()); err == nil || err.Error() != "Android userspace VPN session is not running" {
		t.Fatalf("Snapshot() error = %v, want userspace lifecycle error", err)
	}
}

func TestAndroidVPNCompanionOwnershipErrorHasDebugDetails(t *testing.T) {
	err := androidVPNCompanionOwnershipError("expected-network", Snapshot{NetworkID: "observed-network", State: "disconnected"})
	if !strings.Contains(err.Error(), "disconnected") || strings.Contains(err.Error(), "status") {
		t.Fatalf("disconnected companion message = %q", err)
	}
	resource, detail, ok := diagnostic.Resource(err)
	if !ok || resource != "Android VPN companion session" || !strings.Contains(detail, `expected_network_id="expected-network"`) || !strings.Contains(detail, `observed_network_id="observed-network"`) || !strings.Contains(detail, `observed_state="disconnected"`) {
		t.Fatalf("companion ownership diagnostic = (%q, %q, %v)", resource, detail, ok)
	}
	conflictErr := androidVPNCompanionOwnershipError("expected-network", Snapshot{NetworkID: "observed-network", State: "connected"})
	if !strings.Contains(conflictErr.Error(), "another network") || strings.Contains(conflictErr.Error(), "disconnected") {
		t.Fatalf("companion network-conflict message = %q", conflictErr)
	}
}

func TestAndroidEndpointRecoveryRequiresUserspaceEngine(t *testing.T) {
	legacy, err := SelectEngine("auto", AndroidVPN())
	if err != nil {
		t.Fatalf("select legacy Android VPN engine: %v", err)
	}
	if SupportsEndpointRecovery(legacy) {
		t.Fatal("legacy Android GoBackend must not run endpoint recovery")
	}

	userspace, err := SelectEngine("userspace", AndroidVPN())
	if err != nil {
		t.Fatalf("select Android userspace engine: %v", err)
	}
	if !SupportsEndpointRecovery(userspace) {
		t.Fatal("Android userspace VPN should run endpoint recovery through its active socket")
	}
}

func TestAndroidSessionForceStopDoesNotStopReplacementGeneration(t *testing.T) {
	androidVPNSessionState.Lock()
	previousGeneration := androidVPNSessionState.generation
	previousActive := androidVPNSessionState.active
	previousNetworkID := androidVPNSessionState.networkID
	replacementGeneration := previousGeneration + 2
	androidVPNSessionState.generation = replacementGeneration
	androidVPNSessionState.active = replacementGeneration
	androidVPNSessionState.networkID = "home-test"
	oldGeneration := replacementGeneration - 1
	androidVPNSessionState.Unlock()
	t.Cleanup(func() {
		androidVPNSessionState.Lock()
		androidVPNSessionState.generation = previousGeneration
		androidVPNSessionState.active = previousActive
		androidVPNSessionState.networkID = previousNetworkID
		androidVPNSessionState.Unlock()
	})

	session := &androidVPNSession{
		backend:    androidVPNBackend{socketName: "invalid-socket"},
		desired:    Desired{Config: config.Config{Network: config.Network{ID: "home-test"}}},
		generation: oldGeneration,
		sessionID:  "old-session",
		running:    true,
	}
	if err := session.ForceStop(context.Background()); !errors.Is(err, ErrSessionReplaced) {
		t.Fatalf("old session force stop = %v, want replaced-session result", err)
	}
	androidVPNSessionState.Lock()
	defer androidVPNSessionState.Unlock()
	if androidVPNSessionState.active != replacementGeneration || androidVPNSessionState.networkID != "home-test" {
		t.Fatal("old session force stop disturbed replacement generation")
	}
}
