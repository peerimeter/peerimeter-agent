package cli

import (
	"context"
	"testing"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/serviceapi"
)

func TestManagedUpdateHelperFailureRetainsMaintenance(t *testing.T) {
	receipt := managedUpdateReceipt{
		Version:     1,
		HelperError: "rolled_back",
		Maintenance: &managedUpdateMaintenance{
			ConfigPath:    "/var/lib/peerimeter-agent/managed/network-a/pm-support.conf",
			InterfaceName: "pm-support",
			BastionNodeID: "bastion",
		},
	}
	state, safeErr := managedUpdateHelperFailure(receipt)
	if state != "maintenance_retained" || safeErr != "rolled_back" {
		t.Fatalf("managedUpdateHelperFailure = (%q, %q), want (maintenance_retained, rolled_back)", state, safeErr)
	}

	receipt.HelperError = "maintenance_retained_on_success"
	state, safeErr = managedUpdateHelperFailure(receipt)
	if state != "maintenance_retained" || safeErr != "" {
		t.Fatalf("managedUpdateHelperFailure(retain_on_success) = (%q, %q), want (maintenance_retained, \"\")", state, safeErr)
	}
}

func TestAdvanceManagedUpdateStatusWithMaintenanceSequence(t *testing.T) {
	t0 := time.Now().UTC()
	receipt := managedUpdateReceipt{
		Version: 1,
		State:   "downloading",
		Job:     serviceapi.AgentUpdateJob{ID: "job-1", ReleaseTag: "v1.4.0", Attempt: 1},
		Maintenance: &managedUpdateMaintenance{
			ConfigPath:               "/var/lib/peerimeter-agent/managed/network-a/pm-support.conf",
			InterfaceName:            "pm-support",
			MaintenanceLastHandshake: &t0,
		},
	}
	var states []string
	err := advanceManagedUpdateStatus(
		context.Background(),
		&receipt,
		"succeeded",
		"",
		"v1.4.0",
		func(_ context.Context, state, _, _ string) error {
			states = append(states, state)
			return nil
		},
		func(_ managedUpdateReceipt) error { return nil },
	)
	if err != nil {
		t.Fatalf("advanceManagedUpdateStatus() error = %v", err)
	}
	want := []string{
		"maintenance_starting",
		"awaiting_maintenance_handshake",
		"verifying",
		"installing",
		"restarting",
		"awaiting_main_handshake",
		"succeeded",
	}
	if len(states) != len(want) {
		t.Fatalf("states = %v, want %v", states, want)
	}
	for i := range want {
		if states[i] != want[i] {
			t.Fatalf("states[%d] = %q, want %q", i, states[i], want[i])
		}
	}
}
