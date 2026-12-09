package maintenance

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// SSHChannel identifies which network path an authenticated SSH connection arrived on.
type SSHChannel string

const (
	SSHChannelMaintenance SSHChannel = "maintenance"
	SSHChannelMain        SSHChannel = "main"
)

// ParseSSHConnection extracts the local server destination IP from an OpenSSH
// SSH_CONNECTION environment value ("<client_ip> <client_port> <server_ip> <server_port>").
func ParseSSHConnection(envVal string) (netip.Addr, bool) {
	fields := strings.Fields(strings.TrimSpace(envVal))
	if len(fields) != 4 {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(fields[2])
	if err != nil || !addr.IsValid() {
		return netip.Addr{}, false
	}
	return addr, true
}

// ConfirmSSH records a fresh authenticated SSH login on the requested channel
// in the persisted pending update state.
func ConfirmSSH(store *StateStore, channel SSHChannel, sshConnectionEnv string, verifyEnv bool) (PendingUpdate, error) {
	if store == nil {
		return PendingUpdate{}, errors.New("maintenance state store is required")
	}
	var updated PendingUpdate
	err := store.WithLock(func() error {
		state, ok, err := store.Load()
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("no pending maintenance update found")
		}

		now := time.Now().UTC()
		switch channel {
		case SSHChannelMaintenance:
			if state.Phase != PhaseAwaitingMaintenanceSSH && state.Phase != PhaseMaintenanceStarted {
				return fmt.Errorf("cannot confirm maintenance SSH in phase %s", state.Phase)
			}
			if verifyEnv {
				if err := verifySSHLocalIP(sshConnectionEnv, state.MaintenanceIP, "maintenance"); err != nil {
					return err
				}
			}
			state.MaintenanceSSHConfirmedAt = &now
			if err := store.Save(state); err != nil {
				return err
			}
			updated = state
			return nil

		case SSHChannelMain:
			if state.Phase != PhaseAwaitingMainSSH && state.Phase != PhaseRollbackRetained {
				return fmt.Errorf("cannot confirm main-network SSH in phase %s", state.Phase)
			}
			if verifyEnv {
				if strings.TrimSpace(state.MainMeshIP) == "" {
					return errors.New("main-network mesh IP is unknown; specify --main-ip when starting the update so main-network SSH can be verified")
				}
				if state.MainMeshIP == state.MaintenanceIP {
					return errors.New("main-network mesh IP cannot match maintenance tunnel IP")
				}
				if err := verifySSHLocalIP(sshConnectionEnv, state.MainMeshIP, "main"); err != nil {
					return err
				}
			}
			state.MainSSHConfirmedAt = &now
			if err := store.Save(state); err != nil {
				return err
			}
			updated = state
			return nil

		default:
			return fmt.Errorf("invalid SSH channel %q: must be %q or %q", channel, SSHChannelMaintenance, SSHChannelMain)
		}
	})
	return updated, err
}

func verifySSHLocalIP(sshConnectionEnv, expectedIP, label string) error {
	localIP, ok := ParseSSHConnection(sshConnectionEnv)
	if !ok {
		return fmt.Errorf("SSH_CONNECTION is not set or invalid; run confirmation from a fresh authenticated SSH session over the %s IP (%s)", label, expectedIP)
	}
	want, err := netip.ParseAddr(strings.TrimSpace(expectedIP))
	if err != nil || !want.IsValid() {
		return fmt.Errorf("expected %s IP %q is invalid", label, expectedIP)
	}
	if localIP != want {
		return fmt.Errorf("SSH_CONNECTION local IP %s does not match %s IP %s", localIP, label, want)
	}
	return nil
}
