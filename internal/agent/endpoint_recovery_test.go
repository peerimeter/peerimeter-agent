package agent

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/platform"
)

type recoverySession struct {
	peer       platform.PeerState
	reconciled []string
	reads      int
	verify     bool
	roamed     string
}

func (s *recoverySession) Reconcile(_ context.Context, desired platform.Desired) error {
	s.peer.Endpoint = desired.Config.Peers[0].Endpoint
	s.reconciled = append(s.reconciled, s.peer.Endpoint)
	s.reads = 0
	return nil
}

func (s *recoverySession) Snapshot(context.Context) (platform.Snapshot, error) {
	s.reads++
	if s.verify && len(s.reconciled) == 1 && s.reads == 1 {
		s.peer.LastHandshake = time.Now().UTC()
		s.peer.Endpoint = s.roamed
	}
	return platform.Snapshot{State: "running", ListenPort: 51820, Peers: []platform.PeerState{s.peer}}, nil
}

func TestRecoveryProbeWritesFromTunnelAddress(t *testing.T) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_ = listener.SetReadDeadline(time.Now().Add(time.Second))
	sendRecoveryProbe(context.Background(), []string{"127.0.0.1/32"}, listener.LocalAddr().(*net.UDPAddr).AddrPort())
	data := make([]byte, 8)
	n, source, err := listener.ReadFromUDP(data)
	if err != nil || n != 1 || source == nil || !source.IP.IsLoopback() {
		t.Fatalf("probe datagram bytes=%d source=%v error=%v", n, source, err)
	}
}

func (*recoverySession) Close(context.Context) error { return nil }

func TestEndpointRecoveryCommitsOnlyVerifiedRuntimePath(t *testing.T) {
	for _, successful := range []bool{false, true} {
		name := "unverified restores previous endpoint"
		if successful {
			name = "verified candidate stays active"
		}
		t.Run(name, func(t *testing.T) {
			const current = "198.51.100.2:51820"
			const candidate = "198.51.100.3:42001"
			const roamed = "198.51.100.3:42002"
			key := [32]byte{1, 2, 3, 4}
			publicKey := base64.StdEncoding.EncodeToString(key[:])
			desired := platform.Desired{Config: config.Config{
				Version: 1, Mode: "static", Network: config.Network{ID: "mesh", Name: "Mesh"},
				Interface: config.Interface{PrivateKeyFile: "test.key", ListenPort: 51820, Address: []string{"10.216.254.1/32"}},
				Peers:     []config.Peer{{Name: "other", PublicKey: publicKey, Endpoint: current, AllowedIPs: []string{"10.216.254.2/32"}}},
			}}
			session := &recoverySession{verify: successful, roamed: roamed, peer: platform.PeerState{PublicKey: publicKey, Endpoint: current}}
			runner := &managedRunner{session: session, currentDesired: desired, desired: desired}
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			defer cancel()
			reports, err := runner.Recover(ctx, []RecoveryPeer{{Name: "other", Endpoint: candidate, AttemptID: "probe"}})
			if err != nil {
				t.Fatal(err)
			}
			result := reports["other"]
			wantEndpoint, wantState := current, "unverified"
			if successful {
				wantEndpoint, wantState = roamed, "verified"
			}
			if len(session.reconciled) != 2 || session.reconciled[0] != candidate || session.peer.Endpoint != wantEndpoint || result.Result != wantState {
				t.Fatalf("reconciliation = %v, result = %+v", session.reconciled, result)
			}
			if runner.Config().Peers[0].Endpoint != current {
				t.Fatal("recovery changed the configured fallback")
			}
			if effective := runner.withRecoveredEndpoints(desired); effective.Config.Peers[0].Endpoint != wantEndpoint {
				t.Fatalf("effective endpoint after ordinary sync = %q", effective.Config.Peers[0].Endpoint)
			}
			if successful && result.Handshake.IsZero() {
				t.Fatal("successful attempt has no recorded handshake")
			}
		})
	}
}

func TestEndpointRecoverySerializesAgainstConfigChanges(t *testing.T) {
	runner := managedRunner{recovering: true}
	if err := runner.reconcile(context.Background()); !errors.Is(err, errRecoveryInProgress) {
		t.Fatalf("reconcile during recovery = %v", err)
	}
	if _, err := runner.Recover(context.Background(), nil); !errors.Is(err, errRecoveryInProgress) {
		t.Fatalf("second recovery = %v", err)
	}
}
