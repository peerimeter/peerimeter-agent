package agent

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/netip"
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

func TestProbeListenPortRestoresManagedSession(t *testing.T) {
	for _, test := range []struct {
		name             string
		probeFails       bool
		secondStartFails bool
		closeFails       bool
	}{
		{name: "successful probe restores session"},
		{name: "probe failure restores session", probeFails: true},
		{name: "restart failure is retried on next snapshot", secondStartFails: true},
		{name: "close failure attempts to restore session", closeFails: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			port := availableAgentUDPPort(t)
			desired := platform.Desired{Config: config.Config{
				Version: 1, Mode: "static", Network: config.Network{ID: "mesh", Name: "Mesh"},
				Interface: config.Interface{PrivateKeyFile: "test.key", ListenPort: int(port), Address: []string{"10.216.254.1/32"}},
			}}
			backend := &listenPortProbeBackend{failStart: test.secondStartFails, failClose: test.closeFails}
			initial, err := backend.Start(context.Background(), desired)
			if err != nil {
				t.Fatal(err)
			}
			runner := &managedRunner{backend: backend, session: initial, currentDesired: desired, desired: desired}
			defer runner.closeSession(context.Background())

			probeErr := errors.New("fixture STUN failure")
			probeCalled := false
			endpoint, err := runner.ProbeListenPort(context.Background(), func(_ context.Context, requested int) (netip.AddrPort, error) {
				probeCalled = true
				if requested != int(port) {
					t.Fatalf("probe requested port %d, want configured port %d", requested, port)
				}
				listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: requested})
				if err != nil {
					t.Fatalf("configured listen port was not released for probe: %v", err)
				}
				_ = listener.Close()
				if test.probeFails {
					return netip.AddrPort{}, probeErr
				}
				return netip.AddrPortFrom(netip.MustParseAddr("203.0.113.1"), uint16(requested)), nil
			})
			if test.probeFails && !errors.Is(err, probeErr) {
				t.Fatalf("ProbeListenPort error = %v, want probe error", err)
			}
			if test.closeFails && (err == nil || probeCalled) {
				t.Fatalf("close failure path: error=%v probeCalled=%v", err, probeCalled)
			}
			if test.secondStartFails {
				if err == nil || !runner.sessionNeedsRestart {
					t.Fatalf("failed restart state: error=%v sessionNeedsRestart=%v", err, runner.sessionNeedsRestart)
				}
				if _, snapshotErr := runner.Snapshot(context.Background()); snapshotErr != nil {
					t.Fatalf("snapshot did not retry managed session startup: %v", snapshotErr)
				}
			} else {
				if !test.probeFails && !test.closeFails && (err != nil || endpoint.Port() != port) {
					t.Fatalf("probe result = %s, error = %v", endpoint, err)
				}
				if runner.sessionNeedsRestart || backend.starts != 2 {
					t.Fatalf("managed session was not restored: starts=%d restartNeeded=%v", backend.starts, runner.sessionNeedsRestart)
				}
			}
			if runner.session == initial {
				t.Fatal("managed runner retained the stopped session")
			}
		})
	}
}

type listenPortProbeBackend struct {
	starts    int
	failStart bool
	failClose bool
}

func (*listenPortProbeBackend) Inspect(context.Context) (platform.Snapshot, error) {
	return platform.Snapshot{}, nil
}

func (backend *listenPortProbeBackend) Start(_ context.Context, desired platform.Desired) (platform.Session, error) {
	backend.starts++
	if backend.failStart && backend.starts == 2 {
		return nil, errors.New("simulated backend restart failure")
	}
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: desired.Config.Interface.ListenPort})
	if err != nil {
		return nil, err
	}
	return &listenPortProbeSession{
		listener: listener, port: desired.Config.Interface.ListenPort,
		closeErr: backend.failClose && backend.starts == 1,
	}, nil
}

type listenPortProbeSession struct {
	listener *net.UDPConn
	port     int
	closeErr bool
}

func (session *listenPortProbeSession) Reconcile(context.Context, platform.Desired) error { return nil }
func (session *listenPortProbeSession) Snapshot(context.Context) (platform.Snapshot, error) {
	return platform.Snapshot{State: "running", ListenPort: session.port}, nil
}
func (session *listenPortProbeSession) Close(context.Context) error {
	err := session.listener.Close()
	if session.closeErr {
		return errors.Join(err, errors.New("simulated session close failure"))
	}
	return err
}

func availableAgentUDPPort(t *testing.T) uint16 {
	t.Helper()
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(listener.LocalAddr().(*net.UDPAddr).Port)
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	return port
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
