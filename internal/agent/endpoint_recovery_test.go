package agent

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/platform"
)

type recoverySession struct {
	peer                   platform.PeerState
	reconciled             []string
	reads                  int
	verify                 bool
	verifyDuringReconcile  bool
	trafficDuringReconcile bool
	trafficAfterArm        bool
	handshakeDelay         time.Duration
	roamed                 string
	state                  string
}

func (s *recoverySession) Reconcile(_ context.Context, desired platform.Desired) error {
	s.peer.Endpoint = desired.Config.Peers[0].Endpoint
	s.reconciled = append(s.reconciled, s.peer.Endpoint)
	s.reads = 0
	if s.verifyDuringReconcile && len(s.reconciled) == 1 {
		s.peer.LastHandshake = time.Now().UTC()
		s.peer.ReceivedBytes++
	}
	if s.trafficDuringReconcile && len(s.reconciled) == 1 {
		s.peer.ReceivedBytes++
	}
	return nil
}

func (s *recoverySession) Snapshot(context.Context) (platform.Snapshot, error) {
	s.reads++
	if s.verify && len(s.reconciled) == 1 && s.reads == 1 {
		if s.handshakeDelay > 0 {
			time.Sleep(s.handshakeDelay)
		}
		s.peer.LastHandshake = time.Now().UTC()
		s.peer.Endpoint = s.roamed
	}
	if s.trafficAfterArm && len(s.reconciled) == 1 && s.reads > 1 {
		s.peer.ReceivedBytes++
	}
	state := s.state
	if state == "" {
		state = "running"
	}
	return platform.Snapshot{State: state, ListenPort: 51820, Peers: []platform.PeerState{s.peer}}, nil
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
			backend := &listenPortProbeBackend{failClose: test.closeFails}
			initial := startListenPortProbeSession(t, backend, &desired)
			port = uint16(desired.Config.Interface.ListenPort)
			backend.failStart = test.secondStartFails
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

func TestEnsureSessionReloadsCorrectedListenPortBeforeRetry(t *testing.T) {
	stalePort := availableAgentUDPPort(t)
	correctedPort := availableAgentUDPPort(t)
	for correctedPort == stalePort {
		correctedPort = availableAgentUDPPort(t)
	}
	stale := probeDesired(stalePort)
	corrected := probeDesired(correctedPort)
	backend := &listenPortProbeBackend{failStart: true}
	runner := &managedRunner{
		backend: backend, desired: stale, currentDesired: stale, sessionNeedsRestart: true,
		reload: func(context.Context) (platform.Desired, error) { return corrected, nil },
	}

	if err := runner.ensureSessionLocked(context.Background()); err == nil {
		t.Fatal("first restart did not report the failed refreshed-config start")
	}
	if runner.session == nil || runner.sessionNeedsRestart {
		t.Fatalf("current config was not restored after refreshed start failure: session=%v restartNeeded=%t", runner.session != nil, runner.sessionNeedsRestart)
	}
	if got := runner.session.(*listenPortProbeSession).port; got != int(stalePort) {
		t.Fatalf("restored listen port = %d, want current port %d", got, stalePort)
	}
	if err := runner.closeSession(context.Background()); err != nil {
		t.Fatalf("close restored current session before retry: %v", err)
	}
	runner.session = nil
	runner.sessionNeedsRestart = true
	if err := runner.ensureSessionLocked(context.Background()); err != nil {
		t.Fatalf("retry with corrected configuration: %v", err)
	}
	defer runner.closeSession(context.Background())

	if got := runner.session.(*listenPortProbeSession).port; got != int(correctedPort) {
		t.Fatalf("restarted listen port = %d, want %d", got, correctedPort)
	}
	if got := runner.currentDesired.Config.Interface.ListenPort; got != int(correctedPort) {
		t.Fatalf("current listen port = %d, want %d", got, correctedPort)
	}
}

func TestEnsureSessionRestoresCurrentDesiredWhenReloadFails(t *testing.T) {
	listenPort := availableAgentUDPPort(t)
	desired := probeDesired(listenPort)
	reloadErr := errors.New("temporary config reload failure")
	backend := &listenPortProbeBackend{}
	runner := &managedRunner{
		backend: backend, desired: desired, currentDesired: desired, sessionNeedsRestart: true,
		reload: func(context.Context) (platform.Desired, error) { return platform.Desired{}, reloadErr },
	}

	if err := runner.ensureSessionLocked(context.Background()); !errors.Is(err, reloadErr) {
		t.Fatalf("ensureSessionLocked() error = %v, want reload error", err)
	}
	defer runner.closeSession(context.Background())
	if runner.session == nil || runner.sessionNeedsRestart || backend.starts != 1 {
		t.Fatalf("current session was not restored: session=%v restartNeeded=%t starts=%d", runner.session != nil, runner.sessionNeedsRestart, backend.starts)
	}
	if got := runner.session.(*listenPortProbeSession).port; got != int(listenPort) {
		t.Fatalf("restored listen port = %d, want %d", got, listenPort)
	}
}

func TestEnsureSessionReservesTimeToRestoreAfterReloadTimeout(t *testing.T) {
	listenPort := availableAgentUDPPort(t)
	desired := probeDesired(listenPort)
	backend := &listenPortProbeBackend{}
	runner := &managedRunner{
		backend: backend, desired: desired, currentDesired: desired, sessionNeedsRestart: true,
		reload: func(ctx context.Context) (platform.Desired, error) {
			<-ctx.Done()
			return platform.Desired{}, ctx.Err()
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), restartStartReserve+restartFallbackReserve+time.Second)
	defer cancel()

	if err := runner.ensureSessionLocked(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ensureSessionLocked() error = %v, want reload timeout", err)
	}
	defer runner.closeSession(context.Background())
	if runner.session == nil || runner.sessionNeedsRestart || backend.starts != 1 {
		t.Fatalf("fallback restart did not run: session=%v restartNeeded=%t starts=%d", runner.session != nil, runner.sessionNeedsRestart, backend.starts)
	}
}

func TestEnsureSessionFallsBackToCurrentDesiredWhenReloadedStartFails(t *testing.T) {
	currentPort := availableAgentUDPPort(t)
	reloadedPort := availableAgentUDPPort(t)
	for reloadedPort == currentPort {
		reloadedPort = availableAgentUDPPort(t)
	}
	current := probeDesired(currentPort)
	reloaded := probeDesired(reloadedPort)
	backend := &listenPortProbeBackend{failStart: true}
	runner := &managedRunner{
		backend: backend, desired: current, currentDesired: current, sessionNeedsRestart: true,
		reload: func(context.Context) (platform.Desired, error) { return reloaded, nil },
	}

	if err := runner.ensureSessionLocked(context.Background()); err == nil || !strings.Contains(err.Error(), "simulated backend restart failure") {
		t.Fatalf("ensureSessionLocked() error = %v, want the failed refreshed-config start reported", err)
	}
	defer runner.closeSession(context.Background())
	if runner.session == nil || runner.sessionNeedsRestart || backend.starts != 1 {
		t.Fatalf("current config fallback did not start: session=%v restartNeeded=%t starts=%d", runner.session != nil, runner.sessionNeedsRestart, backend.starts)
	}
	if got := runner.session.(*listenPortProbeSession).port; got != int(currentPort) {
		t.Fatalf("fallback listen port = %d, want current port %d", got, currentPort)
	}
}

func TestEnsureSessionDoesNotRetryUnchangedConfiguration(t *testing.T) {
	listenPort := availableAgentUDPPort(t)
	desired := probeDesired(listenPort)
	backend := &listenPortProbeBackend{failStart: true}
	runner := &managedRunner{
		backend: backend, desired: desired, currentDesired: desired, sessionNeedsRestart: true,
		reload: func(context.Context) (platform.Desired, error) { return desired, nil },
	}

	if err := runner.ensureSessionLocked(context.Background()); err == nil || !strings.Contains(err.Error(), "simulated backend restart failure") {
		t.Fatalf("ensureSessionLocked() error = %v, want the failed start reported", err)
	}
	if runner.session != nil || backend.starts != 0 {
		t.Fatalf("unchanged configuration was unexpectedly retried: session=%v starts=%d", runner.session != nil, backend.starts)
	}
}

func TestPreserveLiveEndpointsClearsRecoveredEndpointWhenPathReturnsToConfig(t *testing.T) {
	const configured = "198.51.100.2:51820"
	const recovered = "198.51.100.3:42001"
	key := [32]byte{1, 2, 3, 4}
	publicKey := base64.StdEncoding.EncodeToString(key[:])
	desired := probeDesired(51820)
	desired.Config.Peers = []config.Peer{{Name: "other", PublicKey: publicKey, Endpoint: configured, AllowedIPs: []string{"10.216.254.2/32"}}}
	session := &recoverySession{peer: platform.PeerState{PublicKey: publicKey, Endpoint: configured}}
	runner := &managedRunner{
		session: session, desired: desired, currentDesired: desired,
		recovered: map[string]recoveredEndpoint{publicKey: {configured: configured, verified: recovered}},
	}

	if _, err := runner.preserveLiveEndpointsLocked(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, exists := runner.recovered[publicKey]; exists {
		t.Fatal("stale recovered endpoint remains after live path returned to configured endpoint")
	}
}

func probeDesired(port uint16) platform.Desired {
	return platform.Desired{Config: config.Config{
		Version: 1, Mode: "static", Network: config.Network{ID: "mesh", Name: "Mesh"},
		Interface: config.Interface{PrivateKeyFile: "test.key", ListenPort: int(port), Address: []string{"10.216.254.1/32"}},
	}}
}

func startListenPortProbeSession(t *testing.T, backend *listenPortProbeBackend, desired *platform.Desired) platform.Session {
	t.Helper()
	const maxBindAttempts = 3
	for attempt := 0; attempt < maxBindAttempts; attempt++ {
		session, err := backend.Start(context.Background(), *desired)
		if err == nil {
			return session
		}
		if !errors.Is(err, syscall.EADDRINUSE) || attempt == maxBindAttempts-1 {
			t.Fatalf("start test recovery session: %v", err)
		}
		desired.Config.Interface.ListenPort = int(availableAgentUDPPort(t))
	}
	t.Fatal("could not find an available UDP port for the recovery session")
	return nil
}

type listenPortProbeBackend struct {
	starts    int
	failStart bool
	failClose bool
	peers     []platform.PeerState
}

func (*listenPortProbeBackend) Inspect(context.Context) (platform.Snapshot, error) {
	return platform.Snapshot{}, nil
}

func (backend *listenPortProbeBackend) Start(ctx context.Context, desired platform.Desired) (platform.Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if backend.failStart {
		backend.failStart = false
		return nil, errors.New("simulated backend restart failure")
	}
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: desired.Config.Interface.ListenPort})
	if err != nil {
		return nil, err
	}
	backend.starts++
	closeErr := backend.failClose
	backend.failClose = false
	return &listenPortProbeSession{
		listener: listener, port: desired.Config.Interface.ListenPort,
		closeErr: closeErr, peers: backend.peers,
	}, nil
}

type listenPortProbeSession struct {
	listener *net.UDPConn
	port     int
	closeErr bool
	peers    []platform.PeerState
}

func (session *listenPortProbeSession) Reconcile(context.Context, platform.Desired) error { return nil }
func (session *listenPortProbeSession) Snapshot(context.Context) (platform.Snapshot, error) {
	return platform.Snapshot{State: "running", ListenPort: session.port, Peers: session.peers}, nil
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
	for _, test := range []struct {
		name                    string
		successful              bool
		verifiedDuringReconcile bool
		trafficDuringReconcile  bool
		trafficAfterArm         bool
		handshakeDelay          time.Duration
		previousHandshake       time.Time
		snapshotState           string
	}{
		{name: "unverified restores previous endpoint", snapshotState: "running"},
		{name: "verified candidate stays active", successful: true, handshakeDelay: 25 * time.Millisecond, snapshotState: "running"},
		{name: "connected Android snapshot verifies candidate", successful: true, handshakeDelay: 25 * time.Millisecond, snapshotState: "connected"},
		{name: "previous endpoint handshake during activation is not candidate proof", verifiedDuringReconcile: true, snapshotState: "connected"},
		{name: "previous endpoint traffic during activation is not candidate proof", trafficDuringReconcile: true, previousHandshake: time.Now().Add(-time.Minute), snapshotState: "connected"},
		{name: "candidate traffic after armed snapshot verifies candidate", successful: true, trafficAfterArm: true, previousHandshake: time.Now().Add(-time.Minute), snapshotState: "connected"},
	} {
		t.Run(test.name, func(t *testing.T) {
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
			session := &recoverySession{verify: test.successful && !test.trafficAfterArm, verifyDuringReconcile: test.verifiedDuringReconcile, trafficDuringReconcile: test.trafficDuringReconcile, trafficAfterArm: test.trafficAfterArm, handshakeDelay: test.handshakeDelay, roamed: roamed, state: test.snapshotState, peer: platform.PeerState{PublicKey: publicKey, Endpoint: current, LastHandshake: test.previousHandshake}}
			runner := &managedRunner{session: session, currentDesired: desired, desired: desired}
			timeout := 100 * time.Millisecond
			if test.successful {
				timeout = 500 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			reports, err := runner.Recover(ctx, []RecoveryPeer{{Name: "other", Endpoint: candidate, AttemptID: "probe"}})
			if err != nil {
				t.Fatal(err)
			}
			result := reports["other"]
			wantEndpoint, wantState := current, "unverified"
			if test.successful && !test.trafficAfterArm {
				wantEndpoint, wantState = roamed, "verified"
			} else if test.trafficAfterArm {
				wantEndpoint, wantState = candidate, "verified"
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
			if test.successful && result.Handshake.IsZero() {
				t.Fatal("successful attempt has no recorded handshake")
			}
		})
	}
}

func TestProbeListenPortRefusesKernelBackend(t *testing.T) {
	port := availableAgentUDPPort(t)
	desired := probeDesired(port)
	backend := &kernelProbeBackend{}
	initial, err := backend.Start(context.Background(), desired)
	if err != nil {
		t.Fatal(err)
	}
	runner := &managedRunner{backend: backend, session: initial, currentDesired: desired, desired: desired}
	defer runner.closeSession(context.Background())

	probeCalled := false
	_, err = runner.ProbeListenPort(context.Background(), func(context.Context, int) (netip.AddrPort, error) {
		probeCalled = true
		return netip.MustParseAddrPort("203.0.113.1:51820"), nil
	})
	if !errors.Is(err, ErrListenPortProbeDisallowed) {
		t.Fatalf("ProbeListenPort() error = %v, want ErrListenPortProbeDisallowed", err)
	}
	if probeCalled || backend.starts != 1 || runner.session != initial || runner.sessionNeedsRestart {
		t.Fatalf("kernel backend restarted tunnel: probeCalled=%t starts=%d sameSession=%t restartNeeded=%t",
			probeCalled, backend.starts, runner.session == initial, runner.sessionNeedsRestart)
	}
}

func TestProbeListenPortRefusesRestartWhenPeerHasActiveHandshake(t *testing.T) {
	port := availableAgentUDPPort(t)
	desired := probeDesired(port)
	backend := &listenPortProbeBackend{
		peers: []platform.PeerState{{
			PublicKey:     "peer-key",
			Endpoint:      "198.51.100.2:51820",
			LastHandshake: time.Now().UTC().Add(-10 * time.Second),
		}},
	}
	initial := startListenPortProbeSession(t, backend, &desired)
	runner := &managedRunner{backend: backend, session: initial, currentDesired: desired, desired: desired}
	defer runner.closeSession(context.Background())

	probeCalled := false
	_, err := runner.ProbeListenPort(context.Background(), func(context.Context, int) (netip.AddrPort, error) {
		probeCalled = true
		return netip.MustParseAddrPort("203.0.113.1:51820"), nil
	})
	if !errors.Is(err, ErrListenPortProbeDisallowed) {
		t.Fatalf("ProbeListenPort() error = %v, want ErrListenPortProbeDisallowed", err)
	}
	if probeCalled || backend.starts != 1 || runner.session != initial || runner.sessionNeedsRestart {
		t.Fatalf("tunnel restarted despite active peer handshake: probeCalled=%t starts=%d sameSession=%t restartNeeded=%t",
			probeCalled, backend.starts, runner.session == initial, runner.sessionNeedsRestart)
	}
}

func TestEndpointRecoveryImmediatelyVerifiesAlreadyHealthyPeer(t *testing.T) {
	const current = "198.51.100.2:64001"
	const offered = "198.51.100.2:51820"
	key := [32]byte{5, 6, 7, 8}
	publicKey := base64.StdEncoding.EncodeToString(key[:])
	handshake := time.Now().UTC().Add(-15 * time.Second)
	desired := platform.Desired{Config: config.Config{
		Version: 1, Mode: "static", Network: config.Network{ID: "mesh", Name: "Mesh"},
		Interface: config.Interface{PrivateKeyFile: "test.key", ListenPort: 51820, Address: []string{"10.216.254.1/32"}},
		Peers:     []config.Peer{{Name: "other", PublicKey: publicKey, Endpoint: current, AllowedIPs: []string{"10.216.254.2/32"}}},
	}}
	session := &recoverySession{
		state: "running",
		peer:  platform.PeerState{PublicKey: publicKey, Endpoint: current, LastHandshake: handshake},
	}
	runner := &managedRunner{
		session: session, currentDesired: desired, desired: desired,
		peerHealth: peerHealthTracker{
			listenPort: 51820,
			peers: map[string]peerObservation{
				publicKey: {
					previous:      session.peer,
					sampleTime:    snapshotTime{started: time.Now().Add(-2 * time.Second), completed: time.Now().Add(-2 * time.Second)},
					endpointSince: time.Now().Add(-time.Minute),
					verifiedAt:    handshake,
				},
			},
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	reports, err := runner.Recover(ctx, []RecoveryPeer{{Name: "other", Endpoint: offered, AttemptID: "probe"}})
	if err != nil {
		t.Fatal(err)
	}
	result := reports["other"]
	if result.Result != "verified" || result.Endpoint != current || !result.Handshake.Equal(handshake) {
		t.Fatalf("healthy peer recovery result = %+v, want verified on %s", result, current)
	}
}

type kernelProbeBackend struct {
	listenPortProbeBackend
}

func (*kernelProbeBackend) RuntimeDescription() platform.BackendDescription {
	return platform.BackendDescription{Name: "linux-kernel", WireGuardEngine: "kernel", STUNSocket: "ephemeral-port-probe"}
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
