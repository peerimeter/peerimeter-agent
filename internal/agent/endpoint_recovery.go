package agent

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/platform"
)

const recoveryProbeInterval = 3 * time.Second
const recoveryProbePort = 60481

var (
	errRecoveryInProgress = errors.New("endpoint recovery is in progress")
	// ErrListenPortProbeDisallowed indicates that probing the configured
	// WireGuard listen port by restarting the tunnel is not permitted (for
	// example, on kernel backends or while peers have active handshakes).
	ErrListenPortProbeDisallowed = errors.New("listen-port probe is disallowed while preserving the active WireGuard tunnel")
)

type RecoveryRuntime interface {
	SetHealthGrace(time.Duration)
	Snapshot(context.Context) (platform.Snapshot, error)
	ProbeMappedAddress(context.Context, string) (netip.AddrPort, error)
	ProbeListenPort(context.Context, func(context.Context, int) (netip.AddrPort, error)) (netip.AddrPort, error)
	Config() config.Config
	Recover(context.Context, []RecoveryPeer) (map[string]platform.PeerRecovery, error)
}

func (runner *managedRunner) ProbeMappedAddress(ctx context.Context, server string) (netip.AddrPort, error) {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	if err := runner.ensureSessionLocked(ctx); err != nil {
		return netip.AddrPort{}, err
	}
	prober, ok := runner.session.(platform.MappedEndpointProber)
	if !ok {
		return netip.AddrPort{}, errors.New("active WireGuard backend cannot probe through its listening socket")
	}
	return prober.ProbeMappedAddress(ctx, server)
}

// ProbeListenPort briefly stops the managed tunnel, probes its configured UDP
// port, and restores the tunnel before returning. Kernel backends and sessions
// with active peer handshakes refuse to restart the tunnel and return
// ErrListenPortProbeDisallowed so callers can fall back to an ephemeral STUN
// probe without interrupting traffic. Userspace sessions should use
// ProbeMappedAddress instead to avoid interrupting traffic.
func (runner *managedRunner) ProbeListenPort(ctx context.Context, probe func(context.Context, int) (netip.AddrPort, error)) (netip.AddrPort, error) {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	if runner.recovering {
		return netip.AddrPort{}, errRecoveryInProgress
	}
	if runner.backend == nil || runner.session == nil {
		return netip.AddrPort{}, errors.New("managed WireGuard session is unavailable")
	}
	if platform.DescribeBackend(runner.backend).WireGuardEngine == "kernel" {
		return netip.AddrPort{}, ErrListenPortProbeDisallowed
	}
	if probe == nil {
		return netip.AddrPort{}, errors.New("listen-port probe is required")
	}
	if err := runner.ensureSessionLocked(ctx); err != nil {
		return netip.AddrPort{}, err
	}
	snapshot, err := runner.observeSnapshotLocked(ctx, runner.session.Snapshot)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if hasActivePeerHandshake(snapshot) {
		return netip.AddrPort{}, ErrListenPortProbeDisallowed
	}
	desired := runner.preserveLiveEndpointsFromSnapshotLocked(snapshot)
	port := desired.Config.Interface.ListenPort
	if port < 1 || port > 65535 {
		return netip.AddrPort{}, errors.New("managed WireGuard listen port is invalid")
	}
	stopCtx, cancelStop := context.WithTimeout(context.Background(), 10*time.Second)
	closeErr := runner.session.Close(stopCtx)
	cancelStop()
	if closeErr != nil {
		runner.sessionNeedsRestart = true
		_, restartErr := runner.startProbeReplacement(desired)
		if restartErr == nil {
			runner.sessionNeedsRestart = false
		}
		return netip.AddrPort{}, errors.Join(closeErr, restartErr)
	}
	runner.sessionNeedsRestart = true
	var endpoint netip.AddrPort
	var probeErr error
	if ctx.Err() != nil {
		probeErr = ctx.Err()
	} else {
		endpoint, probeErr = probe(ctx, port)
	}
	_, restartErr := runner.startProbeReplacement(desired)
	if restartErr == nil {
		runner.sessionNeedsRestart = false
	}
	return endpoint, errors.Join(probeErr, restartErr)
}

func (runner *managedRunner) startProbeReplacement(desired platform.Desired) (platform.Session, error) {
	runner.startMu.Lock()
	if runner.shutdownStarted.Load() {
		runner.startMu.Unlock()
		return nil, errors.New("tunnel restart cancelled because shutdown began")
	}
	runner.startingSession.Store(true)
	runner.startMu.Unlock()
	defer func() {
		runner.startMu.Lock()
		runner.startingSession.Store(false)
		runner.startMu.Unlock()
	}()

	startCtx, cancelStart := context.WithTimeout(context.Background(), 15*time.Second)
	session, err := runner.backend.Start(startCtx, desired)
	cancelStart()
	if err != nil {
		return nil, err
	}
	runner.startMu.Lock()
	runner.session = session
	runner.shutdownSession.Store(&managedSession{session: session})
	runner.startMu.Unlock()
	return session, nil
}

func hasActivePeerHandshake(snapshot platform.Snapshot) bool {
	for _, peer := range snapshot.Peers {
		if peer.PathHealth != nil && peer.PathHealth.State == "healthy" {
			return true
		}
		if !peer.LastHandshake.IsZero() && (peer.PathHealth == nil || peer.PathHealth.State != "degraded") {
			return true
		}
	}
	return false
}

func (runner *managedRunner) preserveLiveEndpointsLocked(ctx context.Context) (platform.Desired, error) {
	snapshot, err := runner.session.Snapshot(ctx)
	if err != nil {
		return platform.Desired{}, err
	}
	return runner.preserveLiveEndpointsFromSnapshotLocked(snapshot), nil
}

func (runner *managedRunner) preserveLiveEndpointsFromSnapshotLocked(snapshot platform.Snapshot) platform.Desired {
	desired := runner.withRecoveredEndpoints(runner.currentDesired)
	liveEndpoints := make(map[string]string, len(snapshot.Peers))
	for _, peer := range snapshot.Peers {
		endpoint, err := netip.ParseAddrPort(peer.Endpoint)
		if err == nil && endpoint.Port() > 0 {
			liveEndpoints[peer.PublicKey] = endpoint.String()
		}
	}
	desired.Config.Peers = slices.Clone(desired.Config.Peers)
	configured := make(map[string]string, len(runner.currentDesired.Config.Peers))
	for _, peer := range runner.currentDesired.Config.Peers {
		configured[peer.PublicKey] = peer.Endpoint
	}
	for i := range desired.Config.Peers {
		if endpoint, ok := liveEndpoints[desired.Config.Peers[i].PublicKey]; ok {
			desired.Config.Peers[i].Endpoint = endpoint
		}
	}
	if err := config.Validate(desired.Config, runtime.GOOS); err != nil {
		return runner.withRecoveredEndpoints(runner.currentDesired)
	}
	if runner.recovered == nil {
		runner.recovered = make(map[string]recoveredEndpoint)
	}
	for _, peer := range desired.Config.Peers {
		configuredEndpoint := configured[peer.PublicKey]
		if peer.Endpoint == configuredEndpoint {
			if recovered, ok := runner.recovered[peer.PublicKey]; ok && recovered.configured == configuredEndpoint {
				delete(runner.recovered, peer.PublicKey)
			}
			continue
		}
		runner.recovered[peer.PublicKey] = recoveredEndpoint{configured: configuredEndpoint, verified: peer.Endpoint}
	}
	return desired
}

func (runner *managedRunner) SetHealthGrace(grace time.Duration) {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	runner.peerHealth.minimumGrace = grace
}

type RecoveryPeer struct {
	Name, Endpoint, AttemptID string
}

type recoveredEndpoint struct {
	configured, verified string
}

func (runner *managedRunner) Config() config.Config {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	return runner.currentDesired.Config
}

func (runner *managedRunner) Snapshot(ctx context.Context) (platform.Snapshot, error) {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	if err := runner.ensureSessionLocked(ctx); err != nil {
		return platform.Snapshot{}, err
	}
	snapshot, err := runner.observeSnapshotLocked(ctx, runner.session.Snapshot)
	if err != nil {
		return snapshot, err
	}
	configured := make(map[string]string, len(runner.currentDesired.Config.Peers))
	for _, peer := range runner.currentDesired.Config.Peers {
		configured[peer.PublicKey] = peer.Name
	}
	for i := range snapshot.Peers {
		peer := &snapshot.Peers[i]
		peer.Name = configured[peer.PublicKey]
		if result, ok := runner.lastRecovery[peer.PublicKey]; ok {
			peer.LastRecovery = &result
		}
	}
	return snapshot, nil
}

type recoveryProbe struct {
	RecoveryPeer
	publicKey        string
	destination      netip.Addr
	initialHandshake time.Time
	initialRxBytes   uint64
	initialEndpoint  string
	startedAt        time.Time
	alreadyHealthy   bool
	healthyHandshake time.Time
}

type verifiedPath struct {
	endpoint  string
	handshake time.Time
}

func (runner *managedRunner) Recover(ctx context.Context, offers []RecoveryPeer) (results map[string]platform.PeerRecovery, err error) {
	base, probes, err := runner.beginRecovery(ctx, offers)
	if err != nil || len(probes) == 0 {
		runner.recordSkippedRecovery(offers, err)
		return nil, err
	}
	verified := make(map[string]verifiedPath)
	for key, probe := range probes {
		if probe.alreadyHealthy && probe.initialEndpoint != "" {
			verified[key] = verifiedPath{endpoint: probe.initialEndpoint, handshake: probe.healthyHandshake}
		}
	}
	defer func() {
		results, err = runner.finishRecovery(base, probes, verified, ctx.Err())
	}()
	if len(verified) == len(probes) {
		return nil, nil
	}
	for ctx.Err() == nil {
		for _, probe := range probes {
			if verified[probe.publicKey].endpoint == "" {
				sendRecoveryProbe(ctx, base.Config.Interface.Address, netip.AddrPortFrom(probe.destination, recoveryProbePort))
			}
		}
		snapshot, snapshotErr := runner.Snapshot(ctx)
		if snapshotErr == nil && (snapshot.State == "running" || snapshot.State == "connected") {
			now := time.Now()
			for _, peer := range snapshot.Peers {
				probe, ok := probes[peer.PublicKey]
				if !ok || peer.Endpoint == "" {
					continue
				}
				freshHandshake := peer.LastHandshake.After(probe.initialHandshake) &&
					peer.LastHandshake.After(probe.startedAt) && !peer.LastHandshake.After(now)
				activeSessionTraffic := peer.ReceivedBytes > probe.initialRxBytes &&
					peer.Endpoint == probe.Endpoint && !peer.LastHandshake.IsZero()
				if freshHandshake || activeSessionTraffic {
					// A new handshake can learn the authenticated source in
					// the same read. Keep that roamed endpoint as the result.
					verified[peer.PublicKey] = verifiedPath{peer.Endpoint, peer.LastHandshake}
				}
			}
		}
		if len(verified) == len(probes) {
			break
		}
		timer := time.NewTimer(recoveryProbeInterval)
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
		timer.Stop()
	}
	return nil, nil
}

func (runner *managedRunner) recordSkippedRecovery(offers []RecoveryPeer, cause error) {
	if errors.Is(cause, errRecoveryInProgress) || len(offers) == 0 {
		return
	}
	runner.mu.Lock()
	defer runner.mu.Unlock()
	if runner.lastRecovery == nil {
		runner.lastRecovery = make(map[string]platform.PeerRecovery)
	}
	code := "unsupported"
	if cause != nil {
		code = "reconcile_failed"
	}
	for _, offer := range offers {
		for _, peer := range runner.currentDesired.Config.Peers {
			if offer.Name == peer.Name {
				runner.lastRecovery[peer.PublicKey] = platform.PeerRecovery{AttemptID: offer.AttemptID, Result: code, At: time.Now().UTC()}
				break
			}
		}
	}
}

func (runner *managedRunner) pruneRecovery(peers []config.Peer) {
	active := make(map[string]string, len(peers))
	for _, peer := range peers {
		active[peer.PublicKey] = peer.Endpoint
	}
	for key, endpoint := range runner.recovered {
		if configured, exists := active[key]; !exists || endpoint.configured != configured {
			delete(runner.recovered, key)
		}
	}
	for key := range runner.lastRecovery {
		if _, exists := active[key]; !exists {
			delete(runner.lastRecovery, key)
		}
	}
}

func (runner *managedRunner) beginRecovery(ctx context.Context, offers []RecoveryPeer) (platform.Desired, map[string]recoveryProbe, error) {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	if runner.recovering {
		return platform.Desired{}, nil, errRecoveryInProgress
	}
	if err := runner.ensureSessionLocked(ctx); err != nil {
		return platform.Desired{}, nil, err
	}
	base := runner.withRecoveredEndpoints(runner.currentDesired)
	snapshot, err := runner.observeSnapshotLocked(ctx, runner.session.Snapshot)
	if err != nil {
		return base, nil, err
	}
	observed := make(map[string]platform.PeerState, len(snapshot.Peers))
	for _, peer := range snapshot.Peers {
		observed[peer.PublicKey] = peer
	}
	byName := make(map[string]RecoveryPeer, len(offers))
	for _, offer := range offers {
		byName[offer.Name] = offer
	}
	next := base
	next.Config.Peers = slices.Clone(base.Config.Peers)
	probes := make(map[string]recoveryProbe)
	for i, peer := range base.Config.Peers {
		offer, ok := byName[peer.Name]
		current, running := observed[peer.PublicKey]
		destination, valid := recoveryDestination(peer.AllowedIPs)
		if !ok || !running || !valid {
			continue
		}
		alreadyHealthy := current.PathHealth != nil && current.PathHealth.State == "healthy" &&
			current.Endpoint != "" && !current.PathHealth.LastVerifiedHandshake.IsZero()
		if offer.Endpoint != "" && (current.PathHealth == nil || current.PathHealth.State != "healthy") {
			next.Config.Peers[i].Endpoint = offer.Endpoint
		}
		var healthyHandshake time.Time
		if alreadyHealthy {
			healthyHandshake = current.PathHealth.LastVerifiedHandshake
		}
		probes[peer.PublicKey] = recoveryProbe{
			RecoveryPeer: offer, publicKey: peer.PublicKey, destination: destination, initialEndpoint: current.Endpoint,
			initialHandshake: current.LastHandshake, initialRxBytes: current.ReceivedBytes,
			alreadyHealthy: alreadyHealthy, healthyHandshake: healthyHandshake,
		}
	}
	if len(probes) == 0 {
		return base, nil, nil
	}
	if err := config.Validate(next.Config, runtime.GOOS); err != nil {
		return base, nil, errors.New("recovery endpoint conflicts with the tunnel configuration")
	}
	if err := runner.session.Reconcile(ctx, next); err != nil {
		return base, nil, err
	}
	// Start after Reconcile so a handshake on the previous endpoint cannot
	// verify the candidate while configuration is being applied.
	started := time.Now()
	for key, probe := range probes {
		probe.startedAt = started
		probes[key] = probe
	}
	runner.peerHealth.invalidateChangedEndpoints(base.Config.Peers, next.Config.Peers)
	// Begin observing the temporary path before any probe can produce a handshake.
	armed, err := runner.observeSnapshotLocked(ctx, runner.session.Snapshot)
	if err != nil {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return base, nil, errors.Join(err, runner.session.Reconcile(cleanup, base))
	}
	armedPeers := make(map[string]struct{}, len(armed.Peers))
	for _, peer := range armed.Peers {
		armedPeers[peer.PublicKey] = struct{}{}
		if probe, ok := probes[peer.PublicKey]; ok {
			// Counters can increase on the previous endpoint before Reconcile
			// installs the candidate, so only count traffic after this snapshot.
			probe.initialRxBytes = peer.ReceivedBytes
			if probe.alreadyHealthy && (peer.Endpoint != probe.initialEndpoint || !peer.LastHandshake.Equal(probe.healthyHandshake)) {
				probe.alreadyHealthy = false
				probe.healthyHandshake = time.Time{}
			}
			probes[peer.PublicKey] = probe
		}
	}
	for key := range probes {
		if _, ok := armedPeers[key]; !ok {
			delete(probes, key)
		}
	}
	for key, probe := range probes {
		if probe.startedAt.IsZero() {
			delete(probes, key)
		}
	}
	if len(probes) == 0 {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return base, nil, runner.session.Reconcile(cleanup, base)
	}
	runner.recovering = true
	return base, probes, nil
}

func (runner *managedRunner) finishRecovery(base platform.Desired, probes map[string]recoveryProbe, verified map[string]verifiedPath, cause error) (map[string]platform.PeerRecovery, error) {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	defer func() { runner.recovering = false }()
	final := base
	final.Config.Peers = slices.Clone(base.Config.Peers)
	for i, peer := range final.Config.Peers {
		if probe, ok := probes[peer.PublicKey]; ok {
			if path := verified[peer.PublicKey]; path.endpoint != "" {
				final.Config.Peers[i].Endpoint = path.endpoint
			} else if probe.initialEndpoint != "" {
				final.Config.Peers[i].Endpoint = probe.initialEndpoint
			}
		}
	}
	cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := config.Validate(final.Config, runtime.GOOS); err != nil {
		verified = nil
		final = base
	}
	err := runner.session.Reconcile(cleanup, final)
	if err != nil {
		verified = nil
		err = errors.Join(err, runner.session.Reconcile(cleanup, base))
	}
	if runner.recovered == nil {
		runner.recovered = make(map[string]recoveredEndpoint)
	}
	if runner.lastRecovery == nil {
		runner.lastRecovery = make(map[string]platform.PeerRecovery)
	}
	results := make(map[string]platform.PeerRecovery)
	for i, peer := range final.Config.Peers {
		probe, ok := probes[peer.PublicKey]
		if !ok {
			continue
		}
		result := "unverified"
		switch {
		case err != nil:
			result = "reconcile_failed"
		case verified[peer.PublicKey].endpoint != "":
			result = "verified"
		case errors.Is(cause, context.Canceled):
			result = "cancelled"
		}
		if err == nil {
			runner.recovered[peer.PublicKey] = recoveredEndpoint{runner.currentDesired.Config.Peers[i].Endpoint, peer.Endpoint}
		}
		path := verified[peer.PublicKey]
		if observation, ok := runner.peerHealth.peers[peer.PublicKey]; path.endpoint != "" && ok &&
			observation.previous.Endpoint == path.endpoint && !observation.previous.LastHandshake.Before(path.handshake) {
			observation.verifiedAt = path.handshake
			runner.peerHealth.peers[peer.PublicKey] = observation
		}
		entry := platform.PeerRecovery{AttemptID: probe.AttemptID, Result: result, At: time.Now().UTC(), Endpoint: path.endpoint, Handshake: path.handshake, PublicKey: peer.PublicKey}
		runner.lastRecovery[peer.PublicKey] = entry
		results[probe.Name] = entry
	}
	return results, err
}

func (runner *managedRunner) withRecoveredEndpoints(desired platform.Desired) platform.Desired {
	if len(runner.recovered) == 0 {
		return desired
	}
	effective := desired
	effective.Config.Peers = slices.Clone(desired.Config.Peers)
	for i, peer := range desired.Config.Peers {
		if endpoint, ok := runner.recovered[peer.PublicKey]; ok && endpoint.configured == peer.Endpoint {
			effective.Config.Peers[i].Endpoint = endpoint.verified
		}
	}
	if config.Validate(effective.Config, runtime.GOOS) != nil {
		return desired
	}
	return effective
}

func recoveryDestination(prefixes []string) (netip.Addr, bool) {
	for _, raw := range prefixes {
		prefix, err := netip.ParsePrefix(raw)
		if err == nil && prefix.Addr().Is4() && prefix.Bits() == 32 {
			return prefix.Addr(), true
		}
	}
	return netip.Addr{}, false
}

func sendRecoveryProbe(ctx context.Context, prefixes []string, destination netip.AddrPort) {
	for _, raw := range prefixes {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || !prefix.Addr().Is4() {
			continue
		}
		dialer := net.Dialer{LocalAddr: net.UDPAddrFromAddrPort(netip.AddrPortFrom(prefix.Addr(), 0)), Timeout: time.Second}
		conn, err := dialer.DialContext(ctx, "udp4", destination.String())
		if err == nil {
			_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
			_, _ = conn.Write([]byte{0})
			_ = conn.Close()
		}
		return
	}
}
