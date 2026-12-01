package agent

import (
	"context"
	"slices"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/platform"
)

const (
	healthSampleInterval     = 5 * time.Second
	maxHealthSampleGap       = 3 * healthSampleInterval
	verificationWindow       = 3 * time.Minute
	minTrafficGrace          = 30 * time.Second
	wireGuardRekeyRetry      = 5 * time.Second
	wireGuardInitiationBytes = 148
	wireGuardKeepaliveBytes  = 32
)

type peerHealthTracker struct {
	peers        map[string]peerObservation
	listenPort   int
	minimumGrace time.Duration
}

type snapshotTime struct {
	started   time.Time
	completed time.Time
}

type peerObservation struct {
	previous       platform.PeerState
	sampleTime     snapshotTime
	endpointSince  time.Time
	verifiedAt     time.Time
	unansweredFrom time.Time
	lastUnanswered time.Time
	unanswered     uint64
	minimumGrace   time.Duration
}

func (tracker *peerHealthTracker) observe(snapshot platform.Snapshot, sampleTime snapshotTime) platform.Snapshot {
	if tracker.listenPort != snapshot.ListenPort {
		tracker.peers = nil
	}
	next := make(map[string]peerObservation, len(snapshot.Peers))
	snapshot.Peers = slices.Clone(snapshot.Peers)
	running := snapshot.State == "running" || snapshot.State == "connected"
	for i, peer := range snapshot.Peers {
		if !running {
			snapshot.Peers[i].PathHealth = &platform.PeerPathHealth{State: "unknown", Evidence: "interface_down"}
			continue
		}
		observation := tracker.peers[peer.PublicKey]
		observation.minimumGrace = tracker.minimumGrace
		observation = observation.observe(peer, sampleTime)
		next[peer.PublicKey] = observation
		snapshot.Peers[i].PathHealth = observation.health()
	}
	tracker.peers = next
	tracker.listenPort = snapshot.ListenPort
	return snapshot
}

func (observation peerObservation) observe(peer platform.PeerState, sampleTime snapshotTime) peerObservation {
	previous := observation.previous
	now, previousSample := sampleTime.completed, observation.sampleTime
	elapsed := now.Sub(previousSample.completed)
	if previousSample.completed.IsZero() || peer.Endpoint != previous.Endpoint ||
		peer.SentBytes < previous.SentBytes || peer.ReceivedBytes < previous.ReceivedBytes ||
		peer.LastHandshake.Before(previous.LastHandshake) || elapsed < 0 || elapsed > maxHealthSampleGap {
		return peerObservation{previous: peer, sampleTime: sampleTime, endpointSince: now, minimumGrace: observation.minimumGrace}
	}
	// A handshake and an endpoint change first seen in the same sample have
	// ambiguous order. A subsequent handshake can verify the observed path.
	newHandshake := peer.LastHandshake.After(previous.LastHandshake) &&
		!peer.LastHandshake.Before(previousSample.started) && !peer.LastHandshake.After(now)
	if newHandshake {
		observation.verifiedAt = peer.LastHandshake
	}
	expired := !observation.lastUnanswered.IsZero() &&
		now.Sub(observation.lastUnanswered) > min(observation.trafficGrace(), verificationWindow)
	if expired || newHandshake || peer.ReceivedBytes > previous.ReceivedBytes ||
		peer.PersistentKeepaliveSeconds != previous.PersistentKeepaliveSeconds {
		observation.unansweredFrom = time.Time{}
		observation.lastUnanswered = time.Time{}
		observation.unanswered = 0
	}
	transmitAllowance := idleTransmitAllowance(now.Sub(previousSample.started), peer.PersistentKeepaliveSeconds)
	if observation.verifiedAt.IsZero() {
		transmitAllowance = idleKeepaliveAllowance(now.Sub(previousSample.started), peer.PersistentKeepaliveSeconds)
	}
	unansweredOutbound := !newHandshake && peer.ReceivedBytes == previous.ReceivedBytes &&
		peer.SentBytes > previous.SentBytes && peer.SentBytes-previous.SentBytes > transmitAllowance
	if unansweredOutbound {
		if observation.unansweredFrom.IsZero() {
			observation.unansweredFrom = now
		}
		observation.lastUnanswered = now
		observation.unanswered++
	}
	observation.previous = peer
	observation.sampleTime = sampleTime
	return observation
}

func idleTransmitAllowance(elapsed time.Duration, keepaliveSeconds int) uint64 {
	// Transfer counters also include protocol traffic. Round each allowance
	// up and leave an extra packet for samples near a timer boundary.
	handshakes := uint64(elapsed/wireGuardRekeyRetry) + 2
	keepalives := uint64(2)
	if keepaliveSeconds > 0 {
		keepalives += uint64(elapsed / (time.Duration(keepaliveSeconds) * time.Second))
	}
	return handshakes*wireGuardInitiationBytes + keepalives*wireGuardKeepaliveBytes
}

func idleKeepaliveAllowance(elapsed time.Duration, keepaliveSeconds int) uint64 {
	if keepaliveSeconds <= 0 {
		return 0
	}
	keepalives := uint64(2) + uint64(elapsed/(time.Duration(keepaliveSeconds)*time.Second))
	return keepalives * wireGuardKeepaliveBytes
}

func (observation peerObservation) trafficGrace() time.Duration {
	keepalive := time.Duration(observation.previous.PersistentKeepaliveSeconds) * time.Second
	grace := observation.minimumGrace
	if grace <= 0 {
		grace = minTrafficGrace
	}
	return max(grace, 2*keepalive)
}

func (observation peerObservation) health() *platform.PeerPathHealth {
	health := &platform.PeerPathHealth{State: "unknown", Evidence: "insufficient_evidence"}
	if observation.previous.Endpoint == "" {
		health.Evidence = "no_endpoint"
		return health
	}
	health.EndpointObservedAt = observation.endpointSince.UTC()
	health.LastVerifiedHandshake = observation.verifiedAt.UTC()
	now := observation.sampleTime.completed
	switch {
	case !observation.verifiedAt.IsZero() && !observation.verifiedAt.After(now) &&
		now.Sub(observation.verifiedAt) <= verificationWindow:
		health.State, health.Evidence = "healthy", "recent_handshake"
	case observation.unanswered >= 2 && observation.lastUnanswered.Sub(observation.unansweredFrom) >= observation.trafficGrace():
		health.State, health.Evidence = "degraded", "unanswered_outbound_traffic"
	}
	return health
}

func (tracker peerHealthTracker) invalidateChangedEndpoints(previous, next []config.Peer) {
	endpoints := make(map[string]string, len(next))
	for _, peer := range next {
		endpoints[peer.PublicKey] = peer.Endpoint
	}
	for _, peer := range previous {
		if endpoint, exists := endpoints[peer.PublicKey]; !exists || endpoint != peer.Endpoint {
			delete(tracker.peers, peer.PublicKey)
		}
	}
}

func (runner *managedRunner) observeSnapshotLocked(ctx context.Context, read func(context.Context) (platform.Snapshot, error)) (platform.Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return platform.Snapshot{}, err
	}
	started := time.Now()
	snapshot, err := read(ctx)
	if err != nil {
		if ctx.Err() == nil {
			runner.peerHealth.peers = nil
		}
		return snapshot, err
	}
	return runner.peerHealth.observe(snapshot, snapshotTime{started: started, completed: time.Now()}), nil
}

// peerSnapshotter allows a backend to skip full interface diagnostics during polling.
type peerSnapshotter interface {
	PeerSnapshot(context.Context) (platform.Snapshot, error)
}

func (runner *managedRunner) pollPeerHealth(ctx context.Context) {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	if len(runner.currentDesired.Config.Peers) == 0 {
		return
	}
	if err := runner.ensureSessionLocked(ctx); err != nil {
		return
	}
	read := runner.session.Snapshot
	if sampler, ok := runner.session.(peerSnapshotter); ok {
		read = sampler.PeerSnapshot
	}
	// Explicit status requests expose snapshot errors.
	_, _ = runner.observeSnapshotLocked(ctx, read)
}

func (runner *managedRunner) samplePeerHealth(ctx context.Context) {
	ticker := time.NewTicker(healthSampleInterval)
	defer ticker.Stop()
	for ctx.Err() == nil {
		sampleCtx, cancel := context.WithTimeout(ctx, healthSampleInterval)
		runner.pollPeerHealth(sampleCtx)
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
