package agent

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/platform"
)

func instantSnapshot(at time.Time) snapshotTime {
	return snapshotTime{started: at, completed: at}
}

func TestPeerHealthAcceptsHandshakeDuringPreviousSnapshotRead(t *testing.T) {
	start := time.Date(2026, time.November, 30, 12, 0, 0, 0, time.UTC)
	peer := platform.PeerState{PublicKey: "peer", Endpoint: "192.0.2.1:51820"}
	observation := peerObservation{}.observe(peer, snapshotTime{started: start, completed: start.Add(2 * time.Second)})
	peer.LastHandshake = start.Add(time.Second)
	observation = observation.observe(peer, instantSnapshot(start.Add(5*time.Second)))
	if health := observation.health(); health.State != "healthy" || !health.LastVerifiedHandshake.Equal(peer.LastHandshake) {
		t.Fatalf("health after handshake during the previous read = %+v", health)
	}
}

func TestPeerHealthVerifiesOnlyNewHandshakeOnObservedEndpoint(t *testing.T) {
	start := time.Date(2026, time.November, 30, 12, 0, 0, 0, time.UTC)
	var tracker peerHealthTracker
	peer := platform.PeerState{PublicKey: "peer", Endpoint: "192.0.2.1:51820", LastHandshake: start.Add(-time.Second)}
	snapshot := platform.Snapshot{State: "running", Peers: []platform.PeerState{peer}}

	health := tracker.observe(snapshot, instantSnapshot(start)).Peers[0].PathHealth
	if health.State != "unknown" || !health.EndpointObservedAt.Equal(start) || !health.LastVerifiedHandshake.IsZero() {
		t.Fatalf("first snapshot health = %+v", health)
	}
	peer.LastHandshake = start.Add(time.Second)
	snapshot.Peers[0] = peer
	health = tracker.observe(snapshot, instantSnapshot(start.Add(5*time.Second))).Peers[0].PathHealth
	if health.State != "healthy" || !health.LastVerifiedHandshake.Equal(peer.LastHandshake) {
		t.Fatalf("verified health = %+v", health)
	}
	if snapshot.Peers[0].PathHealth != nil {
		t.Fatal("observation changed the backend's snapshot")
	}

	peer.Endpoint = "192.0.2.2:51820"
	peer.LastHandshake = start.Add(6 * time.Second)
	snapshot.Peers[0] = peer
	changedAt := start.Add(10 * time.Second)
	health = tracker.observe(snapshot, instantSnapshot(changedAt)).Peers[0].PathHealth
	if health.State != "unknown" || !health.EndpointObservedAt.Equal(changedAt) || !health.LastVerifiedHandshake.IsZero() {
		t.Fatalf("changed endpoint health = %+v", health)
	}

	peer.LastHandshake = changedAt.Add(time.Hour)
	snapshot.Peers[0] = peer
	health = tracker.observe(snapshot, instantSnapshot(changedAt.Add(5*time.Second))).Peers[0].PathHealth
	if health.State != "unknown" {
		t.Fatalf("future handshake health = %+v", health)
	}
}

func TestPeerHealthRequiresSustainedUnansweredTraffic(t *testing.T) {
	for _, test := range []struct {
		name      string
		keepalive int
		degradeAt time.Duration
	}{
		{name: "keepalive off", degradeAt: 35 * time.Second},
		{name: "keepalive on", keepalive: 25, degradeAt: 55 * time.Second},
	} {
		t.Run(test.name, func(t *testing.T) {
			start := time.Date(2026, time.November, 30, 12, 0, 0, 0, time.UTC)
			peer := platform.PeerState{PublicKey: "peer", Endpoint: "192.0.2.1:51820", PersistentKeepaliveSeconds: test.keepalive}
			var tracker peerHealthTracker
			sample := func(at time.Time) *platform.PeerPathHealth {
				return tracker.observe(platform.Snapshot{State: "running", Peers: []platform.PeerState{peer}}, instantSnapshot(at)).Peers[0].PathHealth
			}
			for elapsed := time.Duration(0); elapsed <= time.Minute; elapsed += healthSampleInterval {
				if health := sample(start.Add(elapsed)); health.State != "unknown" {
					t.Fatalf("idle peer health at %s = %+v", elapsed, health)
				}
			}
			start = start.Add(time.Minute)
			for elapsed := healthSampleInterval; elapsed <= test.degradeAt; elapsed += healthSampleInterval {
				peer.SentBytes += 1024
				want := "unknown"
				if elapsed == test.degradeAt {
					want = "degraded"
				}
				if health := sample(start.Add(elapsed)); health.State != want {
					t.Fatalf("health at %s = %+v, want %s", elapsed, health, want)
				}
			}
			peer.ReceivedBytes += 32
			if health := sample(start.Add(test.degradeAt + healthSampleInterval)); health.State != "unknown" {
				t.Fatalf("health after receive = %+v", health)
			}
		})
	}
}

func TestHandshakeRetriesDegradeUnverifiedPeerAfterTrafficGrace(t *testing.T) {
	start := time.Date(2026, time.November, 30, 12, 0, 0, 0, time.UTC)
	peer := platform.PeerState{PublicKey: "peer", Endpoint: "192.0.2.1:51820", PersistentKeepaliveSeconds: 25}
	observation := peerObservation{}.observe(peer, instantSnapshot(start))
	for elapsed := healthSampleInterval; elapsed <= 2*time.Minute; elapsed += healthSampleInterval {
		if elapsed%(25*time.Second) == 0 {
			peer.SentBytes += wireGuardKeepaliveBytes
		}
		observation = observation.observe(peer, instantSnapshot(start.Add(elapsed)))
		if health := observation.health(); health.State != "unknown" {
			t.Fatalf("idle protocol traffic at %s gave health %+v", elapsed, health)
		}
	}
	for elapsed := 2*time.Minute + healthSampleInterval; elapsed <= 3*time.Minute; elapsed += healthSampleInterval {
		peer.SentBytes += wireGuardInitiationBytes
		observation = observation.observe(peer, instantSnapshot(start.Add(elapsed)))
		want := "unknown"
		if elapsed >= 175*time.Second {
			want = "degraded"
		}
		if health := observation.health(); health.State != want {
			t.Fatalf("handshake retry traffic at %s gave health %+v, want %s", elapsed, health, want)
		}
	}
}

func TestPeerHealthExpiresAHandshakeWithoutDeclaringIdlePeerDegraded(t *testing.T) {
	start := time.Date(2026, time.November, 30, 12, 0, 0, 0, time.UTC)
	peer := platform.PeerState{PublicKey: "peer", Endpoint: "192.0.2.1:51820"}
	observation := peerObservation{}.observe(peer, instantSnapshot(start))
	peer.LastHandshake = start.Add(time.Second)
	for elapsed := healthSampleInterval; elapsed <= verificationWindow+healthSampleInterval; elapsed += healthSampleInterval {
		observation = observation.observe(peer, instantSnapshot(start.Add(elapsed)))
	}
	if health := observation.health(); health.State != "unknown" || !health.LastVerifiedHandshake.Equal(peer.LastHandshake) {
		t.Fatalf("expired path health = %+v", health)
	}
}

func TestPeerHealthForgetsPeerAfterEndpointReconfigure(t *testing.T) {
	start := time.Date(2026, time.November, 30, 12, 0, 0, 0, time.UTC)
	peer := platform.PeerState{PublicKey: "peer", Endpoint: "192.0.2.1:51820"}
	var tracker peerHealthTracker
	snapshot := platform.Snapshot{State: "running", Peers: []platform.PeerState{peer}}
	tracker.observe(snapshot, instantSnapshot(start))
	peer.LastHandshake = start.Add(time.Second)
	snapshot.Peers[0] = peer
	tracker.observe(snapshot, instantSnapshot(start.Add(5*time.Second)))

	tracker.invalidateChangedEndpoints(
		[]config.Peer{{PublicKey: peer.PublicKey, Endpoint: peer.Endpoint}},
		[]config.Peer{{PublicKey: peer.PublicKey, Endpoint: "192.0.2.2:51820"}},
	)
	observed := tracker.observe(snapshot, instantSnapshot(start.Add(10*time.Second)))
	if health := observed.Peers[0].PathHealth; health.State != "unknown" || !health.LastVerifiedHandshake.IsZero() {
		t.Fatalf("health after reconfiguration = %+v", health)
	}
	encoded, err := json.Marshal(observed.Peers[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"path_health":{"state":"unknown"`) ||
		strings.Contains(string(encoded), `"last_verified_handshake"`) {
		t.Fatalf("unexpected public peer JSON: %s", encoded)
	}
}

func TestPeerHealthForgetsVerificationAfterLocalPathChanges(t *testing.T) {
	for _, test := range []struct {
		name       string
		state      string
		listenPort int
	}{
		{name: "interface down", state: "down", listenPort: 51820},
		{name: "listen port changed", state: "running", listenPort: 51821},
	} {
		t.Run(test.name, func(t *testing.T) {
			start := time.Date(2026, time.November, 30, 12, 0, 0, 0, time.UTC)
			var tracker peerHealthTracker
			snapshot := platform.Snapshot{State: "running", ListenPort: 51820, Peers: []platform.PeerState{{
				PublicKey: "peer", Endpoint: "192.0.2.1:51820",
			}}}
			tracker.observe(snapshot, instantSnapshot(start))
			snapshot.Peers[0].LastHandshake = start.Add(time.Second)
			if health := tracker.observe(snapshot, instantSnapshot(start.Add(5*time.Second))).Peers[0].PathHealth; health.State != "healthy" {
				t.Fatalf("health before the change = %+v", health)
			}
			snapshot.State = test.state
			snapshot.ListenPort = test.listenPort
			if health := tracker.observe(snapshot, instantSnapshot(start.Add(10*time.Second))).Peers[0].PathHealth; health.State != "unknown" {
				t.Fatalf("health immediately after the change = %+v", health)
			}
			snapshot.State = "running"
			health := tracker.observe(snapshot, instantSnapshot(start.Add(15*time.Second))).Peers[0].PathHealth
			if health.State != "unknown" || !health.LastVerifiedHandshake.IsZero() {
				t.Fatalf("health after the next running sample = %+v", health)
			}
		})
	}
}
