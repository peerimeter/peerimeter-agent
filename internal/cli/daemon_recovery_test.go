package cli

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/agent"
	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/platform"
	"github.com/peerimeter/peerimeter-agent/internal/serviceapi"
	"github.com/peerimeter/peerimeter-agent/internal/stunprobe"
)

func TestKernelProbeUnavailableUsesListenPortFallback(t *testing.T) {
	want := netip.MustParseAddrPort("198.51.100.10:64001")
	runner := &endpointProbeRuntimeStub{mappedErr: platform.ErrMappedEndpointProbeUnavailable}
	got, err := probeWireGuardMapping(context.Background(), runner, func(_ context.Context, port int) (netip.AddrPort, error) {
		if port != 51820 {
			t.Fatalf("listen-port fallback received port %d, want configured port 51820", port)
		}
		return want, nil
	}, func(context.Context) (netip.AddrPort, error) {
		t.Fatal("ephemeral fallback should not run when listen-port probe succeeds")
		return netip.AddrPort{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.endpoint != want || got.activeSocket || got.ephemeral || runner.listenPortCalls != 1 || runner.activeCalls != 1 {
		t.Fatalf("fallback result=%+v listenPortCalls=%d activeCalls=%d", got, runner.listenPortCalls, runner.activeCalls)
	}
}

func TestDisallowedListenPortProbeFallsBackToEphemeralSTUN(t *testing.T) {
	want := netip.MustParseAddrPort("198.51.100.10:54321")
	runner := &endpointProbeRuntimeStub{
		mappedErr:     platform.ErrMappedEndpointProbeUnavailable,
		listenPortErr: agent.ErrListenPortProbeDisallowed,
	}
	ephemeralCalls := 0
	got, err := probeWireGuardMapping(context.Background(), runner, func(context.Context, int) (netip.AddrPort, error) {
		t.Fatal("listen-port probe callback should not run when disallowed")
		return netip.AddrPort{}, nil
	}, func(context.Context) (netip.AddrPort, error) {
		ephemeralCalls++
		return want, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.endpoint != want || got.activeSocket || !got.ephemeral || ephemeralCalls != 1 || runner.listenPortCalls != 1 {
		t.Fatalf("ephemeral fallback result=%+v ephemeralCalls=%d listenPortCalls=%d", got, ephemeralCalls, runner.listenPortCalls)
	}
}

type endpointProbeRuntimeStub struct {
	mappedErr       error
	listenPortErr   error
	activeCalls     int
	listenPortCalls int
	cfg             config.Config
}

func (runner *endpointProbeRuntimeStub) SetHealthGrace(time.Duration) {}
func (runner *endpointProbeRuntimeStub) Snapshot(context.Context) (platform.Snapshot, error) {
	return platform.Snapshot{}, nil
}
func (runner *endpointProbeRuntimeStub) ProbeMappedAddress(context.Context, string) (netip.AddrPort, error) {
	runner.activeCalls++
	return netip.AddrPort{}, runner.mappedErr
}
func (runner *endpointProbeRuntimeStub) ProbeListenPort(ctx context.Context, probe func(context.Context, int) (netip.AddrPort, error)) (netip.AddrPort, error) {
	runner.listenPortCalls++
	if runner.listenPortErr != nil {
		return netip.AddrPort{}, runner.listenPortErr
	}
	return probe(ctx, 51820)
}
func (runner *endpointProbeRuntimeStub) Config() config.Config { return runner.cfg }
func (*endpointProbeRuntimeStub) Recover(context.Context, []agent.RecoveryPeer) (map[string]platform.PeerRecovery, error) {
	return nil, nil
}

func TestActiveSocketProbeDoesNotUseKernelFallbackForSTUNFailure(t *testing.T) {
	runner := &endpointProbeRuntimeStub{mappedErr: errors.New("STUN server timed out")}
	got, err := probeWireGuardMapping(context.Background(), runner, func(context.Context, int) (netip.AddrPort, error) {
		t.Fatal("kernel fallback was used after a real active-socket probe failure")
		return netip.AddrPort{}, nil
	}, func(context.Context) (netip.AddrPort, error) {
		t.Fatal("ephemeral fallback was used after a real active-socket probe failure")
		return netip.AddrPort{}, nil
	})
	if err == nil || got.activeSocket || runner.listenPortCalls != 0 || runner.activeCalls != len(stunprobe.DefaultServers) {
		t.Fatalf("probe result=%+v error=%v listenPortCalls=%d activeCalls=%d", got, err, runner.listenPortCalls, runner.activeCalls)
	}
}

func TestObservedEndpointRequiresVerifiedHealthyPath(t *testing.T) {
	verifiedAt := time.Date(2026, time.December, 1, 12, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name     string
		endpoint string
		health   *platform.PeerPathHealth
		want     string
	}{
		{name: "healthy path reports runtime endpoint", endpoint: "89.134.15.107:64119", health: &platform.PeerPathHealth{State: "healthy", LastVerifiedHandshake: verifiedAt}, want: "89.134.15.107:64119"},
		{name: "unknown path omits endpoint", endpoint: "89.134.15.107:64119", health: &platform.PeerPathHealth{State: "unknown", LastVerifiedHandshake: verifiedAt}},
		{name: "missing handshake omits endpoint", endpoint: "89.134.15.107:64119", health: &platform.PeerPathHealth{State: "healthy"}},
		{name: "invalid endpoint is omitted", endpoint: "not-an-address", health: &platform.PeerPathHealth{State: "healthy", LastVerifiedHandshake: verifiedAt}},
		{name: "scoped endpoint is omitted", endpoint: "[fe80::1%wlan0]:51820", health: &platform.PeerPathHealth{State: "healthy", LastVerifiedHandshake: verifiedAt}},
		{name: "private endpoint is omitted", endpoint: "192.168.1.10:51820", health: &platform.PeerPathHealth{State: "healthy", LastVerifiedHandshake: verifiedAt}},
		{name: "carrier-grade NAT endpoint is omitted", endpoint: "100.64.1.10:51820", health: &platform.PeerPathHealth{State: "healthy", LastVerifiedHandshake: verifiedAt}},
		{name: "missing health is omitted", endpoint: "89.134.15.107:64119"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := observedEndpoint(platform.PeerState{Endpoint: test.endpoint}, test.health)
			if got != test.want {
				t.Fatalf("observedEndpoint() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestPeerHealthReportsRequireAnActiveSnapshot(t *testing.T) {
	publicKey := make([]byte, 32)
	publicKey[0] = 1
	validPublicKey := base64.StdEncoding.EncodeToString(publicKey)
	zeroPublicKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	for _, test := range []struct {
		name     string
		snapshot platform.Snapshot
		want     bool
	}{
		{name: "connected", snapshot: platform.Snapshot{State: "connected", PublicKey: validPublicKey}, want: true},
		{name: "running", snapshot: platform.Snapshot{State: "running", PublicKey: validPublicKey}, want: true},
		{name: "legacy up", snapshot: platform.Snapshot{State: "up", PublicKey: validPublicKey}, want: true},
		{name: "disconnected", snapshot: platform.Snapshot{State: "disconnected", PublicKey: validPublicKey}},
		{name: "missing identity", snapshot: platform.Snapshot{State: "connected"}},
		{name: "zero key", snapshot: platform.Snapshot{State: "connected", PublicKey: zeroPublicKey}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := peerHealthSnapshotIsReportable(test.snapshot); got != test.want {
				t.Fatalf("peer health snapshot reportable = %t, want %t", got, test.want)
			}
		})
	}

	loop := daemonRecovery{}
	loop.reportHealth(context.Background(), platform.Snapshot{State: "disconnected"}, time.Now())
}

func TestPublicIPChangeSchedulesListenPortRefresh(t *testing.T) {
	now := time.Date(2026, time.December, 2, 12, 0, 0, 0, time.UTC)
	loop := daemonRecovery{
		lastPublicIP: netip.MustParseAddr("198.51.100.10"),
		retries:      recoveryRetryLimit,
		nextRefresh:  now.Add(time.Minute),
	}
	probeCalls := 0
	loop.checkPublicIPWith(context.Background(), now, func(context.Context) (netip.Addr, error) {
		probeCalls++
		return netip.MustParseAddr("198.51.100.11"), nil
	})
	if probeCalls != 1 || !loop.nextAddressCheck.After(now) {
		t.Fatalf("periodic public-IP check state: calls=%d next=%s", probeCalls, loop.nextAddressCheck)
	}
	if !loop.pendingEndpointRefresh || !loop.forceListenPortProbe || loop.retries != 0 || !loop.nextRefresh.IsZero() {
		t.Fatalf("public-IP change did not schedule an immediate listen-port refresh: %+v", loop)
	}

	loop.checkPublicIPWith(context.Background(), now.Add(time.Second), func(context.Context) (netip.Addr, error) {
		probeCalls++
		return netip.Addr{}, nil
	})
	if probeCalls != 1 {
		t.Fatalf("public-IP check ran before its next scheduled time: calls=%d", probeCalls)
	}
}

func TestBootstrapRefreshIntentSurvivesMissingRegistration(t *testing.T) {
	loop := daemonRecovery{}
	loop.scheduleBootstrapRefresh()
	if !loop.pendingEndpointRefresh || !loop.forceListenPortProbe {
		t.Fatalf("bootstrap did not schedule an endpoint refresh: %+v", loop)
	}
}

func TestDelayedVerificationRequiresLaterHandshakeOnSameEndpoint(t *testing.T) {
	completedAt := time.Date(2026, time.December, 6, 12, 0, 0, 0, time.UTC)
	offer := serviceapi.RecoveryOffer{
		DelayedAttemptID: "original-attempt", CompletedAt: completedAt,
		DelayedEndpoint: "8.8.8.8:51820", PeerID: "peer",
	}
	for _, test := range []struct {
		name     string
		peer     platform.PeerState
		verified bool
	}{
		{name: "later endpoint-verified handshake on candidate", peer: platform.PeerState{
			Name: "peer", Endpoint: offer.DelayedEndpoint, LastHandshake: completedAt.Add(time.Nanosecond),
			PathHealth: &platform.PeerPathHealth{State: "healthy", Evidence: "recent_handshake", LastVerifiedHandshake: completedAt.Add(time.Nanosecond)},
		}, verified: true},
		{name: "retained raw handshake without path evidence", peer: platform.PeerState{Name: "peer", Endpoint: offer.DelayedEndpoint, LastHandshake: completedAt.Add(time.Second)}},
		{name: "path handshake at completion is not later", peer: platform.PeerState{
			Name: "peer", Endpoint: offer.DelayedEndpoint, LastHandshake: completedAt.Add(time.Second),
			PathHealth: &platform.PeerPathHealth{State: "healthy", Evidence: "recent_handshake", LastVerifiedHandshake: completedAt},
		}},
		{name: "path handshake before completion", peer: platform.PeerState{
			Name: "peer", Endpoint: offer.DelayedEndpoint, LastHandshake: completedAt.Add(time.Second),
			PathHealth: &platform.PeerPathHealth{State: "healthy", Evidence: "recent_handshake", LastVerifiedHandshake: completedAt.Add(-time.Second)},
		}},
		{name: "path is not verified", peer: platform.PeerState{
			Name: "peer", Endpoint: offer.DelayedEndpoint, LastHandshake: completedAt.Add(time.Second),
			PathHealth: &platform.PeerPathHealth{State: "unknown", Evidence: "insufficient_evidence", LastVerifiedHandshake: completedAt.Add(time.Second)},
		}},
		{name: "handshake on another endpoint", peer: platform.PeerState{Name: "peer", Endpoint: "8.8.4.4:51820", LastHandshake: completedAt.Add(time.Second),
			PathHealth: &platform.PeerPathHealth{State: "healthy", Evidence: "recent_handshake", LastVerifiedHandshake: completedAt.Add(time.Second)}}},
		{name: "another peer", peer: platform.PeerState{Name: "other", Endpoint: offer.DelayedEndpoint, LastHandshake: completedAt.Add(time.Second),
			PathHealth: &platform.PeerPathHealth{State: "healthy", Evidence: "recent_handshake", LastVerifiedHandshake: completedAt.Add(time.Second)}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			result, verified := delayedVerification(platform.Snapshot{Peers: []platform.PeerState{test.peer}}, offer)
			if verified != test.verified {
				t.Fatalf("delayedVerification() verified = %t, want %t", verified, test.verified)
			}
			if verified && (result.Result != "verified" || result.AttemptID != offer.DelayedAttemptID || result.Handshake != test.peer.PathHealth.LastVerifiedHandshake) {
				t.Fatalf("delayed verification result = %+v", result)
			}
		})
	}
}

func TestRunOffersSchedulesRetryForStartupPickup(t *testing.T) {
	localNow := time.Now().UTC()
	serverTime := localNow.Add(2 * time.Minute)
	startsAt := serverTime.Add(30 * time.Second)
	offer := serviceapi.RecoveryOffer{
		AttemptID: "fedcba9876543210fedcba9876543210", DelayedAttemptID: "0123456789abcdef0123456789abcdef",
		PeerID: "peer", StartsAt: startsAt, EndsAt: startsAt.Add(20 * time.Second),
	}
	loop := daemonRecovery{}
	plan := serviceapi.RecoveryPlan{ServerTime: serverTime, Offers: []serviceapi.RecoveryOffer{offer}}
	for range 2 {
		if loop.runOffers(context.Background(), plan, "node-key") {
			t.Fatal("future retry offer was processed early")
		}
	}
	if loop.nextRetryCheck.Before(localNow.Add(29*time.Second)) || loop.nextRetryCheck.After(localNow.Add(31*time.Second)) {
		t.Fatalf("scheduled retry deadline = %s, want about 30 seconds from local time", loop.nextRetryCheck)
	}
}

func TestScheduleRetryCheckKeepsEarlierDeadline(t *testing.T) {
	now := time.Now()
	earlier := now.Add(10 * time.Second)
	loop := daemonRecovery{}
	loop.scheduleRetryCheck(earlier)
	loop.scheduleRetryCheck(now.Add(time.Minute))
	if !loop.nextRetryCheck.Equal(earlier) {
		t.Fatalf("retry deadline = %s, want earliest %s", loop.nextRetryCheck, earlier)
	}
}

func TestPreviousRecoveryReadFailureKeepsRetryScheduled(t *testing.T) {
	loop := daemonRecovery{
		client: serviceapi.New(serviceapi.JoinBundle{APIURL: "http://127.0.0.1:1", EnrollmentToken: "test-token"}),
		runner: &retryRuntimeStub{}, networkID: "network", nodeID: "node",
	}
	if loop.revalidatePrevious(context.Background()) {
		t.Fatal("failed history request was reported as processed")
	}
	checkedAt := time.Now()
	if loop.nextRetryCheck.Before(checkedAt.Add(recoveryPollInterval-time.Second)) || loop.nextRetryCheck.After(checkedAt.Add(recoveryPollInterval+time.Second)) {
		t.Fatalf("failed history read did not schedule a prompt retry: %s", loop.nextRetryCheck)
	}
}

func TestRunOffersReportsDelayedVerificationWithoutStartingAnotherWindow(t *testing.T) {
	completedAt := time.Now().UTC().Add(-time.Minute)
	handshake := completedAt.Add(time.Second)
	var reported []serviceapi.AuditEvent
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut || r.URL.Path != "/api/v1/networks/network/nodes/node/audit-events" {
			t.Fatalf("unexpected audit request: %s %s", r.Method, r.URL.Path)
		}
		var body struct {
			Events []serviceapi.AuditEvent `json:"events"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("decode audit batch: %v", err)
		}
		reported = append(reported, body.Events...)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	client := serviceapi.New(serviceapi.JoinBundle{APIURL: server.URL, EnrollmentToken: "test-token"})
	runtime := &retryRuntimeStub{snapshot: platform.Snapshot{Peers: []platform.PeerState{{
		Name: "peer", PublicKey: "peer-public-key", Endpoint: "8.8.8.8:51820", LastHandshake: handshake,
		PathHealth: &platform.PeerPathHealth{State: "healthy", Evidence: "recent_handshake", LastVerifiedHandshake: handshake},
	}}}}
	loop := daemonRecovery{
		client: client, runner: runtime, networkID: "network", nodeID: "node", canRecover: true,
		attempts: map[string]time.Time{}, previousAttempts: map[string]platform.PeerRecovery{},
	}
	offer := serviceapi.RecoveryOffer{
		AttemptID: "fedcba9876543210fedcba9876543210", PreviousAttemptID: "0123456789abcdef0123456789abcdef",
		DelayedAttemptID: "0123456789abcdef0123456789abcdef", PeerID: "peer", OwnRevision: "own", PeerRevision: "peer",
		PeerEndpoint: "8.8.8.8:51820", DelayedEndpoint: "8.8.8.8:51820", CompletedAt: completedAt,
		StartsAt: time.Now().UTC().Add(-time.Second), EndsAt: time.Now().UTC().Add(20 * time.Second),
	}
	if !loop.runOffers(context.Background(), serviceapi.RecoveryPlan{ServerTime: time.Now().UTC(), Offers: []serviceapi.RecoveryOffer{offer}}, "node-public-key") {
		t.Fatal("retry offer was not processed")
	}
	if runtime.recoverCalls != 0 {
		t.Fatalf("recovery window started despite delayed handshake: calls=%d", runtime.recoverCalls)
	}
	retryRequested, verified := false, false
	for _, event := range reported {
		if event.Kind == "attempt_retry_requested" && event.AttemptID == offer.AttemptID && event.PreviousAttemptID == offer.DelayedAttemptID {
			retryRequested = true
		}
		if event.Kind == "peer_verification_reported" && event.AttemptID == offer.DelayedAttemptID &&
			event.Result == "verified" && event.Handshake.Equal(handshake) && event.Endpoint == offer.DelayedEndpoint {
			verified = true
		}
	}
	if !retryRequested || !verified {
		t.Fatalf("audit did not link the retry and original delayed verification: retry=%t verified=%t events=%+v", retryRequested, verified, reported)
	}
}

func TestRunOffersStartsLinkedRecoveryWhenDelayedHandshakeIsMissing(t *testing.T) {
	completedAt := time.Now().UTC().Add(-time.Minute)
	var reported []serviceapi.AuditEvent
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Events []serviceapi.AuditEvent `json:"events"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("decode audit batch: %v", err)
		}
		reported = append(reported, body.Events...)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	client := serviceapi.New(serviceapi.JoinBundle{APIURL: server.URL, EnrollmentToken: "test-token"})
	runtime := &retryRuntimeStub{
		snapshot: platform.Snapshot{Peers: []platform.PeerState{{
			Name: "peer", Endpoint: "8.8.8.8:51820", LastHandshake: completedAt,
		}}},
		recoveryResults: map[string]platform.PeerRecovery{"peer": {
			AttemptID: "fedcba9876543210fedcba9876543210", Result: "unverified", At: time.Now().UTC(),
			Endpoint: "8.8.8.8:51820", PublicKey: "peer-public-key",
		}},
	}
	loop := daemonRecovery{
		client: client, runner: runtime, networkID: "network", nodeID: "node", canRecover: true,
		attempts: map[string]time.Time{}, previousAttempts: map[string]platform.PeerRecovery{},
	}
	offer := serviceapi.RecoveryOffer{
		AttemptID: "fedcba9876543210fedcba9876543210", PreviousAttemptID: "0123456789abcdef0123456789abcdef",
		DelayedAttemptID: "0123456789abcdef0123456789abcdef", PeerID: "peer", OwnRevision: "own", PeerRevision: "peer",
		PeerEndpoint: "8.8.8.8:51820", DelayedEndpoint: "8.8.8.8:51820", CompletedAt: completedAt,
		StartsAt: time.Now().UTC().Add(-time.Second), EndsAt: time.Now().UTC().Add(20 * time.Second),
	}
	if !loop.runOffers(context.Background(), serviceapi.RecoveryPlan{ServerTime: time.Now().UTC(), Offers: []serviceapi.RecoveryOffer{offer}}, "node-public-key") {
		t.Fatal("retry offer was not processed")
	}
	if runtime.recoverCalls != 1 {
		t.Fatalf("fresh recovery windows = %d, want 1", runtime.recoverCalls)
	}
	started, linkedFailure := false, false
	for _, event := range reported {
		if event.Kind == "attempt_started" && event.AttemptID == offer.AttemptID && event.PreviousAttemptID == offer.DelayedAttemptID {
			started = true
		}
		if event.Kind == "peer_verification_reported" && event.AttemptID == offer.AttemptID &&
			event.PreviousAttemptID == offer.DelayedAttemptID && event.Result == "unverified" {
			linkedFailure = true
		}
	}
	if !started || !linkedFailure {
		t.Fatalf("fresh retry outcome did not preserve the attempt chain: started=%t linkedFailure=%t events=%+v", started, linkedFailure, reported)
	}
}

type retryRuntimeStub struct {
	snapshot        platform.Snapshot
	recoverCalls    int
	recoverPeers    []string
	recoveryResults map[string]platform.PeerRecovery
}

func (*retryRuntimeStub) SetHealthGrace(time.Duration) {}
func (runtime *retryRuntimeStub) Snapshot(context.Context) (platform.Snapshot, error) {
	return runtime.snapshot, nil
}
func (*retryRuntimeStub) ProbeMappedAddress(context.Context, string) (netip.AddrPort, error) {
	return netip.AddrPort{}, nil
}
func (*retryRuntimeStub) ProbeListenPort(context.Context, func(context.Context, int) (netip.AddrPort, error)) (netip.AddrPort, error) {
	return netip.AddrPort{}, nil
}
func (*retryRuntimeStub) Config() config.Config { return config.Config{} }
func (runtime *retryRuntimeStub) Recover(_ context.Context, offers []agent.RecoveryPeer) (map[string]platform.PeerRecovery, error) {
	runtime.recoverCalls++
	for _, offer := range offers {
		runtime.recoverPeers = append(runtime.recoverPeers, offer.Name)
	}
	return runtime.recoveryResults, nil
}

func TestRunOffersSkipsHealthyPeersOnFreshOffers(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	client := serviceapi.New(serviceapi.JoinBundle{APIURL: server.URL, EnrollmentToken: "test-token"})
	runtime := &retryRuntimeStub{
		snapshot: platform.Snapshot{Peers: []platform.PeerState{
			{Name: "healthy-peer", Endpoint: "8.8.8.8:51820", PathHealth: &platform.PeerPathHealth{State: "healthy"}},
			{Name: "degraded-peer", Endpoint: "1.1.1.1:51820", PathHealth: &platform.PeerPathHealth{State: "degraded"}},
		}},
		recoveryResults: map[string]platform.PeerRecovery{
			"degraded-peer": {AttemptID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", Result: "unverified", At: time.Now().UTC(), Endpoint: "1.1.1.1:51820"},
		},
	}
	loop := daemonRecovery{
		client: client, runner: runtime, networkID: "network", nodeID: "node", canRecover: true,
		attempts: map[string]time.Time{}, previousAttempts: map[string]platform.PeerRecovery{},
	}
	now := time.Now().UTC()
	offers := []serviceapi.RecoveryOffer{
		{AttemptID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", PeerID: "healthy-peer", PeerEndpoint: "8.8.8.8:51820", StartsAt: now.Add(-time.Second), EndsAt: now.Add(30 * time.Second)},
		{AttemptID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", PeerID: "degraded-peer", PeerEndpoint: "1.1.1.1:51820", StartsAt: now.Add(-time.Second), EndsAt: now.Add(30 * time.Second)},
	}
	if !loop.runOffers(context.Background(), serviceapi.RecoveryPlan{ServerTime: now, Offers: offers}, "node-public-key") {
		t.Fatal("degraded offer was not processed")
	}
	if runtime.recoverCalls != 1 || len(runtime.recoverPeers) != 1 || runtime.recoverPeers[0] != "degraded-peer" {
		t.Fatalf("Recover called with peers %v (calls=%d), want [degraded-peer]", runtime.recoverPeers, runtime.recoverCalls)
	}
	if _, recorded := loop.attempts["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]; !recorded {
		t.Fatal("skipped healthy peer offer was not recorded in attempts")
	}
	roamedOffer := serviceapi.RecoveryOffer{
		AttemptID: "cccccccccccccccccccccccccccccccc", PeerID: "healthy-peer", PeerEndpoint: "9.9.9.9:51820",
		StartsAt: now.Add(-time.Second), EndsAt: now.Add(30 * time.Second),
	}
	runtime.recoverPeers = nil
	loop.nextAttempt = time.Time{}
	if loop.runOffers(context.Background(), serviceapi.RecoveryPlan{ServerTime: now, Offers: []serviceapi.RecoveryOffer{roamedOffer}}, "node-public-key") {
		t.Fatal("healthy peer offer with different advertised endpoint should still be skipped")
	}
	if len(runtime.recoverPeers) != 0 {
		t.Fatalf("Recover called for healthy peer with peers %v, want none", runtime.recoverPeers)
	}
	if _, recorded := loop.attempts["cccccccccccccccccccccccccccccccc"]; !recorded {
		t.Fatal("skipped healthy peer offer with changed endpoint was not recorded in attempts")
	}
}

func TestAuditBatchRetriesTransientFailure(t *testing.T) {
	var attempts int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts <= 6 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	client := serviceapi.New(serviceapi.JoinBundle{APIURL: server.URL, EnrollmentToken: "test-token"})
	loop := daemonRecovery{client: client, networkID: "network", nodeID: "node"}
	events := []serviceapi.AuditEvent{{EventID: serviceapi.NewEventID(), Kind: "recovery_finished", OccurredAt: time.Now().UTC()}}
	if sent := loop.auditBatch(context.Background(), events); sent != 1 {
		t.Fatalf("auditBatch() sent = %d, want 1", sent)
	}
	if attempts < 6 {
		t.Fatalf("auditBatch() attempts = %d, want at least 6 to exhaust inner client retries", attempts)
	}
}

func TestAuditBatchRetriesOnlyUnsentSlices(t *testing.T) {
	var received []string
	var secondSliceFailures int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Events []serviceapi.AuditEvent `json:"events"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("decode audit batch: %v", err)
		}
		if len(body.Events) < 128 && secondSliceFailures < 6 {
			secondSliceFailures++
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		for _, event := range body.Events {
			received = append(received, event.EventID)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	client := serviceapi.New(serviceapi.JoinBundle{APIURL: server.URL, EnrollmentToken: "test-token"})
	loop := daemonRecovery{client: client, networkID: "network", nodeID: "node"}
	events := make([]serviceapi.AuditEvent, 130)
	for i := range events {
		events[i] = serviceapi.AuditEvent{EventID: serviceapi.NewEventID(), Kind: "recovery_finished", OccurredAt: time.Now().UTC()}
	}
	if sent := loop.auditBatch(context.Background(), events); sent != len(events) {
		t.Fatalf("auditBatch() sent = %d, want %d", sent, len(events))
	}
	if len(received) != len(events) {
		t.Fatalf("server received %d events, want %d (no resent slices)", len(received), len(events))
	}
}

func TestEphemeralRefreshRetainsProbeIntentAfterTransientRegistrationFailure(t *testing.T) {
	key := make([]byte, 32)
	key[0] = 7
	pubKey := base64.StdEncoding.EncodeToString(key)

	var registerAttempts int
	var registeredCandidates []serviceapi.EndpointCandidate
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/networks/network/nodes/node/registration":
			// Simulate an older service that only exposes the complete peer list.
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/networks/network/peers":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"version":    1,
				"network_id": "network",
				"peers": map[string]any{
					"node": map[string]any{
						"version":         1,
						"node_id":         "node",
						"public_key":      pubKey,
						"tunnel_address":  "10.216.254.1",
						"public_endpoint": "198.51.100.10:51820",
					},
				},
			})
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/networks/network/nodes/node/registration":
			var body serviceapi.NodeRegistration
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatalf("decode registration: %v", err)
			}
			registerAttempts++
			if body.EndpointCandidate != nil {
				registeredCandidates = append(registeredCandidates, *body.EndpointCandidate)
			}
			if registerAttempts == 1 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"version":            1,
				"node_id":            "node",
				"tunnel_address":     "10.216.254.1",
				"endpoint_candidate": body.EndpointCandidate,
			})
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/networks/network/nodes/node/audit-events":
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer server.Close()

	runner := &endpointProbeRuntimeStub{
		mappedErr:     platform.ErrMappedEndpointProbeUnavailable,
		listenPortErr: agent.ErrListenPortProbeDisallowed,
		cfg: config.Config{
			Interface: config.Interface{ListenPort: 51820},
		},
	}
	now := time.Now().UTC()
	loop := daemonRecovery{
		runner:                 runner,
		client:                 serviceapi.New(serviceapi.JoinBundle{APIURL: server.URL, EnrollmentToken: "test-token"}),
		networkID:              "network",
		nodeID:                 "node",
		lastWireGuardEndpoint:  "198.51.100.10:51820",
		lastPublicIP:           netip.MustParseAddr("198.51.100.10"),
		lastListenPortProbe:    now.Add(-time.Minute),
		pendingEndpointRefresh: true,
		forceListenPortProbe:   true,
	}
	ephemeralCalls := 0
	ephemeralProbe := func(context.Context) (netip.AddrPort, error) {
		ephemeralCalls++
		return netip.MustParseAddrPort("203.0.113.55:54321"), nil
	}
	snapshot := platform.Snapshot{State: "running", PublicKey: pubKey}

	// First attempt: ephemeral probe succeeds with new IP, registration fails.
	loop.refreshCandidateWith(context.Background(), snapshot, now, nil, ephemeralProbe)
	if !loop.pendingEndpointRefresh || !loop.forceListenPortProbe {
		t.Fatalf("transient registration failure cleared refresh intent: pending=%t force=%t",
			loop.pendingEndpointRefresh, loop.forceListenPortProbe)
	}
	if loop.lastWireGuardEndpoint != "198.51.100.10:51820" {
		t.Fatalf("failed registration overwrote cached endpoint: %q", loop.lastWireGuardEndpoint)
	}

	// Retry within 10 minutes: must re-probe and register the new IP, not the old cached IP.
	loop.nextRefresh = time.Time{}
	loop.refreshCandidateWith(context.Background(), snapshot, now.Add(3*time.Minute), nil, ephemeralProbe)
	if ephemeralCalls != 2 {
		t.Fatalf("ephemeral probe calls = %d, want 2 across retry", ephemeralCalls)
	}
	if loop.pendingEndpointRefresh || loop.forceListenPortProbe {
		t.Fatalf("successful retry did not clear refresh intent: pending=%t force=%t",
			loop.pendingEndpointRefresh, loop.forceListenPortProbe)
	}
	if loop.lastWireGuardEndpoint != "203.0.113.55:51820" {
		t.Fatalf("lastWireGuardEndpoint = %q, want 203.0.113.55:51820", loop.lastWireGuardEndpoint)
	}
	if len(registeredCandidates) < 2 {
		t.Fatalf("registeredCandidates = %+v, want at least 2 attempts", registeredCandidates)
	}
	last := registeredCandidates[len(registeredCandidates)-1]
	if last.Endpoint != "203.0.113.55:51820" || last.WireGuardEndpoint != "203.0.113.55:51820" {
		t.Fatalf("retried candidate = %+v, want 203.0.113.55:51820 for both Endpoint and WireGuardEndpoint", last)
	}
}
