package cli

import (
	"context"
	"encoding/base64"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/agent"
	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/platform"
	"github.com/peerimeter/peerimeter-agent/internal/stunprobe"
)

func TestKernelProbeUnavailableUsesListenPortFallback(t *testing.T) {
	want := netip.MustParseAddrPort("198.51.100.10:64001")
	runner := &endpointProbeRuntimeStub{mappedErr: platform.ErrMappedEndpointProbeUnavailable}
	got, activeSocket, err := probeWireGuardMapping(context.Background(), runner, func(_ context.Context, port int) (netip.AddrPort, error) {
		if port != 51820 {
			t.Fatalf("listen-port fallback received port %d, want configured port 51820", port)
		}
		return want, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got != want || activeSocket || runner.listenPortCalls != 1 || runner.activeCalls != 1 {
		t.Fatalf("fallback result=%s activeSocket=%v listenPortCalls=%d activeCalls=%d", got, activeSocket, runner.listenPortCalls, runner.activeCalls)
	}
}

type endpointProbeRuntimeStub struct {
	mappedErr       error
	activeCalls     int
	listenPortCalls int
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
	return probe(ctx, 51820)
}
func (*endpointProbeRuntimeStub) Config() config.Config { return config.Config{} }
func (*endpointProbeRuntimeStub) Recover(context.Context, []agent.RecoveryPeer) (map[string]platform.PeerRecovery, error) {
	return nil, nil
}

func TestActiveSocketProbeDoesNotUseKernelFallbackForSTUNFailure(t *testing.T) {
	runner := &endpointProbeRuntimeStub{mappedErr: errors.New("STUN server timed out")}
	_, activeSocket, err := probeWireGuardMapping(context.Background(), runner, func(context.Context, int) (netip.AddrPort, error) {
		t.Fatal("kernel fallback was used after a real active-socket probe failure")
		return netip.AddrPort{}, nil
	})
	if err == nil || activeSocket || runner.listenPortCalls != 0 || runner.activeCalls != len(stunprobe.DefaultServers) {
		t.Fatalf("probe result activeSocket=%v error=%v listenPortCalls=%d activeCalls=%d", activeSocket, err, runner.listenPortCalls, runner.activeCalls)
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
