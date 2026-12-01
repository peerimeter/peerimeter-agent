package cli

import (
	"testing"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/platform"
)

func TestObservedEndpointRequiresVerifiedHealthyPath(t *testing.T) {
	verifiedAt := time.Date(2026, time.December, 1, 12, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name     string
		endpoint string
		health   *platform.PeerPathHealth
		want     string
	}{
		{
			name:     "healthy path reports runtime endpoint",
			endpoint: "89.134.15.107:64119",
			health:   &platform.PeerPathHealth{State: "healthy", LastVerifiedHandshake: verifiedAt},
			want:     "89.134.15.107:64119",
		},
		{
			name:     "unknown path omits endpoint",
			endpoint: "89.134.15.107:64119",
			health:   &platform.PeerPathHealth{State: "unknown", LastVerifiedHandshake: verifiedAt},
		},
		{
			name:     "missing handshake omits endpoint",
			endpoint: "89.134.15.107:64119",
			health:   &platform.PeerPathHealth{State: "healthy"},
		},
		{
			name:     "invalid endpoint is omitted",
			endpoint: "not-an-address",
			health:   &platform.PeerPathHealth{State: "healthy", LastVerifiedHandshake: verifiedAt},
		},
		{
			name:     "scoped endpoint is omitted",
			endpoint: "[fe80::1%wlan0]:51820",
			health:   &platform.PeerPathHealth{State: "healthy", LastVerifiedHandshake: verifiedAt},
		},
		{
			name:     "private endpoint is omitted",
			endpoint: "192.168.1.10:51820",
			health:   &platform.PeerPathHealth{State: "healthy", LastVerifiedHandshake: verifiedAt},
		},
		{
			name:     "carrier-grade NAT endpoint is omitted",
			endpoint: "100.64.1.10:51820",
			health:   &platform.PeerPathHealth{State: "healthy", LastVerifiedHandshake: verifiedAt},
		},
		{
			name:     "missing health is omitted",
			endpoint: "89.134.15.107:64119",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := observedEndpoint(platform.PeerState{Endpoint: test.endpoint}, test.health)
			if got != test.want {
				t.Fatalf("observedEndpoint() = %q, want %q", got, test.want)
			}
		})
	}
}
