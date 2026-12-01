package cli

import (
	"testing"

	"github.com/peerimeter/peerimeter-agent/internal/serviceapi"
)

func TestEndpointCandidatePort(t *testing.T) {
	for _, test := range []struct {
		name           string
		candidate      serviceapi.EndpointCandidate
		previous       string
		listenPort     int
		localAddresses []string
		want           uint16
	}{
		{
			name:       "listen port STUN mapping keeps mapped port",
			candidate:  serviceapi.EndpointCandidate{Endpoint: "203.0.113.8:64024", WireGuardEndpoint: "203.0.113.8:64024"},
			previous:   "203.0.113.8:51820",
			listenPort: 51820,
			want:       64024,
		},
		{
			name:       "ephemeral STUN mapping keeps prior WireGuard port",
			candidate:  serviceapi.EndpointCandidate{Endpoint: "203.0.113.8:62000"},
			previous:   "203.0.113.8:64024",
			listenPort: 51820,
			want:       64024,
		},
		{
			name:           "local endpoint uses listen port",
			candidate:      serviceapi.EndpointCandidate{Endpoint: "192.0.2.8:62000"},
			previous:       "203.0.113.8:64024",
			listenPort:     51820,
			localAddresses: []string{"192.0.2.8/24"},
			want:           51820,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := endpointCandidatePort(&test.candidate, test.previous, test.listenPort, test.localAddresses)
			if got != test.want {
				t.Fatalf("endpointCandidatePort() = %d, want %d", got, test.want)
			}
		})
	}
}
