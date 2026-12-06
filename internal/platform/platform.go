// Package platform defines the native networking boundary. Implementations own
// their interfaces/routes and must never remove unrelated OS resources.
package platform

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/config"
)

var ErrUnavailable = errors.New("native WireGuard agent runtime is unavailable in Phase 0; Phase 1 implements tunnel and service management")
var ErrMappedEndpointProbeUnavailable = errors.New("active backend cannot probe through its WireGuard UDP socket")
var ErrSessionReplaced = errors.New("platform session was replaced")

// Desired includes private material only in memory; never serialize or log it.
type Desired struct {
	Config         config.Config
	InterfaceName  string
	PrivateKey     [32]byte
	OwnershipToken string
}
type PeerState struct {
	Name                       string          `json:"name,omitempty"`
	AllowedIPs                 []string        `json:"allowed_ips"`
	PersistentKeepaliveSeconds int             `json:"persistent_keepalive_seconds"`
	PublicKey                  string          `json:"public_key"`
	Endpoint                   string          `json:"endpoint,omitempty"`
	LastHandshake              time.Time       `json:"last_handshake"`
	ReceivedBytes              uint64          `json:"received_bytes"`
	SentBytes                  uint64          `json:"sent_bytes"`
	PathHealth                 *PeerPathHealth `json:"path_health,omitempty"`
	LastRecovery               *PeerRecovery   `json:"last_recovery,omitempty"`
}

type PeerRecovery struct {
	AttemptID string    `json:"attempt_id"`
	Result    string    `json:"result"`
	At        time.Time `json:"at"`
	Endpoint  string    `json:"endpoint,omitempty"`
	Handshake time.Time `json:"handshake_at,omitzero"`
	PublicKey string    `json:"-"`
}

// PeerPathHealth describes evidence for the current runtime endpoint.
type PeerPathHealth struct {
	State                 string    `json:"state"`
	Evidence              string    `json:"evidence"`
	EndpointObservedAt    time.Time `json:"endpoint_observed_at,omitzero"`
	LastVerifiedHandshake time.Time `json:"last_verified_handshake,omitzero"`
}
type Snapshot struct {
	InstanceID    string      `json:"instance_id,omitempty"`
	NetworkName   string      `json:"network_name,omitempty"`
	PublicKey     string      `json:"public_key,omitempty"`
	ListenPort    int         `json:"listen_port,omitempty"`
	NetworkID     string      `json:"network_id"`
	InterfaceName string      `json:"interface_name"`
	State         string      `json:"state"`
	Peers         []PeerState `json:"peers"`
}

// Backend opens the native tunnel only after complete configuration validation.
// On partial failure it must roll back resources created by that call.
type Backend interface {
	Start(context.Context, Desired) (Session, error)
	Inspect(context.Context) (Snapshot, error)
}

// BackendDescription identifies the selected tunnel implementation and its STUN socket behavior.
type BackendDescription struct {
	Name            string
	WireGuardEngine string
	STUNSocket      string
}

type backendDescriber interface {
	RuntimeDescription() BackendDescription
}

// DescribeBackend returns stable startup-log fields for the selected backend.
func DescribeBackend(backend Backend) BackendDescription {
	if describer, ok := backend.(backendDescriber); ok {
		return describer.RuntimeDescription()
	}
	return BackendDescription{Name: "unknown", WireGuardEngine: "unknown", STUNSocket: "unknown"}
}

// Session applies desired state without resetting unaffected peers. Close must
// be idempotent and remove only resources owned by this session.
type Session interface {
	Reconcile(context.Context, Desired) error
	Snapshot(context.Context) (Snapshot, error)
	Close(context.Context) error
}

// SessionForceStopper retries a platform stop while retaining session identity
// and releasing local session resources. Implementations must not stop a
// replacement session owned by another run and return ErrSessionReplaced when
// one is active.
type SessionForceStopper interface {
	ForceStop(context.Context) error
}

type MappedEndpointProber interface {
	ProbeMappedAddress(context.Context, string) (netip.AddrPort, error)
}

// Native selects this OS's real WireGuard adapter implementation.
func Native() Backend { return nativeBackend{} }
