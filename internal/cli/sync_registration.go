package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/discovery"
	"github.com/peerimeter/peerimeter-agent/internal/serviceapi"
)

func refreshManagedRegistration(ctx context.Context, client *serviceapi.Client, networkID, nodeID, publicKey string, underlay discovery.Underlay, desired config.Config) error {
	return registerManagedEndpoint(ctx, client, networkID, nodeID, publicKey, underlay, desired, nil)
}

func loadManagedRegistration(ctx context.Context, client *serviceapi.Client, networkID, nodeID, publicKey string, desired config.Config) (registeredPeer, error) {
	registeredNodes, err := client.PullNetworkPeers(ctx, networkID)
	if err != nil {
		return registeredPeer{}, fmt.Errorf("cannot read current node registration: %w", err)
	}
	raw, ok := registeredNodes.Peers[nodeID]
	if !ok {
		return registeredPeer{}, errors.New("node is not registered in the selected network; run join again")
	}
	var previous registeredPeer
	if err := json.Unmarshal(raw, &previous); err != nil || previous.Version != 1 || previous.NodeID != nodeID || previous.TunnelAddress == "" {
		return registeredPeer{}, errors.New("service returned an invalid current node registration")
	}

	if previous.PublicKey != publicKey {
		return registeredPeer{}, errors.New("joined network key does not match the registered node; run join again")
	}
	address, err := netip.ParseAddr(previous.TunnelAddress)
	if err != nil || !configuredAddress(desired.Interface.Address, address) {
		return registeredPeer{}, errors.New("registered tunnel address does not match the joined network configuration")
	}
	return previous, nil
}

func registerManagedEndpoint(ctx context.Context, client *serviceapi.Client, networkID, nodeID, publicKey string, underlay discovery.Underlay, desired config.Config, candidate *serviceapi.EndpointCandidate) error {
	previous, err := loadManagedRegistration(ctx, client, networkID, nodeID, publicKey, desired)
	if err != nil {
		return err
	}
	if candidate != nil {
		endpoint, err := netip.ParseAddrPort(candidate.Endpoint)
		if err != nil {
			return errors.New("STUN returned an invalid endpoint")
		}
		port := uint16(desired.Interface.ListenPort)
		if prior, err := netip.ParseAddrPort(previous.PublicEndpoint); err == nil && !configuredAddress(underlay.Addresses, endpoint.Addr()) {
			port = prior.Port()
		}
		candidate.WireGuardEndpoint = netip.AddrPortFrom(endpoint.Addr(), port).String()
	}
	updated, err := client.RegisterNode(ctx, networkID, nodeID, serviceapi.NodeRegistration{
		Version: 1, AgentCLIVersion: Version, PublicKey: publicKey, ListenPort: desired.Interface.ListenPort,
		PrimaryInterface: underlay.Name, LocalAddresses: underlay.Addresses,
		PublicEndpoint: previous.PublicEndpoint, EndpointCandidate: candidate,
	})
	if err != nil {
		return fmt.Errorf("cannot refresh node registration: %w", err)
	}
	if updated.TunnelAddress != previous.TunnelAddress {
		return errors.New("service changed the registered tunnel address; run join to reconcile the local configuration")
	}
	if candidate != nil && (updated.EndpointCandidate == nil || !updated.EndpointCandidate.ObservedAt.Equal(candidate.ObservedAt)) {
		return errors.New("service retained an earlier endpoint candidate")
	}
	return nil
}

func configuredAddress(prefixes []string, address netip.Addr) bool {
	for _, raw := range prefixes {
		prefix, err := netip.ParsePrefix(raw)
		if err == nil && prefix.Addr() == address {
			return true
		}
	}
	return false
}
