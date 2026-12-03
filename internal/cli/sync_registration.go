package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
	"github.com/peerimeter/peerimeter-agent/internal/discovery"
	"github.com/peerimeter/peerimeter-agent/internal/revocation"
	"github.com/peerimeter/peerimeter-agent/internal/serviceapi"
)

type managedRegistrationOptions struct {
	ctx               context.Context
	client            *serviceapi.Client
	networkID         string
	nodeID            string
	publicKey         string
	underlay          discovery.Underlay
	desired           config.Config
	candidate         *serviceapi.EndpointCandidate
	revocationKeyFile string
}

func refreshManagedRegistration(options managedRegistrationOptions) error {
	return registerManagedEndpoint(options)
}

func loadManagedRegistration(options managedRegistrationOptions) (registeredPeer, error) {
	ctx, client, networkID, nodeID, publicKey, desired := options.ctx, options.client, options.networkID, options.nodeID, options.publicKey, options.desired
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

func registerManagedEndpoint(options managedRegistrationOptions) error {
	ctx, client, networkID, nodeID, publicKey, underlay, desired, candidate := options.ctx, options.client, options.networkID, options.nodeID, options.publicKey, options.underlay, options.desired, options.candidate
	previous, err := loadManagedRegistration(options)
	if err != nil {
		return err
	}
	if candidate != nil {
		endpoint, err := netip.ParseAddrPort(candidate.Endpoint)
		if err != nil {
			return errors.New("STUN returned an invalid endpoint")
		}
		port := endpointCandidatePort(candidate, previous.PublicEndpoint, desired.Interface.ListenPort, underlay.Addresses)
		candidate.WireGuardEndpoint = netip.AddrPortFrom(endpoint.Addr(), port).String()
	}
	revocationKey := ""
	_, keyStatErr := os.Lstat(options.revocationKeyFile)
	if keyStatErr == nil {
		privateKey, err := revocation.LoadPrivateKey(options.revocationKeyFile)
		if err != nil {
			return fmt.Errorf("load self-unregistration key: %w", err)
		}
		revocationKey, err = revocation.PublicKey(privateKey)
		if err != nil {
			return err
		}
	} else if !errors.Is(keyStatErr, os.ErrNotExist) {
		return diagnostic.WithResource(errors.New("cannot inspect self-unregistration key"), options.revocationKeyFile, keyStatErr.Error())
	}
	updated, err := client.RegisterNode(ctx, networkID, nodeID, serviceapi.NodeRegistration{
		Version: 1, AgentCLIVersion: Version, PublicKey: publicKey, RevocationKey: revocationKey, ListenPort: desired.Interface.ListenPort,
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

func endpointCandidatePort(candidate *serviceapi.EndpointCandidate, previous string, listenPort int, localAddresses []string) uint16 {
	if wireGuardEndpoint, err := netip.ParseAddrPort(candidate.WireGuardEndpoint); err == nil && wireGuardEndpoint.Port() > 0 {
		return wireGuardEndpoint.Port()
	}
	endpoint, err := netip.ParseAddrPort(candidate.Endpoint)
	if err != nil {
		return uint16(listenPort)
	}
	if prior, err := netip.ParseAddrPort(previous); err == nil && !configuredAddress(localAddresses, endpoint.Addr()) {
		return prior.Port()
	}
	return uint16(listenPort)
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
