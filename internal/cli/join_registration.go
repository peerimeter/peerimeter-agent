package cli

import (
	"context"
	"errors"
	"fmt"

	"github.com/peerimeter/peerimeter-agent/internal/serviceapi"
	"github.com/peerimeter/peerimeter-agent/internal/stunprobe"
)

const maxEndpointRetryPorts = 32

type registerNodeFunc func(context.Context, serviceapi.NodeRegistration) (serviceapi.RegisteredNode, error)

func retryPublicEndpointConflict(
	ctx context.Context,
	registration serviceapi.NodeRegistration,
	register registerNodeFunc,
	probe func(int, string) (stunprobe.Result, error),
	portAvailable func(int) error,
) (serviceapi.RegisteredNode, serviceapi.NodeRegistration, error) {
	conflictingEndpoint := registration.PublicEndpoint
	for attempt := 0; attempt < maxEndpointRetryPorts; attempt++ {
		if registration.ListenPort == maxUDPPort {
			return serviceapi.RegisteredNode{}, registration, fmt.Errorf("public endpoint %s is already registered in this network: no higher WireGuard listen port is available", conflictingEndpoint)
		}
		registration.ListenPort++
		if err := portAvailable(registration.ListenPort); err != nil {
			if errors.Is(err, errListenPortAssigned) {
				continue
			}
			return serviceapi.RegisteredNode{}, registration, fmt.Errorf("public endpoint %s is already registered; check alternative WireGuard listen port %d: %w", conflictingEndpoint, registration.ListenPort, err)
		}

		mapped, err := probe(registration.ListenPort, "")
		if err != nil {
			return serviceapi.RegisteredNode{}, registration, fmt.Errorf("public endpoint %s is already registered in this network; could not discover an alternative using listen port %d: %w", conflictingEndpoint, registration.ListenPort, err)
		}
		registration.PublicEndpoint = mapped.MappedAddress
		registered, err := register(ctx, registration)
		if !errors.Is(err, serviceapi.ErrPublicEndpointConflict) {
			return registered, registration, err
		}
	}
	return serviceapi.RegisteredNode{}, registration, fmt.Errorf("public endpoint %s is already registered in this network: no unique endpoint found after trying %d higher WireGuard listen ports", conflictingEndpoint, maxEndpointRetryPorts)
}
