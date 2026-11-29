package cli

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/peerimeter/peerimeter-agent/internal/serviceapi"
	"github.com/peerimeter/peerimeter-agent/internal/stunprobe"
)

func TestRetryPublicEndpointConflictIncrementsListenPort(t *testing.T) {
	registration := serviceapi.NodeRegistration{ListenPort: 51820}
	var registeredPorts []int
	register := func(_ context.Context, candidate serviceapi.NodeRegistration) (serviceapi.RegisteredNode, error) {
		registeredPorts = append(registeredPorts, candidate.ListenPort)
		if candidate.ListenPort == 51821 {
			return serviceapi.RegisteredNode{}, serviceapi.ErrPublicEndpointConflict
		}
		if candidate.PublicEndpoint != "203.0.113.5:51822" {
			t.Fatalf("candidate endpoint = %q, want mapped endpoint for port 51822", candidate.PublicEndpoint)
		}
		return serviceapi.RegisteredNode{NodeID: "node-a", TunnelAddress: "10.90.0.2"}, nil
	}
	probe := func(port int, _ string) (stunprobe.Result, error) {
		return stunprobe.Result{MappedAddress: fmt.Sprintf("203.0.113.5:%d", port)}, nil
	}
	available := func(int) error { return nil }

	registered, updated, err := retryPublicEndpointConflict(context.Background(), registration, register, probe, available)
	if err != nil {
		t.Fatalf("retryPublicEndpointConflict() error = %v", err)
	}
	if registered.NodeID != "node-a" || updated.ListenPort != 51822 || updated.PublicEndpoint != "203.0.113.5:51822" {
		t.Fatalf("retry result = %#v, %#v", registered, updated)
	}
	if len(registeredPorts) != 2 || registeredPorts[0] != 51821 || registeredPorts[1] != 51822 {
		t.Fatalf("registered ports = %v, want [51821 51822]", registeredPorts)
	}
}

func TestRetryPublicEndpointConflictSkipsPortsUsedByOtherNetworks(t *testing.T) {
	registration := serviceapi.NodeRegistration{ListenPort: 51820}
	var probedPorts []int
	register := func(_ context.Context, candidate serviceapi.NodeRegistration) (serviceapi.RegisteredNode, error) {
		return serviceapi.RegisteredNode{NodeID: "node-a"}, nil
	}
	probe := func(port int, _ string) (stunprobe.Result, error) {
		probedPorts = append(probedPorts, port)
		return stunprobe.Result{MappedAddress: fmt.Sprintf("203.0.113.5:%d", port)}, nil
	}
	available := func(port int) error {
		if port == 51821 {
			return errListenPortAssigned
		}
		return nil
	}

	_, updated, err := retryPublicEndpointConflict(context.Background(), registration, register, probe, available)
	if err != nil {
		t.Fatalf("retryPublicEndpointConflict() error = %v", err)
	}
	if updated.ListenPort != 51822 || len(probedPorts) != 1 || probedPorts[0] != 51822 {
		t.Fatalf("selected port = %d, probed ports = %v", updated.ListenPort, probedPorts)
	}
}

func TestRetryPublicEndpointConflictReportsExhaustion(t *testing.T) {
	registration := serviceapi.NodeRegistration{ListenPort: 51820, PublicEndpoint: "203.0.113.5:51820"}
	register := func(context.Context, serviceapi.NodeRegistration) (serviceapi.RegisteredNode, error) {
		return serviceapi.RegisteredNode{}, serviceapi.ErrPublicEndpointConflict
	}
	probe := func(port int, _ string) (stunprobe.Result, error) {
		return stunprobe.Result{MappedAddress: fmt.Sprintf("203.0.113.5:%d", port)}, nil
	}
	available := func(int) error { return nil }

	_, _, err := retryPublicEndpointConflict(context.Background(), registration, register, probe, available)
	if err == nil || !strings.Contains(err.Error(), "203.0.113.5:51820 is already registered in this network: no unique endpoint found after trying 32 higher WireGuard listen ports") {
		t.Fatalf("retry error = %v, want actionable exhaustion message", err)
	}
}
