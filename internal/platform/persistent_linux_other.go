//go:build !linux

package platform

import (
	"context"
	"errors"
)

var errPersistentKernelTunnelUnavailable = errors.New("persistent kernel WireGuard tunnels are only supported on Linux")

func StartPersistentKernelTunnel(context.Context, Desired) error {
	return errPersistentKernelTunnelUnavailable
}

func StopPersistentKernelTunnel(context.Context, string, [32]byte, string) error {
	return errPersistentKernelTunnelUnavailable
}

func InspectPersistentKernelTunnel(context.Context, string, [32]byte, string) (bool, error) {
	return false, errPersistentKernelTunnelUnavailable
}
