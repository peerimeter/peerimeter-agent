//go:build !linux

package maintenance

import (
	"context"
	"errors"
)

var errNativeLinuxMaintenanceTunnelUnavailable = errors.New("native maintenance tunnel management is only available on Linux")

func startLinuxMaintenanceTunnel(context.Context, Config) error {
	return errNativeLinuxMaintenanceTunnelUnavailable
}

func stopLinuxMaintenanceTunnel(context.Context, Config) error {
	return errNativeLinuxMaintenanceTunnelUnavailable
}

func statusLinuxMaintenanceTunnel(context.Context, Config) (bool, error) {
	return false, errNativeLinuxMaintenanceTunnelUnavailable
}
