//go:build !darwin

package maintenance

import (
	"context"
	"errors"
)

var errDarwinMaintenanceServiceUnavailable = errors.New("launchd maintenance tunnels are only supported on macOS")

func startDarwinEmbeddedMaintenanceTunnel(context.Context, Config) error {
	return errDarwinMaintenanceServiceUnavailable
}
func stopDarwinEmbeddedMaintenanceTunnel(context.Context, Config) error {
	return errDarwinMaintenanceServiceUnavailable
}
func statusDarwinEmbeddedMaintenanceTunnel(context.Context, Config) (bool, error) {
	return false, errDarwinMaintenanceServiceUnavailable
}
