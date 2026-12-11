//go:build !windows

package maintenance

import (
	"context"
	"errors"
)

var errWindowsMaintenanceServiceUnavailable = errors.New("Windows maintenance services are only supported on Windows")

func startWindowsEmbeddedMaintenanceTunnel(context.Context, Config) error {
	return errWindowsMaintenanceServiceUnavailable
}
func stopWindowsEmbeddedMaintenanceTunnel(context.Context, Config) error {
	return errWindowsMaintenanceServiceUnavailable
}
func statusWindowsEmbeddedMaintenanceTunnel(context.Context, Config) (bool, error) {
	return false, errWindowsMaintenanceServiceUnavailable
}
