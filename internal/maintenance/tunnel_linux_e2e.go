//go:build linux && maintenance_e2e

package maintenance

import (
	"context"
	"os"

	"github.com/peerimeter/peerimeter-agent/internal/platform"
)

func startLinuxMaintenanceTunnel(ctx context.Context, cfg Config) error {
	desired, err := linuxMaintenanceDesired(cfg)
	if err != nil {
		return err
	}
	if marker := maintenanceE2EMarker(); marker != "" {
		return os.WriteFile(marker, []byte("up\n"), 0600)
	}
	return platform.StartPersistentKernelTunnel(ctx, desired)
}

func stopLinuxMaintenanceTunnel(ctx context.Context, cfg Config) error {
	privateKey, ownershipToken, err := linuxMaintenanceIdentity(cfg)
	if err != nil {
		return err
	}
	if marker := maintenanceE2EMarker(); marker != "" {
		if err := os.Remove(marker); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	return platform.StopPersistentKernelTunnel(ctx, cfg.InterfaceName, privateKey, ownershipToken)
}

func statusLinuxMaintenanceTunnel(ctx context.Context, cfg Config) (bool, error) {
	privateKey, ownershipToken, err := linuxMaintenanceIdentity(cfg)
	if err != nil {
		return false, err
	}
	if marker := maintenanceE2EMarker(); marker != "" {
		_, err := os.Stat(marker)
		if os.IsNotExist(err) {
			return false, nil
		}
		return err == nil, err
	}
	return platform.InspectPersistentKernelTunnel(ctx, cfg.InterfaceName, privateKey, ownershipToken)
}

func maintenanceE2EMarker() string {
	if os.Getenv("PEERIMETER_MAINTENANCE_E2E") != "1" {
		return ""
	}
	return os.Getenv("PEERIMETER_MAINT_E2E_MARKER")
}
