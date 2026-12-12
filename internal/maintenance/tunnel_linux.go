//go:build linux && !maintenance_e2e

package maintenance

import (
	"context"

	"github.com/peerimeter/peerimeter-agent/internal/platform"
)

func startLinuxMaintenanceTunnel(ctx context.Context, cfg Config) error {
	desired, err := linuxMaintenanceDesired(cfg)
	if err != nil {
		return err
	}
	return platform.StartPersistentKernelTunnel(ctx, desired)
}

func stopLinuxMaintenanceTunnel(ctx context.Context, cfg Config) error {
	privateKey, ownershipToken, err := linuxMaintenanceIdentity(cfg)
	if err != nil {
		return err
	}
	return platform.StopPersistentKernelTunnel(ctx, cfg.InterfaceName, privateKey, ownershipToken)
}

func statusLinuxMaintenanceTunnel(ctx context.Context, cfg Config) (bool, error) {
	privateKey, ownershipToken, err := linuxMaintenanceIdentity(cfg)
	if err != nil {
		return false, err
	}
	return platform.InspectPersistentKernelTunnel(ctx, cfg.InterfaceName, privateKey, ownershipToken)
}
