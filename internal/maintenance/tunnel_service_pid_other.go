//go:build !darwin && !windows

package maintenance

import (
	"context"
	"errors"
)

func maintenanceTunnelSupervisorPID(context.Context, Config) (int, error) {
	return 0, errors.New("maintenance tunnel process identity is unavailable on this platform")
}
