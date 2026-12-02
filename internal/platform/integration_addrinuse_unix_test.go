//go:build !windows

package platform

import (
	"errors"
	"syscall"
)

func isIntegrationAddressInUse(err error) bool {
	return errors.Is(err, syscall.EADDRINUSE)
}
