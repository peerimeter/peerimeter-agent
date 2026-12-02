//go:build windows

package platform

import (
	"errors"

	"golang.org/x/sys/windows"
)

func isIntegrationAddressInUse(err error) bool {
	return errors.Is(err, windows.WSAEADDRINUSE)
}
