//go:build !linux

package platform

import (
	"errors"
	"net"
)

func verifyAndroidVPNService(net.Conn) error {
	return errors.New("Android VPN service is available only on Linux")
}
