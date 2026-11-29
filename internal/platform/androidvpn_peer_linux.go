//go:build linux

package platform

import (
	"errors"
	"fmt"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

func verifyAndroidVPNService(conn net.Conn) error {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return errors.New("Android VPN service connection is not a Unix socket")
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return fmt.Errorf("cannot get Android VPN socket descriptor: %w", err)
	}
	var credentials *unix.Ucred
	var socketErr error
	if err := raw.Control(func(fd uintptr) {
		credentials, socketErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return fmt.Errorf("cannot inspect Android VPN socket credentials: %w", err)
	}
	if socketErr != nil {
		return fmt.Errorf("cannot read Android VPN socket credentials: %w", socketErr)
	}
	if credentials == nil {
		return errors.New("Android VPN socket credentials are unavailable")
	}
	expectedUID := uint32(os.Geteuid())
	if credentials.Uid != expectedUID {
		return fmt.Errorf("Android VPN service has unexpected owner UID %d (want %d)", credentials.Uid, expectedUID)
	}
	return nil
}
