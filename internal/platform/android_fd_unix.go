//go:build android || linux

package platform

import (
	"errors"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

func createAndroidTunnel(fd int) (tun.Device, error) {
	ownedFD, err := unix.Dup(fd)
	if err != nil {
		closeAndroidVPNFD(fd)
		return nil, err
	}
	if err := unix.SetNonblock(ownedFD, true); err != nil {
		closeAndroidVPNFD(ownedFD)
		closeAndroidVPNFD(fd)
		return nil, err
	}
	tunnel, _, err := tun.CreateUnmonitoredTUNFromFD(ownedFD)
	closeAndroidVPNFD(fd)
	if err != nil {
		// wireguard-go wraps ownedFD in os.File before its later setup checks;
		// its finalizer owns cleanup on error, so raw-closing it here could
		// close a different resource if the descriptor number is reused.
		return nil, err
	}
	return tunnel, nil
}

func writeAndroidVPNRequest(conn *net.UnixConn, data []byte, fd *int) (int, error) {
	if fd == nil {
		return writeAllUnix(conn, data)
	}
	n, _, err := conn.WriteMsgUnix(data, syscall.UnixRights(*fd), nil)
	if err != nil || n == len(data) {
		return n, err
	}
	written, writeErr := writeAllUnix(conn, data[n:])
	return n + written, writeErr
}

func writeAllUnix(conn *net.UnixConn, data []byte) (int, error) {
	total := 0
	for total < len(data) {
		written, err := conn.Write(data[total:])
		total += written
		if err != nil {
			return total, err
		}
		if written == 0 {
			return total, syscall.EIO
		}
	}
	return total, nil
}

func readAndroidVPNResponse(conn *net.UnixConn) ([]byte, []int, error) {
	line := make([]byte, 0, 4096)
	var descriptors []int
	for !hasNewline(line) && len(line) <= androidVPNMessageLimit {
		chunk := make([]byte, 4096)
		oob := make([]byte, unix.CmsgSpace(4*4))
		n, oobn, _, _, err := conn.ReadMsgUnix(chunk, oob)
		if n > 0 {
			line = append(line, chunk[:n]...)
		}
		if oobn > 0 {
			messages, parseErr := syscall.ParseSocketControlMessage(oob[:oobn])
			if parseErr != nil {
				closeDescriptors(descriptors)
				return nil, nil, parseErr
			}
			for _, message := range messages {
				if message.Header.Level != syscall.SOL_SOCKET || message.Header.Type != syscall.SCM_RIGHTS {
					continue
				}
				fds, parseErr := syscall.ParseUnixRights(&message)
				if parseErr != nil {
					closeDescriptors(descriptors)
					return nil, nil, parseErr
				}
				descriptors = append(descriptors, fds...)
			}
		}
		if err != nil {
			closeDescriptors(descriptors)
			return nil, nil, err
		}
	}
	if len(line) == 0 {
		closeDescriptors(descriptors)
		return nil, nil, errors.New("empty Android VPN response")
	}
	return line, descriptors, nil
}

func hasNewline(data []byte) bool {
	for _, value := range data {
		if value == '\n' {
			return true
		}
	}
	return false
}

func closeAndroidVPNFD(fd int) { _ = syscall.Close(fd) }

func closeDescriptors(descriptors []int) {
	for _, fd := range descriptors {
		closeAndroidVPNFD(fd)
	}
}
