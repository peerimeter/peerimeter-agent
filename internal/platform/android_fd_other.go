//go:build !android && !linux

package platform

import (
	"bufio"
	"errors"
	"net"

	"golang.zx2c4.com/wireguard/tun"
)

func createAndroidTunnel(int) (tun.Device, error) {
	return nil, errors.New("Android VPN TUN descriptors require a Linux or Android agent build")
}

func writeAndroidVPNRequest(conn *net.UnixConn, data []byte, _ *int) (int, error) {
	total := 0
	for total < len(data) {
		written, err := conn.Write(data[total:])
		total += written
		if err != nil {
			return total, err
		}
		if written == 0 {
			return total, errors.New("short Android VPN request write")
		}
	}
	return total, nil
}

func readAndroidVPNResponse(conn *net.UnixConn) ([]byte, []int, error) {
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	return line, nil, err
}

func closeAndroidVPNFD(int) {}
