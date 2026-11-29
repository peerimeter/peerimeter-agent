//go:build !linux

package discovery

import "net"

func isPhysicalUnderlayInterface(iface net.Interface) bool { return len(iface.HardwareAddr) > 0 }
