package discovery

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// IPv6Status reports whether IPv6 is enabled on the primary interface and globally.
type IPv6Status struct {
	PrimaryInterface bool `json:"primary_interface"`
	Global           bool `json:"global"`
}

// DetectIPv6Status inspects OS IPv6 enablement for primaryInterface and globally.
func DetectIPv6Status(primaryInterface string) IPv6Status {
	if runtime.GOOS == "linux" {
		return detectLinuxIPv6Status("/proc/sys/net/ipv6/conf", primaryInterface)
	}
	return detectInterfaceIPv6Status(primaryInterface)
}

func detectLinuxIPv6Status(confDir, primaryInterface string) IPv6Status {
	global := sysctlEnabled(filepath.Join(confDir, "all", "disable_ipv6"))
	primary := false
	if global && primaryInterface != "" && !strings.ContainsAny(primaryInterface, "/\\") {
		primary = sysctlEnabled(filepath.Join(confDir, primaryInterface, "disable_ipv6"))
	}
	return IPv6Status{PrimaryInterface: primary, Global: global}
}

func sysctlEnabled(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(data)) == "0"
}

func detectInterfaceIPv6Status(primaryInterface string) IPv6Status {
	interfaces, err := net.Interfaces()
	if err != nil {
		return IPv6Status{}
	}
	var status IPv6Status
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, raw := range addrs {
			prefix, ok := interfacePrefix(raw)
			if !ok {
				continue
			}
			addr := prefix.Addr()
			if addr.Is6() && !addr.Is4In6() && usableUnderlayAddress(addr) {
				status.Global = true
				if iface.Name == primaryInterface {
					status.PrimaryInterface = true
				}
			}
		}
	}
	return status
}

var _ = netip.Addr{}
