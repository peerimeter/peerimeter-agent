//go:build linux

package discovery

import (
	"net"
	"os"
	"strings"

	"github.com/vishvananda/netlink"
)

func isPhysicalUnderlayInterface(iface net.Interface) bool {
	link, err := netlink.LinkByIndex(iface.Index)
	if err == nil && link.Attrs() != nil {
		return isSupportedPhysicalLink(iface, link.Attrs().EncapType)
	}
	return len(iface.HardwareAddr) > 0 || isAndroidPhysicalUnderlay(iface.Name)
}

func isAndroidPhysicalUnderlay(name string) bool {
	if os.Getenv("TERMUX_APP__PACKAGE_NAME") != "com.termux.nix" {
		return false
	}
	for _, prefix := range []string{"wlan", "rmnet", "ccmni", "eth", "usb", "rndis"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func isSupportedPhysicalLink(iface net.Interface, encapsulation string) bool {
	return encapsulation == "ether" || encapsulation == "infiniband" || encapsulation == "ieee1394" || isAndroidPhysicalUnderlay(iface.Name)
}
