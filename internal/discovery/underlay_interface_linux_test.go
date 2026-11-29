package discovery

import (
	"net"
	"os"
	"testing"
)

func TestPhysicalLinkTypeExcludesTunnelInterfaces(t *testing.T) {
	if !isSupportedPhysicalLink(net.Interface{}, "ether") {
		t.Fatal("physical Ethernet link type was rejected")
	}
	if !isSupportedPhysicalLink(net.Interface{}, "infiniband") {
		t.Fatal("physical InfiniBand link type was rejected")
	}
	if !isSupportedPhysicalLink(net.Interface{}, "ieee1394") {
		t.Fatal("physical FireWire link type was rejected")
	}
	for _, linkType := range []string{"none", "loopback", "tun", "wireguard"} {
		if isSupportedPhysicalLink(net.Interface{}, linkType) {
			t.Errorf("non-Ethernet link type %q was accepted", linkType)
		}
	}
}

func TestPhysicalUnderlayFallbackWhenNetlinkMetadataIsUnavailable(t *testing.T) {
	if !isPhysicalUnderlayInterface(net.Interface{Name: "enp0s1", HardwareAddr: net.HardwareAddr{1, 2, 3, 4, 5, 6}}) {
		t.Fatal("physical interface with a hardware address was rejected after netlink lookup failed")
	}
	previous := os.Getenv("TERMUX_APP__PACKAGE_NAME")
	t.Cleanup(func() { _ = os.Setenv("TERMUX_APP__PACKAGE_NAME", previous) })
	if err := os.Setenv("TERMUX_APP__PACKAGE_NAME", "com.termux.nix"); err != nil {
		t.Fatal(err)
	}
	if !isPhysicalUnderlayInterface(net.Interface{Name: "wlan0"}) {
		t.Fatal("Nix-on-Droid Wi-Fi interface was rejected after netlink lookup failed")
	}
	if !isSupportedPhysicalLink(net.Interface{Name: "rmnet_data0"}, "unknown519") {
		t.Fatal("Nix-on-Droid cellular interface was rejected despite its physical name")
	}
	virtual := net.Interface{Name: "vpn0", Flags: net.FlagUp | net.FlagBroadcast}
	if eligibleUnderlayInterface(virtual) && isPhysicalUnderlayInterface(virtual) {
		t.Fatal("unknown virtual interface was accepted without netlink metadata")
	}
}
