package platform

import "github.com/peerimeter/peerimeter-agent/internal/config"

const defaultTunnelMTU = 1420

// EffectiveMTU returns the configured MTU or the default WireGuard tunnel MTU.
func EffectiveMTU(mtu int) int {
	if mtu > 0 {
		return mtu
	}
	return defaultTunnelMTU
}

func cloneDesired(desired Desired) Desired {
	desired.Config.Interface.Address = append([]string(nil), desired.Config.Interface.Address...)
	desired.Config.Peers = append([]config.Peer(nil), desired.Config.Peers...)
	for i := range desired.Config.Peers {
		desired.Config.Peers[i].AllowedIPs = append([]string(nil), desired.Config.Peers[i].AllowedIPs...)
	}
	return desired
}
