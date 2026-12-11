//go:build linux

package maintenance

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/platform"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func startLinuxMaintenanceTunnel(ctx context.Context, cfg Config) error {
	desired, err := linuxMaintenanceDesired(cfg)
	if err != nil {
		return err
	}
	return platform.StartPersistentKernelTunnel(ctx, desired)
}

func stopLinuxMaintenanceTunnel(ctx context.Context, cfg Config) error {
	privateKey, ownershipToken, err := linuxMaintenanceIdentity(cfg)
	if err != nil {
		return err
	}
	return platform.StopPersistentKernelTunnel(ctx, cfg.InterfaceName, privateKey, ownershipToken)
}

func statusLinuxMaintenanceTunnel(ctx context.Context, cfg Config) (bool, error) {
	privateKey, ownershipToken, err := linuxMaintenanceIdentity(cfg)
	if err != nil {
		return false, err
	}
	return platform.InspectPersistentKernelTunnel(ctx, cfg.InterfaceName, privateKey, ownershipToken)
}

func linuxMaintenanceDesired(cfg Config) (platform.Desired, error) {
	privateKey, ownershipToken, err := linuxMaintenanceIdentity(cfg)
	if err != nil {
		return platform.Desired{}, err
	}
	listenPort := int(cfg.ListenPort)
	if listenPort == 0 {
		listenPort, err = reserveEphemeralMaintenancePort()
		if err != nil {
			return platform.Desired{}, err
		}
	}
	desired := config.Config{
		Version: 1,
		Mode:    "static",
		Network: config.Network{ID: "maintenance", Name: "Peerimeter maintenance"},
		Interface: config.Interface{
			PrivateKeyFile: cfg.Path,
			Address:        make([]string, 0, len(cfg.Addresses)),
			ListenPort:     listenPort,
			Name:           cfg.InterfaceName,
			MTU:            cfg.MTU,
		},
		Peers: make([]config.Peer, 0, len(cfg.Peers)),
	}
	for _, address := range cfg.Addresses {
		desired.Interface.Address = append(desired.Interface.Address, address.String())
	}
	for _, peer := range cfg.Peers {
		endpoint, err := net.ResolveUDPAddr("udp", peer.Endpoint)
		if err != nil {
			return platform.Desired{}, fmt.Errorf("resolve maintenance endpoint %q: %w", peer.Endpoint, err)
		}
		if endpoint == nil || endpoint.IP == nil {
			return platform.Desired{}, fmt.Errorf("resolve maintenance endpoint %q: no IP address found", peer.Endpoint)
		}
		allowedIPs := make([]string, 0, len(peer.AllowedIPs))
		for _, prefix := range peer.AllowedIPs {
			allowedIPs = append(allowedIPs, prefix.String())
		}
		desired.Peers = append(desired.Peers, config.Peer{
			PublicKey:                  peer.PublicKey,
			AllowedIPs:                 allowedIPs,
			Endpoint:                   net.JoinHostPort(endpoint.IP.String(), strconv.Itoa(endpoint.Port)),
			PersistentKeepaliveSeconds: peer.PersistentKeepalive,
		})
	}
	return platform.Desired{
		Config:         desired,
		InterfaceName:  cfg.InterfaceName,
		PrivateKey:     privateKey,
		OwnershipToken: ownershipToken,
	}, nil
}

func linuxMaintenanceIdentity(cfg Config) ([32]byte, string, error) {
	key, err := wgtypes.ParseKey(cfg.PrivateKey)
	if err != nil {
		return [32]byte{}, "", fmt.Errorf("parse Linux maintenance private key: %w", err)
	}
	privateKey := [32]byte(key)
	hash := sha256.New()
	_, _ = hash.Write([]byte("peerimeter-maintenance-interface:"))
	_, _ = hash.Write(key.PublicKey().Bytes())
	return privateKey, hex.EncodeToString(hash.Sum(nil)), nil
}

func reserveEphemeralMaintenancePort() (int, error) {
	listener, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		return 0, fmt.Errorf("reserve Linux maintenance UDP port: %w", err)
	}
	port := listener.LocalAddr().(*net.UDPAddr).Port
	if err := listener.Close(); err != nil {
		return 0, fmt.Errorf("release temporary Linux maintenance UDP socket: %w", err)
	}
	return port, nil
}
