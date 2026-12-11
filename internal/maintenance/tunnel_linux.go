//go:build linux

package maintenance

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"os"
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
	if marker := maintenanceE2EMarker(); marker != "" {
		return os.WriteFile(marker, []byte("up\n"), 0600)
	}
	return platform.StartPersistentKernelTunnel(ctx, desired)
}

func stopLinuxMaintenanceTunnel(ctx context.Context, cfg Config) error {
	privateKey, ownershipToken, err := linuxMaintenanceIdentity(cfg)
	if err != nil {
		return err
	}
	if marker := maintenanceE2EMarker(); marker != "" {
		if err := os.Remove(marker); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	return platform.StopPersistentKernelTunnel(ctx, cfg.InterfaceName, privateKey, ownershipToken)
}

func statusLinuxMaintenanceTunnel(ctx context.Context, cfg Config) (bool, error) {
	privateKey, ownershipToken, err := linuxMaintenanceIdentity(cfg)
	if err != nil {
		return false, err
	}
	if marker := maintenanceE2EMarker(); marker != "" {
		_, err := os.Stat(marker)
		if os.IsNotExist(err) {
			return false, nil
		}
		return err == nil, err
	}
	return platform.InspectPersistentKernelTunnel(ctx, cfg.InterfaceName, privateKey, ownershipToken)
}

func maintenanceE2EMarker() string {
	if os.Getenv("PEERIMETER_MAINTENANCE_E2E") != "1" {
		return ""
	}
	return os.Getenv("PEERIMETER_MAINT_E2E_MARKER")
}

func linuxMaintenanceDesired(cfg Config) (platform.Desired, error) {
	privateKey, ownershipToken, err := linuxMaintenanceIdentity(cfg)
	if err != nil {
		return platform.Desired{}, err
	}
	desired := config.Config{
		Version: 1,
		Mode:    "static",
		Network: config.Network{ID: "maintenance", Name: "Peerimeter maintenance"},
		Interface: config.Interface{
			PrivateKeyFile: cfg.Path,
			Address:        make([]string, 0, len(cfg.Addresses)),
			ListenPort:     int(cfg.ListenPort),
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
	publicKey := key.PublicKey()
	_, _ = hash.Write(publicKey[:])
	return privateKey, hex.EncodeToString(hash.Sum(nil)), nil
}
