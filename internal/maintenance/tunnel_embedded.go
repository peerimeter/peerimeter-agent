//go:build !linux

package maintenance

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/installstate"
	"github.com/peerimeter/peerimeter-agent/internal/platform"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

var errMaintenanceTunnelNotRunning = errors.New("maintenance tunnel service is not running")

func runEmbeddedMaintenanceTunnel(ctx context.Context, cfg Config) error {
	if err := validateMaintenanceServiceLayout(runtime.GOOS); err != nil {
		return err
	}
	if err := ValidateConfig(cfg, ValidationOptions{TargetOS: runtime.GOOS}); err != nil {
		return fmt.Errorf("validate embedded maintenance tunnel config: %w", err)
	}
	readyPath := persistentMaintenanceReadyPath(cfg)
	if err := os.Remove(readyPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("clear stale maintenance readiness marker: %w", err)
	}
	desired, err := embeddedMaintenanceDesired(cfg)
	if err != nil {
		return err
	}
	session, err := platform.Native().Start(ctx, desired)
	if err != nil {
		return fmt.Errorf("start embedded maintenance WireGuard: %w", err)
	}
	if err := installstate.WritePrivate(readyPath, []byte(fmt.Sprintf("ready %d\n", os.Getpid()))); err != nil {
		closeCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		return errors.Join(fmt.Errorf("publish maintenance tunnel readiness: %w", err), session.Close(closeCtx))
	}
	<-ctx.Done()
	closeCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	closeErr := session.Close(closeCtx)
	removeErr := os.Remove(readyPath)
	if errors.Is(removeErr, os.ErrNotExist) {
		removeErr = nil
	}
	return errors.Join(closeErr, removeErr)
}

func waitForMaintenanceTunnelReady(ctx context.Context, cfg Config) error {
	startupCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		data, err := os.ReadFile(persistentMaintenanceReadyPath(cfg))
		if err == nil {
			readyPID, parseErr := strconv.Atoi(strings.TrimPrefix(strings.TrimSpace(string(data)), "ready "))
			servicePID, serviceErr := maintenanceTunnelSupervisorPID(startupCtx, cfg)
			if parseErr == nil && serviceErr == nil && readyPID == servicePID && startupCtx.Err() == nil {
				return nil
			}
			if serviceErr != nil && startupCtx.Err() == nil && !errors.Is(serviceErr, errMaintenanceTunnelNotRunning) {
				return fmt.Errorf("inspect maintenance tunnel process: %w", serviceErr)
			}
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("inspect maintenance tunnel readiness: %w", err)
		}
		select {
		case <-startupCtx.Done():
			if errors.Is(startupCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
				return errors.New("timed out waiting for embedded maintenance tunnel startup")
			}
			return startupCtx.Err()
		case <-ticker.C:
		}
	}
}

// RunEmbeddedTunnel runs the platform-native maintenance tunnel until its
// operating-system supervisor requests shutdown.
func RunEmbeddedTunnel(ctx context.Context, cfg Config) error {
	return runEmbeddedMaintenanceTunnel(ctx, cfg)
}

func embeddedMaintenanceDesired(cfg Config) (platform.Desired, error) {
	privateKey, err := wgtypes.ParseKey(cfg.PrivateKey)
	if err != nil {
		return platform.Desired{}, fmt.Errorf("parse maintenance private key: %w", err)
	}
	listenPort := int(cfg.ListenPort)
	if listenPort == 0 {
		listenPort, err = reserveMaintenancePort()
		if err != nil {
			return platform.Desired{}, err
		}
	}
	configuration := config.Config{
		Version: 1,
		Mode:    "static",
		Network: config.Network{ID: "maintenance-" + MaintenanceServiceID(cfg), Name: "Peerimeter maintenance"},
		Interface: config.Interface{
			PrivateKeyFile: cfg.Path,
			Address:        make([]string, 0, len(cfg.Addresses)),
			ListenPort:     listenPort,
			MTU:            cfg.MTU,
		},
		Peers: make([]config.Peer, 0, len(cfg.Peers)),
	}
	for _, address := range cfg.Addresses {
		configuration.Interface.Address = append(configuration.Interface.Address, address.String())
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
		configuration.Peers = append(configuration.Peers, config.Peer{
			PublicKey:                  peer.PublicKey,
			AllowedIPs:                 allowedIPs,
			Endpoint:                   net.JoinHostPort(endpoint.IP.String(), strconv.Itoa(endpoint.Port)),
			PersistentKeepaliveSeconds: peer.PersistentKeepalive,
		})
	}
	interfaceName := ""
	if runtime.GOOS == "linux" {
		configuration.Interface.Name = cfg.InterfaceName
		interfaceName = cfg.InterfaceName
	}
	if err := config.Validate(configuration, runtime.GOOS); err != nil {
		return platform.Desired{}, fmt.Errorf("validate embedded maintenance tunnel config: %w", err)
	}
	return platform.Desired{InterfaceName: interfaceName, Config: configuration, PrivateKey: [32]byte(privateKey)}, nil
}

func reserveMaintenancePort() (int, error) {
	listener, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		return 0, fmt.Errorf("reserve maintenance UDP port: %w", err)
	}
	port := listener.LocalAddr().(*net.UDPAddr).Port
	if err := listener.Close(); err != nil {
		return 0, fmt.Errorf("release temporary maintenance UDP socket: %w", err)
	}
	return port, nil
}

func formatMaintenanceConfig(cfg Config) ([]byte, error) {
	if strings.ContainsAny(cfg.PrivateKey, "\r\n\x00") {
		return nil, errors.New("maintenance private key contains invalid characters")
	}
	var output strings.Builder
	fmt.Fprintf(&output, "[Interface]\nPrivateKey = %s\n", cfg.PrivateKey)
	addresses := make([]string, 0, len(cfg.Addresses))
	for _, address := range cfg.Addresses {
		addresses = append(addresses, address.String())
	}
	fmt.Fprintf(&output, "Address = %s\n", strings.Join(addresses, ", "))
	if cfg.ListenPort != 0 {
		fmt.Fprintf(&output, "ListenPort = %d\n", cfg.ListenPort)
	}
	if cfg.MTU != 0 {
		fmt.Fprintf(&output, "MTU = %d\n", cfg.MTU)
	}
	for _, peer := range cfg.Peers {
		fmt.Fprintf(&output, "\n[Peer]\nPublicKey = %s\nEndpoint = %s\n", peer.PublicKey, peer.Endpoint)
		allowedIPs := make([]string, 0, len(peer.AllowedIPs))
		for _, prefix := range peer.AllowedIPs {
			if !prefix.IsValid() {
				return nil, errors.New("maintenance peer has an invalid allowed IP prefix")
			}
			allowedIPs = append(allowedIPs, prefix.String())
		}
		fmt.Fprintf(&output, "AllowedIPs = %s\n", strings.Join(allowedIPs, ", "))
		if peer.PersistentKeepalive > 0 {
			fmt.Fprintf(&output, "PersistentKeepalive = %d\n", peer.PersistentKeepalive)
		}
	}
	return []byte(output.String()), nil
}

func persistentMaintenanceConfigPath(cfg Config) string {
	return filepath.Join(persistentMaintenanceServiceDir(cfg), cfg.InterfaceName+".conf")
}

func persistentMaintenanceReadyPath(cfg Config) string {
	return filepath.Join(persistentMaintenanceServiceDir(cfg), cfg.InterfaceName+".ready")
}

func persistentMaintenanceServiceDir(cfg Config) string {
	return filepath.Join(DefaultStateDirForOS(runtime.GOOS), "maintenance-services", MaintenanceServiceID(cfg))
}

func removeMaintenanceFile(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove maintenance helper file %s: %w", path, err)
	}
	return nil
}

func checkMaintenanceServiceDirectory(path string) error {
	if runtime.GOOS == "windows" && os.Getenv("PEERIMETER_MAINTENANCE_E2E") == "1" {
		return nil
	}
	return installstate.CheckDirectory(path)
}

func writeMaintenanceServiceFile(path string, data []byte) error {
	if runtime.GOOS == "windows" && os.Getenv("PEERIMETER_MAINTENANCE_E2E") == "1" {
		return os.WriteFile(path, data, 0600)
	}
	return installstate.WritePrivate(path, data)
}

func writePersistentMaintenanceConfig(cfg Config) (string, error) {
	data, err := formatMaintenanceConfig(cfg)
	if err != nil {
		return "", err
	}
	path := persistentMaintenanceConfigPath(cfg)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return "", fmt.Errorf("create protected maintenance service directory: %w", err)
	}
	// This verifies the inherited Windows DACL and every ancestor before a
	// privileged service is pointed at the directory. WritePrivate also applies
	// a protected DACL to the config file itself.
	if err := checkMaintenanceServiceDirectory(filepath.Dir(path)); err != nil {
		return "", fmt.Errorf("verify protected maintenance service directory: %w", err)
	}
	if err := writeMaintenanceServiceFile(path, data); err != nil {
		return "", fmt.Errorf("write protected maintenance service config: %w", err)
	}
	return path, nil
}

func persistentMaintenanceConfigMatches(cfg Config) (bool, error) {
	expected, err := formatMaintenanceConfig(cfg)
	if err != nil {
		return false, err
	}
	actual, err := os.ReadFile(persistentMaintenanceConfigPath(cfg))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read staged maintenance config: %w", err)
	}
	return bytes.Equal(actual, expected), nil
}
