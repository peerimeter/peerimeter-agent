package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
	"github.com/peerimeter/peerimeter-agent/internal/local"
	"github.com/peerimeter/peerimeter-agent/internal/maintenance"
	"github.com/peerimeter/peerimeter-agent/internal/paths"
	"github.com/peerimeter/peerimeter-agent/internal/platform"
	"github.com/peerimeter/peerimeter-agent/internal/service"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type networkSnapshots struct {
	Networks []platform.Snapshot `json:"networks"`
}

type networkRuntime struct {
	networkID string
	layout    paths.Layout
}

var errRuntimeUnavailable = errors.New("no active runtime profile for the selected network; check 'peerimeter-agent service status' or start the foreground agent")

func networkRuntimeLayouts(ctx context.Context, layout paths.Layout, requestedID string) ([]networkRuntime, error) {
	if requestedID != "" && !config.ValidIdentifier(requestedID) {
		return nil, errors.New("--network must be a valid network ID")
	}
	profileDir := filepath.Join(layout.RuntimeDir, "networks")
	entries, err := os.ReadDir(profileDir)
	if err != nil && !os.IsNotExist(err) {
		return nil, diagnostic.WithResource(errors.New("cannot read network runtime profiles; check access to the agent runtime directory"), profileDir, "operation=read; reason="+err.Error())
	}
	profiles := make([]networkRuntime, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() || !config.ValidIdentifier(entry.Name()) {
			continue
		}
		profiles = append(profiles, networkRuntime{networkID: entry.Name(), layout: networkLayout(layout, entry.Name())})
	}
	sort.Slice(profiles, func(i, j int) bool { return profiles[i].networkID < profiles[j].networkID })
	if requestedID != "" {
		for _, profile := range profiles {
			if profile.networkID == requestedID {
				return []networkRuntime{profile}, nil
			}
		}
	}

	var root *networkRuntime
	if _, err := os.Stat(layout.RuntimeDir); err == nil {
		identity, identityErr := local.GetIdentity(ctx, layout.RuntimeDir)
		if identityErr == nil {
			root = &networkRuntime{networkID: identity.NetworkID, layout: layout}
		} else if requestedID != "" && !errors.Is(identityErr, local.ErrNotReachable) {
			return nil, identityErr
		} else if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	} else if !os.IsNotExist(err) {
		return nil, diagnostic.WithResource(errors.New("cannot inspect local runtime directory; check access to the agent runtime directory"), layout.RuntimeDir, "operation=inspect; reason="+err.Error())
	}
	if requestedID != "" {
		if root != nil && root.networkID == requestedID {
			return []networkRuntime{*root}, nil
		}
		err := diagnostic.WithResource(errRuntimeUnavailable, networkLayout(layout, requestedID).RuntimeDir, "operation=inspect reason=runtime_profile_unavailable")
		return nil, wrapNetworkError(requestedID, err)
	}
	if root != nil {
		profiles = append([]networkRuntime{*root}, profiles...)
	}
	if len(profiles) == 0 {
		return []networkRuntime{{layout: layout}}, nil
	}
	return profiles, nil
}

func controlNetworkLayout(ctx context.Context, layout paths.Layout, networkID string) (paths.Layout, error) {
	profile := networkLayout(layout, networkID)
	if _, err := os.Stat(profile.RuntimeDir); err == nil {
		identity, identityErr := local.GetIdentity(ctx, profile.RuntimeDir)
		if identityErr == nil && identity.NetworkID == networkID {
			return profile, nil
		}
		if identityErr != nil && !errors.Is(identityErr, local.ErrNotReachable) {
			return paths.Layout{}, identityErr
		}
	} else if !os.IsNotExist(err) {
		return paths.Layout{}, diagnostic.WithResource(errors.New("cannot inspect network runtime profile; check access to the agent runtime directory"), profile.RuntimeDir, "operation=inspect; reason="+err.Error())
	}
	if _, err := os.Stat(layout.RuntimeDir); err == nil {
		identity, identityErr := local.GetIdentity(ctx, layout.RuntimeDir)
		if identityErr == nil && identity.NetworkID == networkID {
			return layout, nil
		}
		if identityErr != nil && !errors.Is(identityErr, local.ErrNotReachable) {
			return paths.Layout{}, identityErr
		}
	} else if !os.IsNotExist(err) {
		return paths.Layout{}, diagnostic.WithResource(errors.New("cannot inspect local runtime directory; check access to the agent runtime directory"), layout.RuntimeDir, "operation=inspect; reason="+err.Error())
	}
	return profile, nil
}

// A foreground agent may use a config outside this directory. Check for saved
// files only after all selected control endpoints are unavailable.
func explainMissingAgentConfig(layout paths.Layout, networkID string, err error) error {
	if !allErrorsMatch(err, local.ErrNotReachable, errRuntimeUnavailable) {
		return err
	}
	entries, readErr := os.ReadDir(layout.ConfigDir)
	if readErr != nil && !os.IsNotExist(readErr) {
		return diagnostic.WithResource(errors.New("cannot read the configuration directory; check access or select the correct --config-dir"), layout.ConfigDir, "operation=read reason=config_directory_unreadable")
	}
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".yaml" {
			continue
		}
		if networkID == "" || entry.Name() == networkID+".yaml" || entry.Name() == "service.yaml" {
			return err
		}
	}
	return diagnostic.WithResource(errors.New("no saved agent configuration was found; run 'peerimeter-agent configure' or select the correct directories"), layout.ConfigDir, "operation=inspect reason=config_missing")
}

func wrapNetworkError(networkID string, err error) error {
	if strings.TrimSpace(networkID) == "" {
		return err
	}
	return fmt.Errorf("network %q: %w", networkID, err)
}

func readNetworkSnapshots(ctx context.Context, layout paths.Layout, requestedID string) ([]platform.Snapshot, error) {
	runtimes, err := networkRuntimeLayouts(ctx, layout, requestedID)
	if err != nil {
		return nil, err
	}
	snapshots := make([]platform.Snapshot, 0, len(runtimes))
	var failures []error
	for _, runtime := range runtimes {
		snapshot, err := readNetworkSnapshot(ctx, runtime.layout.RuntimeDir)
		if err != nil {
			if errors.Is(err, local.ErrNotReachable) {
				empty, profileErr := isEmptyRuntimeProfile(runtime.layout.RuntimeDir)
				if profileErr == nil && empty {
					continue
				}
			}
			failures = append(failures, wrapNetworkError(runtime.networkID, err))
			continue
		}
		snapshots = append(snapshots, snapshot)
	}
	return snapshots, errors.Join(failures...)
}

func isEmptyRuntimeProfile(runtimeDir string) (bool, error) {
	entries, err := os.ReadDir(runtimeDir)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return len(entries) == 0, nil
}

func readSupportSnapshots(ctx context.Context, layout paths.Layout, requestedID string) []platform.Snapshot {
	runtimes, err := networkRuntimeLayouts(ctx, layout, requestedID)
	if err != nil || len(runtimes) == 0 {
		return nil
	}
	client, wgErr := wgctrl.New()
	if wgErr == nil {
		defer client.Close()
	}

	var snapshots []platform.Snapshot
	seenInterfaces := make(map[string]struct{})
	tryConfig := func(networkID, configDir string) bool {
		confPath := filepath.Join(configDir, maintenance.DefaultConfigFileName)
		if _, statErr := os.Stat(confPath); os.IsNotExist(statErr) {
			legacyPath := filepath.Join(configDir, "wg-maint.conf")
			if _, lErr := os.Stat(legacyPath); lErr == nil {
				confPath = legacyPath
			}
		}
		cfg, cfgErr := maintenance.LoadConfig(confPath)
		if cfgErr != nil || cfg.InterfaceName == "" {
			return false
		}
		if _, seen := seenInterfaces[cfg.InterfaceName]; seen {
			return false
		}
		if wgErr == nil {
			if dev, devErr := client.Device(cfg.InterfaceName); devErr == nil {
				seenInterfaces[cfg.InterfaceName] = struct{}{}
				snapshots = append(snapshots, snapshotFromWGDevice(networkID, cfg, dev))
				return true
			}
		}
		if snap, ok := snapshotFromSupportConfig(ctx, networkID, cfg); ok {
			seenInterfaces[cfg.InterfaceName] = struct{}{}
			snapshots = append(snapshots, snap)
			return true
		}
		return false
	}

	for _, runtime := range runtimes {
		if runtime.networkID == "" {
			continue
		}
		for _, configDir := range []string{
			filepath.Join(layout.StateDir, "managed", runtime.networkID),
			filepath.Join(runtime.layout.StateDir, "managed", runtime.networkID),
		} {
			if tryConfig(runtime.networkID, configDir) {
				break
			}
		}
	}
	if requestedID == "" {
		tryConfig("standalone", filepath.Dir(maintenance.DefaultConfigPath()))
		for _, iface := range []string{strings.TrimSuffix(maintenance.DefaultConfigFileName, filepath.Ext(maintenance.DefaultConfigFileName)), "wg-maint"} {
			if _, seen := seenInterfaces[iface]; seen {
				continue
			}
			if uevent, uErr := os.ReadFile(filepath.Join("/sys/class/net", iface, "uevent")); uErr == nil && strings.Contains(string(uevent), "DEVTYPE=wireguard") {
				seenInterfaces[iface] = struct{}{}
				snapshots = append(snapshots, platform.Snapshot{
					NetworkID:     "support",
					NetworkName:   "support",
					InterfaceName: iface,
					State:         "running",
				})
			}
		}
	}
	return snapshots
}

func snapshotFromSupportConfig(ctx context.Context, networkID string, cfg maintenance.Config) (platform.Snapshot, bool) {
	active := false
	if _, statErr := os.Stat(filepath.Join("/sys/class/net", cfg.InterfaceName)); statErr == nil {
		active = true
	} else if st, stErr := maintenance.NewTunnelManager().Status(ctx, cfg); stErr == nil && st.Active {
		active = true
	}
	if !active {
		return platform.Snapshot{}, false
	}
	pubKey := ""
	if priv, err := wgtypes.ParseKey(cfg.PrivateKey); err == nil {
		pubKey = priv.PublicKey().String()
	}
	peers := make([]platform.PeerState, 0, len(cfg.Peers))
	for _, p := range cfg.Peers {
		allowedIPs := make([]string, 0, len(p.AllowedIPs))
		for _, prefix := range p.AllowedIPs {
			allowedIPs = append(allowedIPs, prefix.String())
		}
		peers = append(peers, platform.PeerState{
			PublicKey:                  p.PublicKey,
			Endpoint:                   p.Endpoint,
			AllowedIPs:                 allowedIPs,
			PersistentKeepaliveSeconds: p.PersistentKeepalive,
		})
	}
	return platform.Snapshot{
		NetworkID:     networkID,
		NetworkName:   "support",
		InterfaceName: cfg.InterfaceName,
		State:         "running",
		PublicKey:     pubKey,
		ListenPort:    int(cfg.ListenPort),
		Peers:         peers,
	}, true
}

func snapshotFromWGDevice(networkID string, cfg maintenance.Config, dev *wgtypes.Device) platform.Snapshot {
	_ = cfg
	peers := make([]platform.PeerState, 0, len(dev.Peers))
	for _, p := range dev.Peers {
		endpoint := ""
		if p.Endpoint != nil {
			endpoint = p.Endpoint.String()
		}
		allowedIPs := make([]string, 0, len(p.AllowedIPs))
		for _, ipNet := range p.AllowedIPs {
			allowedIPs = append(allowedIPs, ipNet.String())
		}
		peers = append(peers, platform.PeerState{
			PublicKey:                  p.PublicKey.String(),
			Endpoint:                   endpoint,
			AllowedIPs:                 allowedIPs,
			LastHandshake:              p.LastHandshakeTime,
			ReceivedBytes:              uint64(max(0, p.ReceiveBytes)),
			SentBytes:                  uint64(max(0, p.TransmitBytes)),
			PersistentKeepaliveSeconds: int(p.PersistentKeepaliveInterval.Seconds()),
		})
	}
	return platform.Snapshot{
		NetworkID:     networkID,
		NetworkName:   "support",
		InterfaceName: dev.Name,
		State:         "running",
		PublicKey:     dev.PublicKey.String(),
		ListenPort:    dev.ListenPort,
		Peers:         peers,
	}
}

func readNetworkSnapshot(ctx context.Context, runtimeDir string) (platform.Snapshot, error) {
	var output bufferWriter
	if err := local.Request(ctx, runtimeDir, "status", &output); err != nil {
		return platform.Snapshot{}, err
	}
	var snapshot platform.Snapshot
	if err := json.Unmarshal(output.Bytes(), &snapshot); err != nil {
		return platform.Snapshot{}, diagnostic.WithResource(fmt.Errorf("cannot decode local status: %w", err), runtimeDir, "operation=decode; reason=invalid_local_status")
	}
	return snapshot, nil
}

func writeStatusSnapshots(out io.Writer, snapshots []platform.Snapshot, serviceStatus service.Status, inspectionErr error) error {
	encoder := json.NewEncoder(out)
	installed, running, statusError := statusFields(serviceStatus, inspectionErr)
	if len(snapshots) == 1 {
		return encoder.Encode(struct {
			platform.Snapshot
			ServiceInstalled   *bool  `json:"service_installed,omitempty"`
			ServiceRunning     *bool  `json:"service_running,omitempty"`
			ServiceStatusError string `json:"service_status_error,omitempty"`
		}{Snapshot: snapshots[0], ServiceInstalled: installed, ServiceRunning: running, ServiceStatusError: statusError})
	}
	return encoder.Encode(struct {
		Networks           []platform.Snapshot `json:"networks"`
		ServiceInstalled   *bool               `json:"service_installed,omitempty"`
		ServiceRunning     *bool               `json:"service_running,omitempty"`
		ServiceStatusError string              `json:"service_status_error,omitempty"`
	}{Networks: snapshots, ServiceInstalled: installed, ServiceRunning: running, ServiceStatusError: statusError})
}

func statusFields(status service.Status, inspectionErr error) (*bool, *bool, string) {
	if inspectionErr != nil {
		return nil, nil, inspectionErr.Error()
	}
	return &status.Installed, &status.Running, ""
}

func requestAllNetworks(ctx context.Context, layout paths.Layout, requestedID, operation string, out io.Writer) (int, error) {
	runtimes, err := networkRuntimeLayouts(ctx, layout, requestedID)
	if err != nil {
		return 0, err
	}
	var failures []error
	succeeded := 0
	for _, runtime := range runtimes {
		var raw bufferWriter
		if err := local.Request(ctx, runtime.layout.RuntimeDir, operation, &raw); err != nil {
			failures = append(failures, wrapNetworkError(runtime.networkID, err))
			continue
		}
		succeeded++
		if len(runtimes) == 1 {
			if _, err := out.Write(raw.Bytes()); err != nil {
				return succeeded, err
			}
		}
	}
	if len(failures) > 0 {
		return succeeded, errors.Join(failures...)
	}
	if len(runtimes) > 1 && succeeded > 0 {
		if err := json.NewEncoder(out).Encode(map[string]any{"state": operation, "network_count": succeeded}); err != nil {
			return succeeded, err
		}
	}
	return succeeded, nil
}

type bufferWriter struct{ data []byte }

func (buffer *bufferWriter) Write(data []byte) (int, error) {
	buffer.data = append(buffer.data, data...)
	return len(data), nil
}

func (buffer *bufferWriter) Bytes() []byte { return buffer.data }
