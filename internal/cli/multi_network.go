package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/peerimeter/peerimeter-agent/internal/agent"
	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/ifname"
	"github.com/peerimeter/peerimeter-agent/internal/installstate"
	"github.com/peerimeter/peerimeter-agent/internal/keycheck"
	"github.com/peerimeter/peerimeter-agent/internal/local"
	"github.com/peerimeter/peerimeter-agent/internal/paths"
	"github.com/peerimeter/peerimeter-agent/internal/platform"
	"github.com/peerimeter/peerimeter-agent/internal/secret"
)

type managedConfig struct {
	networkID     string
	path          string
	config        config.Config
	profileScoped bool
}

const (
	defaultWireGuardPortStart = 51820
	maxUDPPort                = 65535
)

var errListenPortAssigned = errors.New("WireGuard listen port is already assigned")

func discoverManagedConfigs(layout paths.Layout) ([]managedConfig, error) {
	networkIDs, err := managedNetworkIDs(layout.StateDir)
	if err != nil {
		return nil, err
	}
	managedIDs := make(map[string]bool, len(networkIDs))
	for _, id := range networkIDs {
		managedIDs[id] = true
	}
	entries, err := os.ReadDir(layout.ConfigDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, errors.New("network configuration directory does not exist; pass --config-dir or join a network first")
		}
		return nil, errors.New("cannot read network configuration directory")
	}
	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].Name() == "service.yaml" {
			return false
		}
		if entries[j].Name() == "service.yaml" {
			return true
		}
		return entries[i].Name() < entries[j].Name()
	})
	configs := make([]managedConfig, 0, len(entries))
	seenIDs := make(map[string]bool, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".yaml") {
			continue
		}
		cfg, path, err := loadManagedConfigEntry(layout.ConfigDir, entry)
		if err != nil {
			return nil, err
		}
		if entry.Name() != "service.yaml" && strings.TrimSuffix(entry.Name(), ".yaml") != cfg.Network.ID {
			return nil, fmt.Errorf("configuration %q filename must match its network ID %q", path, cfg.Network.ID)
		}
		if seenIDs[cfg.Network.ID] {
			if entry.Name() == "service.yaml" {
				continue
			}
			return nil, fmt.Errorf("network %q has more than one configuration file", cfg.Network.ID)
		}
		seenIDs[cfg.Network.ID] = true
		profileScoped := entry.Name() != "service.yaml" || managedIDs[cfg.Network.ID]
		configs = append(configs, managedConfig{networkID: cfg.Network.ID, path: path, config: cfg, profileScoped: profileScoped})
	}
	for _, networkID := range networkIDs {
		if !seenIDs[networkID] {
			return nil, fmt.Errorf("registered network %q has no %s.yaml configuration", networkID, networkID)
		}
	}
	sort.Slice(configs, func(i, j int) bool { return configs[i].networkID < configs[j].networkID })
	if len(configs) == 0 {
		return nil, errors.New("no network YAML configurations found in config-dir")
	}
	return configs, nil
}

func loadManagedConfigEntry(configDir string, entry os.DirEntry) (config.Config, string, error) {
	path := filepath.Join(configDir, entry.Name())
	if entry.Type()&os.ModeSymlink != 0 {
		return config.Config{}, "", fmt.Errorf("network configuration %q must not be a symlink", entry.Name())
	}
	info, err := entry.Info()
	if err != nil || !info.Mode().IsRegular() {
		return config.Config{}, "", fmt.Errorf("network configuration %q is not a regular file", entry.Name())
	}
	loaded, err := config.Load(path)
	if err != nil {
		return config.Config{}, "", fmt.Errorf("load network configuration %q: %w", entry.Name(), err)
	}
	return loaded, path, nil
}

func loadSelectedManagedConfigs(layout paths.Layout, networkID string) ([]managedConfig, error) {
	configs, err := discoverManagedConfigs(layout)
	if err != nil {
		return nil, err
	}
	return matchingConfig(configs, networkID)
}

func networkLayout(layout paths.Layout, networkID string) paths.Layout {
	profile := filepath.Join("networks", networkID)
	layout.StateDir = filepath.Join(layout.StateDir, profile)
	layout.RuntimeDir = filepath.Join(layout.RuntimeDir, profile)
	return layout
}

type managedConfigsRunOptions struct {
	ctx           context.Context
	commandName   string
	operator      string
	override      string
	layout        paths.Layout
	configs       []managedConfig
	out           io.Writer
	backend       platform.Backend
	disableHosts  bool
	hostsFilePath string
	background    func(context.Context, managedConfig, paths.Layout, agent.RecoveryRuntime)
}

func runManagedConfigs(options managedConfigsRunOptions) error {
	ctx, commandName, override, operator, layout, configs, out, backend := options.ctx, options.commandName, options.override, options.operator, options.layout, options.configs, options.out, options.backend
	disableHosts, hostsFilePath, background := options.disableHosts, options.hostsFilePath, options.background
	if len(configs) == 0 {
		return errors.New("no registered network configurations found")
	}
	if platform.IsAndroidVPN(backend) && len(configs) > 1 {
		return errors.New("Android VPN supports one configured network; select one with --network")
	}
	if override != "" && len(configs) > 1 {
		return errors.New("--interface requires selecting one network with --network")
	}
	if err := validateNetworkConflicts(configs); err != nil {
		return err
	}
	if err := local.ValidateOperator(operator); err != nil {
		return err
	}
	if commandName == "run" || commandName == "daemon" {
		installstate.TrustSudoUserForRun()
		secret.TrustSudoUser()
	}
	for _, item := range configs {
		if _, err := keycheck.LoadAndVerifyInterfaceKey(item.config); err != nil {
			return fmt.Errorf("network %q key: %w", item.networkID, err)
		}
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan error, len(configs))
	var workers sync.WaitGroup
	for _, item := range configs {
		item := item
		profileLayout := layout
		if item.profileScoped {
			profileLayout = networkLayout(layout, item.networkID)
		}
		workers.Add(1)
		go func() {
			defer workers.Done()
			var periodic func(context.Context, agent.RecoveryRuntime)
			if background != nil {
				periodic = func(ctx context.Context, runner agent.RecoveryRuntime) {
					background(ctx, item, profileLayout, runner)
				}
			}
			err := staticCommandWithBackground(staticCommandOptions{ctx: runCtx, commandName: commandName, path: item.path, override: override, layout: profileLayout, operator: operator, out: out, backend: backend, disableHosts: disableHosts, hostsFilePath: hostsFilePath, background: periodic})
			if err != nil && !errors.Is(err, context.Canceled) {
				results <- fmt.Errorf("network %q stopped: %w", item.networkID, err)
				return
			}
			results <- err
		}()
	}
	remaining := len(configs)
	for remaining > 0 {
		select {
		case <-ctx.Done():
			cancel()
			workers.Wait()
			return nil
		case err := <-results:
			remaining--
			if err != nil && !errors.Is(err, context.Canceled) {
				cancel()
				workers.Wait()
				return err
			}
		}
	}
	workers.Wait()
	return nil
}

func validateNetworkConflicts(configs []managedConfig) error {
	prepared := make([]preparedNetworkConfig, 0, len(configs))
	for _, managed := range configs {
		item := preparedNetworkConfig{managed: managed, prefixes: networkPrefixes(managed.config)}
		if runtime.GOOS == "linux" {
			name, err := ifname.Resolve(managed.networkID, managed.config.Network.Name, managed.config.Interface.Name)
			if err != nil {
				return fmt.Errorf("network %q interface: %w", managed.networkID, err)
			}
			item.interfaceName = name
		}
		prepared = append(prepared, item)
	}
	for i := range prepared {
		for j := i + 1; j < len(prepared); j++ {
			if err := checkPairwiseConflict(prepared[i], prepared[j]); err != nil {
				return err
			}
		}
	}
	return nil
}

type preparedNetworkConfig struct {
	managed       managedConfig
	interfaceName string
	prefixes      []netip.Prefix
}

func checkPairwiseConflict(first, second preparedNetworkConfig) error {
	firstID, secondID := first.managed.networkID, second.managed.networkID
	if runtime.GOOS == "linux" && first.interfaceName == second.interfaceName {
		return fmt.Errorf("networks %q and %q use the same Linux interface name %q", firstID, secondID, first.interfaceName)
	}
	firstPort := first.managed.config.Interface.ListenPort
	if firstPort == second.managed.config.Interface.ListenPort {
		return fmt.Errorf("networks %q and %q use the same WireGuard listen port %d", firstID, secondID, firstPort)
	}
	for _, firstPrefix := range first.prefixes {
		for _, secondPrefix := range second.prefixes {
			if firstPrefix.Overlaps(secondPrefix) {
				return fmt.Errorf("networks %q and %q have overlapping routes", firstID, secondID)
			}
		}
	}
	return nil
}

func networkPrefixes(cfg config.Config) []netip.Prefix {
	values := append([]string(nil), cfg.Interface.Address...)
	for _, peer := range cfg.Peers {
		values = append(values, peer.AllowedIPs...)
	}
	prefixes := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		if prefix, err := netip.ParsePrefix(value); err == nil {
			prefixes = append(prefixes, prefix.Masked())
		}
	}
	return prefixes
}

func matchingConfig(configs []managedConfig, networkID string) ([]managedConfig, error) {
	if networkID == "" {
		return configs, nil
	}
	for _, item := range configs {
		if item.networkID == networkID {
			return []managedConfig{item}, nil
		}
	}
	return nil, fmt.Errorf("network %q is not registered in this configuration directory", networkID)
}

func allocateListenPort(configDir, stateDir, networkID string) (int, error) {
	existingPort, usedPorts, err := configuredListenPorts(configDir, stateDir, networkID)
	if err != nil {
		return 0, err
	}
	if existingPort != 0 {
		return existingPort, nil
	}
	for port := defaultWireGuardPortStart; port <= maxUDPPort; port++ {
		if _, used := usedPorts[port]; !used {
			return port, nil
		}
	}
	return 0, errors.New("no available WireGuard listen port remains")
}

func ensureListenPortAvailable(configDir, stateDir, networkID string, port int) error {
	_, usedPorts, err := configuredListenPorts(configDir, stateDir, networkID)
	if err != nil {
		return err
	}
	if otherNetwork, used := usedPorts[port]; used {
		return fmt.Errorf("%w: --listen-port %d is already assigned to network %q", errListenPortAssigned, port, otherNetwork)
	}
	return nil
}

func configuredListenPorts(configDir, stateDir, networkID string) (int, map[int]string, error) {
	entries, err := os.ReadDir(configDir)
	if err != nil && !os.IsNotExist(err) {
		return 0, nil, errors.New("cannot read network configuration directory")
	}
	usedPorts := make(map[int]string)
	configuredIDs := make(map[string]bool)
	var existingPort int
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".yaml") {
			continue
		}
		cfg, err := config.Load(filepath.Join(configDir, entry.Name()))
		if err != nil {
			return 0, nil, fmt.Errorf("load network configuration %q: %w", entry.Name(), err)
		}
		if cfg.Network.ID == networkID {
			if entry.Name() == networkID+".yaml" || existingPort == 0 {
				existingPort = cfg.Interface.ListenPort
			}
			configuredIDs[cfg.Network.ID] = true
			continue
		}
		usedPorts[cfg.Interface.ListenPort] = cfg.Network.ID
		configuredIDs[cfg.Network.ID] = true
	}
	registered, err := managedNetworkIDs(stateDir)
	if err != nil {
		return 0, nil, err
	}
	for _, id := range registered {
		if id == networkID {
			continue
		}
		if !configuredIDs[id] {
			return 0, nil, fmt.Errorf("registered network %q has no configuration in config-dir", id)
		}
	}
	return existingPort, usedPorts, nil
}
