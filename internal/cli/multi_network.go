package cli

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/agent"
	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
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
	interfaceName string
	modTime       time.Time
	revision      [32]byte
	config        config.Config
	profileScoped bool
	runtimeState  *managedConfigRuntime
	captured      bool
}

type configFilenameMismatchError struct {
	filename  string
	networkID string
}

func (e configFilenameMismatchError) Error() string {
	return fmt.Sprintf("configuration file %q must be named %s.yaml to match network %q", e.filename, e.networkID, e.networkID)
}

const (
	maxUDPPort = 65535
)

var errListenPortAssigned = errors.New("WireGuard listen port is already assigned")
var errNoManagedConfigurations = errors.New("no network configurations were found; add a network YAML file or run 'peerimeter-agent join'")
var errManagedWorkerCleanup = errors.New("managed network worker cleanup failed")

func discoverManagedConfigs(layout paths.Layout) ([]managedConfig, error) {
	return discoverManagedConfigsWithMissing(layout, false)
}

func discoverManagedConfigsWithMissing(layout paths.Layout, allowMissing bool) ([]managedConfig, error) {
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
			return nil, diagnostic.WithResource(errors.New("network configuration directory does not exist; pass --config-dir with a directory containing network YAML files, or run 'peerimeter-agent join'"), layout.ConfigDir, "operation=read; reason="+err.Error())
		}
		return nil, diagnostic.WithResource(errors.New("cannot read network configuration directory; check directory permissions or pass --config-dir"), layout.ConfigDir, "operation=read; reason="+err.Error())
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
	seenPaths := make(map[string]string, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".yaml") {
			continue
		}
		cfg, path, err := loadManagedConfigEntry(layout.ConfigDir, entry)
		if err != nil {
			return nil, err
		}
		if entry.Name() != "service.yaml" && strings.TrimSuffix(entry.Name(), ".yaml") != cfg.Network.ID {
			return nil, filenameMismatchError(layout.ConfigDir, entry.Name(), path, cfg.Network.ID)
		}
		if firstPath, exists := seenPaths[cfg.Network.ID]; exists {
			if entry.Name() == "service.yaml" {
				continue
			}
			return nil, duplicateConfigError(cfg.Network.ID, firstPath, path, entry.Name())
		}
		seenPaths[cfg.Network.ID] = path
		profileScoped := entry.Name() != "service.yaml" || managedIDs[cfg.Network.ID]
		info, err := entry.Info()
		if err != nil {
			return nil, diagnostic.WithResource(fmt.Errorf("inspect network configuration %q; check file permissions", entry.Name()), path, err.Error())
		}
		configs = append(configs, managedConfig{networkID: cfg.Network.ID, path: path, modTime: info.ModTime(), revision: managedConfigRevision(cfg), config: cfg, profileScoped: profileScoped})
	}
	if !allowMissing {
		for _, networkID := range networkIDs {
			if _, ok := seenPaths[networkID]; !ok {
				expectedPath := filepath.Join(layout.ConfigDir, networkID+".yaml")
				return nil, diagnostic.WithResource(fmt.Errorf("registered network %q is missing %s; run 'peerimeter-agent sync --network-id %s' to restore it or 'peerimeter-agent leave %s --local-only' to remove the stale registration (repeat any selected --config-dir, --state-dir, and --runtime-dir flags)", networkID, filepath.Base(expectedPath), networkID, networkID), expectedPath, "network_id="+networkID)
			}
		}
	}
	sort.Slice(configs, func(i, j int) bool { return configs[i].networkID < configs[j].networkID })
	if len(configs) == 0 {
		return nil, errNoManagedConfigurations
	}
	return configs, nil
}

func discoverDaemonConfigsForWatch(layout paths.Layout) ([]managedConfig, map[string]bool, []error, error) {
	managedIDs, err := managedNetworkIDs(layout.StateDir)
	if err != nil {
		return nil, nil, nil, err
	}
	managed := make(map[string]bool, len(managedIDs))
	for _, networkID := range managedIDs {
		managed[networkID] = true
	}
	entries, err := os.ReadDir(layout.ConfigDir)
	if err != nil {
		return nil, nil, nil, diagnostic.WithResource(errors.New("cannot read network configuration directory"), layout.ConfigDir, err.Error())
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
	present := make(map[string]bool, len(entries))
	configs := make([]managedConfig, 0, len(entries))
	seenPaths := make(map[string]string, len(entries))
	var failures []error
	for _, entry := range entries {
		present[entry.Name()] = true
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".yaml" {
			continue
		}
		loaded, path, err := loadManagedConfigEntry(layout.ConfigDir, entry)
		if err != nil {
			failures = append(failures, fmt.Errorf("load network configuration %q: %w", entry.Name(), err))
			continue
		}
		if entry.Name() != "service.yaml" && strings.TrimSuffix(entry.Name(), ".yaml") != loaded.Network.ID {
			failures = append(failures, configFilenameMismatchError{filename: entry.Name(), networkID: loaded.Network.ID})
			continue
		}
		if firstPath, exists := seenPaths[loaded.Network.ID]; exists {
			if entry.Name() == "service.yaml" {
				continue
			}
			failures = append(failures, duplicateConfigError(loaded.Network.ID, firstPath, path, entry.Name()))
			continue
		}
		seenPaths[loaded.Network.ID] = path
		info, err := entry.Info()
		if err != nil {
			failures = append(failures, diagnostic.WithResource(fmt.Errorf("inspect network configuration %q; check file permissions", entry.Name()), path, err.Error()))
			continue
		}
		configs = append(configs, managedConfig{networkID: loaded.Network.ID, path: path, modTime: info.ModTime(), revision: managedConfigRevision(loaded), config: loaded, profileScoped: entry.Name() != "service.yaml" || managed[loaded.Network.ID]})
	}
	return configs, present, failures, nil
}

func filenameMismatchError(configDir, entryName, path, networkID string) error {
	expectedPath := filepath.Join(configDir, networkID+".yaml")
	return diagnostic.WithResource(
		fmt.Errorf("configuration %s does not match network ID %q; rename it to %s or update network.id in the file", entryName, networkID, filepath.Base(expectedPath)),
		path,
		"expected_path="+expectedPath,
	)
}

func duplicateConfigError(networkID, firstPath, secondPath, secondName string) error {
	return diagnostic.WithResource(
		fmt.Errorf("network %q has duplicate configuration files (%s and %s); remove or merge the extra file so only %s.yaml remains", networkID, filepath.Base(firstPath), secondName, networkID),
		secondPath,
		"duplicate_of="+firstPath,
	)
}

func managedConfigRevision(cfg config.Config) [32]byte {
	encoded, err := config.MarshalYAML(cfg)
	if err != nil {
		return [32]byte{}
	}
	return sha256.Sum256(encoded)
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
	ctx                  context.Context
	commandName          string
	networkID            string
	operator             string
	override             string
	layout               paths.Layout
	configs              []managedConfig
	out                  io.Writer
	backend              platform.Backend
	disableHosts         bool
	hostsFilePath        string
	background           func(context.Context, managedConfig, paths.Layout, agent.RecoveryRuntime)
	agentUpdateSupported bool
	activeConfigs        *atomic.Value
	reloadMu             *sync.Mutex
}

func runManagedConfigs(options managedConfigsRunOptions) error {
	ctx, commandName, override, operator, layout, configs, out, backend := options.ctx, options.commandName, options.override, options.operator, options.layout, options.configs, options.out, options.backend
	disableHosts, hostsFilePath, background := options.disableHosts, options.hostsFilePath, options.background
	if len(configs) == 0 && commandName != "daemon" {
		return errors.New("no registered network configurations were found; add a network YAML file or run 'peerimeter-agent join'")
	}
	if platform.IsAndroidVPN(backend) && len(configs) > 1 {
		return errors.New("Android VPN supports one configured network; select one with --network")
	}
	if override != "" && len(configs) > 1 {
		return errors.New("--interface requires selecting one network with --network")
	}
	if err := validateNetworkConflicts(configs, layout); err != nil {
		return err
	}
	if err := local.ValidateOperator(operator); err != nil {
		return err
	}
	if commandName == "run" || commandName == "daemon" {
		installstate.TrustSudoUserForRun()
		secret.TrustSudoUser()
	}
	if options.reloadMu == nil {
		options.reloadMu = &sync.Mutex{}
	}
	for index := range configs {
		if configs[index].runtimeState == nil {
			configs[index].runtimeState = &managedConfigRuntime{}
		}
	}
	options.configs = configs
	if commandName == "daemon" {
		return runDynamicManagedConfigs(options)
	}
	var startupLock io.Closer
	if commandName == "run" {
		var err error
		startupLock, err = acquireJoinLock(ctx, layout.StateDir)
		if err != nil {
			return err
		}
		defer func() {
			if startupLock != nil {
				_ = startupLock.Close()
			}
		}()
		validated := make([]managedConfig, 0, len(configs))
		for _, item := range configs {
			current, loadErr := loadManagedConfigForStartup(item)
			if os.IsNotExist(loadErr) {
				continue
			}
			if loadErr != nil {
				return fmt.Errorf("revalidate network configuration %q before startup: %w", item.networkID, loadErr)
			}
			validated = append(validated, current)
		}
		configs = validated
		if len(configs) == 0 {
			return errors.New("no network configurations remain to start; restore a network YAML file or run 'peerimeter-agent join'")
		}
		if err := validateManagedConfigKeys(configs); err != nil {
			return err
		}
		if err := validateNetworkConflicts(configs, layout); err != nil {
			return err
		}
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan error, len(configs))
	ready := make(chan struct{}, len(configs))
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
			validateReload := func(nextConfig config.Config) error {
				candidate := make([]managedConfig, 0, len(configs))
				for _, current := range configs {
					if current.runtimeState != nil {
						current.config = current.runtimeState.config(current.config)
					}
					if current.networkID == item.networkID {
						current.config = nextConfig
					}
					candidate = append(candidate, current)
				}
				return validateNetworkConflicts(candidate, layout)
			}
			err := staticCommandWithBackground(staticCommandOptions{ctx: runCtx, commandName: commandName, path: item.path, loadedConfig: &item.config, override: override, layout: profileLayout, operator: operator, out: out, backend: backend, disableHosts: disableHosts, hostsFilePath: hostsFilePath, background: periodic, onReady: func() { ready <- struct{}{} }, validateReload: validateReload,
				onConfigApplied: item.runtimeState.setConfig, beforeReload: options.reloadMu.Lock, afterReload: options.reloadMu.Unlock})
			if err != nil && !errors.Is(err, context.Canceled) {
				results <- fmt.Errorf("network %q stopped: %w", item.networkID, err)
				return
			}
			results <- err
		}()
	}
	remaining := len(configs)
	readyRemaining := remaining
	for startupLock != nil && readyRemaining > 0 {
		select {
		case <-ctx.Done():
			cancel()
			workers.Wait()
			return nil
		case <-ready:
			readyRemaining--
		case err := <-results:
			remaining--
			if err != nil {
				cancel()
				workers.Wait()
				return err
			}
			cancel()
			workers.Wait()
			return errors.New("network worker exited before becoming ready")
		}
	}
	if startupLock != nil {
		if err := startupLock.Close(); err != nil {
			cancel()
			workers.Wait()
			return fmt.Errorf("release network startup lock: %w", err)
		}
		startupLock = nil
	}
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

const daemonConfigWatchInterval = 2 * time.Second

type daemonConfigWarning struct {
	message string
	err     error
}

func logChangedDaemonConfigWarnings(previous map[string]string, current map[string]daemonConfigWarning) {
	for key, warning := range current {
		fingerprint := warning.message
		if warning.err != nil {
			fingerprint += "\x00" + warning.err.Error()
		}
		if previous[key] != fingerprint {
			if warning.err == nil {
				slog.Warn(warning.message)
			} else {
				slog.Warn(warning.message, "error", warning.err)
			}
		}
		previous[key] = fingerprint
	}
	for key := range previous {
		if _, stillPresent := current[key]; !stillPresent {
			delete(previous, key)
		}
	}
}

type managedConfigWorker struct {
	item    managedConfig
	runtime *managedConfigRuntime
	cancel  context.CancelFunc
	done    <-chan error
}

type managedConfigRuntime struct {
	mu        sync.RWMutex
	runner    agent.RecoveryRuntime
	applied   config.Config
	hasConfig bool
}

func (runtimeState *managedConfigRuntime) setRunner(runner agent.RecoveryRuntime) {
	runtimeState.mu.Lock()
	defer runtimeState.mu.Unlock()
	runtimeState.runner = runner
}

func (runtimeState *managedConfigRuntime) setConfig(cfg config.Config) {
	runtimeState.mu.Lock()
	defer runtimeState.mu.Unlock()
	runtimeState.applied = cfg
	runtimeState.hasConfig = true
}

func (runtimeState *managedConfigRuntime) config(fallback config.Config) config.Config {
	runtimeState.mu.RLock()
	runner := runtimeState.runner
	current, hasConfig := runtimeState.applied, runtimeState.hasConfig
	runtimeState.mu.RUnlock()
	if hasConfig {
		return current
	}
	if runner != nil {
		return runner.Config()
	}
	return fallback
}

func validateManagedConfigKeys(configs []managedConfig) error {
	for _, item := range configs {
		if _, err := keycheck.LoadAndVerifyInterfaceKey(item.config); err != nil {
			return fmt.Errorf("network %q key: %w", item.networkID, err)
		}
	}
	return nil
}

func runDynamicManagedConfigs(options managedConfigsRunOptions) error {
	if options.reloadMu == nil {
		options.reloadMu = &sync.Mutex{}
	}
	ctx, cancel := context.WithCancel(options.ctx)
	defer cancel()
	workers := make(map[string]managedConfigWorker, len(options.configs))
	activeConfigs := &atomic.Value{}
	activeConfigs.Store([]managedConfig{})
	options.activeConfigs = activeConfigs
	publishActiveConfigs := func() {
		active := make([]managedConfig, 0, len(workers))
		for _, worker := range workers {
			item := worker.item
			item.config = worker.runtime.config(item.config)
			active = append(active, item)
		}
		activeConfigs.Store(active)
	}
	stopped := make(map[string]managedConfig)
	previousWarnings := make(map[string]string)
	start := func(item managedConfig) error {
		lock, err := acquireJoinLock(ctx, options.layout.StateDir)
		if err != nil {
			return fmt.Errorf("serialize daemon network startup: %w", err)
		}
		options.reloadMu.Lock()
		reloadLocked := true
		defer func() {
			if reloadLocked {
				options.reloadMu.Unlock()
			}
		}()
		if item.captured {
			if err := config.Validate(item.config, runtime.GOOS); err != nil {
				_ = lock.Close()
				return fmt.Errorf("captured network configuration %q is invalid: %w", item.networkID, err)
			}
		} else {
			item, err = loadManagedConfigForStartup(item)
			if err != nil {
				_ = lock.Close()
				if os.IsNotExist(err) {
					return fmt.Errorf("network configuration %q disappeared before startup: %w", item.networkID, os.ErrNotExist)
				}
				return fmt.Errorf("revalidate network configuration %q before startup: %w", item.networkID, err)
			}
		}
		if err := validateManagedConfigKeys([]managedConfig{item}); err != nil {
			_ = lock.Close()
			return err
		}
		validationConfigs := make([]managedConfig, 0, len(workers)+1)
		for _, worker := range workers {
			active := worker.item
			active.config = worker.runtime.config(active.config)
			validationConfigs = append(validationConfigs, active)
		}
		validationConfigs = append(validationConfigs, item)
		if err := validateNetworkConflicts(validationConfigs, options.layout); err != nil {
			_ = lock.Close()
			return err
		}
		item.interfaceName = validationConfigs[len(validationConfigs)-1].interfaceName
		workerCtx, stop := context.WithCancel(ctx)
		done := make(chan error, 1)
		ready := make(chan struct{})
		runtimeState := &managedConfigRuntime{}
		item.runtimeState = runtimeState
		workers[item.networkID] = managedConfigWorker{item: item, runtime: runtimeState, cancel: stop, done: done}
		go func() {
			done <- runManagedConfigWorker(workerCtx, options, item, runtimeState, func() { close(ready) })
		}()
		select {
		case <-ready:
		case err := <-done:
			delete(workers, item.networkID)
			stop()
			_ = lock.Close()
			if err == nil {
				return fmt.Errorf("network %q exited before becoming ready", item.networkID)
			}
			return fmt.Errorf("start network %q: %w", item.networkID, err)
		case <-ctx.Done():
			stop()
			options.reloadMu.Unlock()
			reloadLocked = false
			<-done
			delete(workers, item.networkID)
			_ = lock.Close()
			return ctx.Err()
		}
		if err := lock.Close(); err != nil {
			stop()
			return fmt.Errorf("release daemon network startup lock: %w", err)
		}
		publishActiveConfigs()
		return nil
	}
	for _, item := range options.configs {
		if err := start(item); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				slog.Warn("daemon skipped network configuration removed before startup", "network_id", item.networkID)
				continue
			}
			return stopManagedWorkers(workers, err)
		}
		publishActiveConfigs()
	}
	ticker := time.NewTicker(daemonConfigWatchInterval)
	defer ticker.Stop()
	for {
		if err := collectCompletedManagedWorkers(workers, stopped); err != nil {
			return stopManagedWorkers(workers, err)
		}
		publishActiveConfigs()
		select {
		case <-ctx.Done():
			return stopManagedWorkers(workers, nil)
		case <-ticker.C:
			_, err := stopConfirmedRemovedConfigs(options.layout.ConfigDir, workers, stopped)
			if err != nil {
				if errors.Is(err, errManagedWorkerCleanup) {
					slog.Warn("could not stop a removed network cleanly; stopping managed workers", "error", err)
					return stopManagedWorkers(workers, err)
				}
				logChangedDaemonConfigWarnings(previousWarnings, map[string]daemonConfigWarning{
					"directory": {message: "could not read the network configuration directory; currently running networks remain active", err: err},
				})
				continue
			}
			publishActiveConfigs()
			next, present, failures, err := discoverDaemonConfigsForWatch(options.layout)
			if err != nil {
				logChangedDaemonConfigWarnings(previousWarnings, map[string]daemonConfigWarning{
					"scan": {message: "could not scan network configurations; check the configuration directory and file names", err: err},
				})
				continue
			}
			warnings := make(map[string]daemonConfigWarning, len(failures)+1)
			for _, failure := range failures {
				var filenameMismatch configFilenameMismatchError
				if errors.As(failure, &filenameMismatch) {
					warnings["config:"+failure.Error()] = daemonConfigWarning{message: "skipped a network configuration with a mismatched filename", err: failure}
				} else {
					warnings["config:"+failure.Error()] = daemonConfigWarning{message: "skipped an invalid network configuration; validate it with 'peerimeter-agent validate-config --config <file>'", err: failure}
				}
			}
			selected := make(map[string]bool, len(next))
			for _, item := range next {
				selected[item.networkID] = true
			}
			for networkID, worker := range workers {
				if !selected[networkID] && present[filepath.Base(worker.item.path)] && (options.networkID == "" || options.networkID == networkID) {
					next = append(next, worker.item)
				}
			}
			sort.Slice(next, func(i, j int) bool { return next[i].networkID < next[j].networkID })
			if err == nil && options.networkID != "" {
				filtered, matchErr := matchingConfig(next, options.networkID)
				if matchErr != nil {
					next = nil
				} else {
					next = filtered
				}
			}
			if err == nil && options.override != "" && len(next) > 1 {
				err = errors.New("--interface requires selecting one network with --network")
			}
			if err == nil && platform.IsAndroidVPN(options.backend) && len(next) > 1 {
				err = errors.New("Android VPN supports one configured network; select one with --network")
			}
			if err != nil {
				warnings["selection"] = daemonConfigWarning{message: "could not scan network configurations; currently running networks remain active", err: err}
				logChangedDaemonConfigWarnings(previousWarnings, warnings)
				continue
			}
			logChangedDaemonConfigWarnings(previousWarnings, warnings)
			if err := reconcileManagedWorkers(next, workers, stopped, options.layout, start); err != nil {
				return stopManagedWorkers(workers, err)
			}
			publishActiveConfigs()
		}
	}
}

func loadManagedConfigForStartup(item managedConfig) (managedConfig, error) {
	before, err := os.Lstat(item.path)
	if err != nil {
		return managedConfig{}, err
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() {
		return managedConfig{}, errors.New("configuration is not a regular file")
	}
	loaded, err := config.Load(item.path)
	if err != nil {
		return managedConfig{}, err
	}
	if loaded.Network.ID != item.networkID {
		return managedConfig{}, errors.New("configuration network ID changed")
	}
	name := filepath.Base(item.path)
	if name != "service.yaml" && strings.TrimSuffix(name, filepath.Ext(name)) != item.networkID {
		return managedConfig{}, errors.New("configuration filename no longer matches its network ID")
	}
	after, err := os.Lstat(item.path)
	if err != nil {
		return managedConfig{}, err
	}
	if !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) || before.Size() != after.Size() {
		return managedConfig{}, errors.New("configuration changed during startup validation")
	}
	item.config = loaded
	item.modTime = after.ModTime()
	item.revision = managedConfigRevision(loaded)
	return item, nil
}

func stopConfirmedRemovedConfigs(configDir string, workers map[string]managedConfigWorker, stopped map[string]managedConfig) (map[string]bool, error) {
	entries, err := os.ReadDir(configDir)
	if err != nil {
		return nil, err
	}
	present := make(map[string]bool, len(entries))
	for _, entry := range entries {
		present[entry.Name()] = true
	}
	ids := make([]string, 0, len(workers))
	for networkID, worker := range workers {
		if !present[filepath.Base(worker.item.path)] {
			ids = append(ids, networkID)
		}
	}
	sort.Strings(ids)
	for _, networkID := range ids {
		worker := workers[networkID]
		worker.cancel()
		if err := <-worker.done; err != nil && !errors.Is(err, context.Canceled) {
			delete(workers, networkID)
			return nil, errors.Join(errManagedWorkerCleanup, fmt.Errorf("stop removed network %q: %w", networkID, err))
		}
		delete(workers, networkID)
		stopped[networkID] = managedConfig{networkID: networkID, path: worker.item.path}
	}
	return present, nil
}

func runManagedConfigWorker(ctx context.Context, options managedConfigsRunOptions, item managedConfig, runtimeState *managedConfigRuntime, onReady func()) error {
	profileLayout := options.layout
	if item.profileScoped {
		profileLayout = networkLayout(options.layout, item.networkID)
	}
	var periodic func(context.Context, agent.RecoveryRuntime)
	if options.background != nil {
		periodic = func(ctx context.Context, runner agent.RecoveryRuntime) {
			runtimeState.setRunner(runner)
			options.background(ctx, item, profileLayout, runner)
		}
	}
	validateReload := func(nextConfig config.Config) error {
		var configs []managedConfig
		if options.activeConfigs != nil {
			configs = append([]managedConfig(nil), options.activeConfigs.Load().([]managedConfig)...)
		} else {
			var failures []error
			var err error
			configs, _, failures, err = discoverDaemonConfigsForWatch(options.layout)
			if err != nil {
				return err
			}
			if len(failures) > 0 {
				return fmt.Errorf("cannot validate reload while another network configuration is invalid: %w", failures[0])
			}
		}
		found := false
		for index := range configs {
			if configs[index].runtimeState != nil {
				configs[index].config = configs[index].runtimeState.config(configs[index].config)
			}
			if configs[index].networkID == item.networkID {
				configs[index].config = nextConfig
				found = true
			}
		}
		if !found {
			return errors.New("cannot validate reload because this network configuration is missing")
		}
		return validateNetworkConflicts(configs, options.layout)
	}
	return staticCommandWithBackground(staticCommandOptions{
		ctx: ctx, commandName: options.commandName, path: item.path, loadedConfig: &item.config, override: options.override,
		layout: profileLayout, operator: options.operator, out: options.out, backend: options.backend,
		disableHosts: options.disableHosts, hostsFilePath: options.hostsFilePath, background: periodic, onReady: onReady, validateReload: validateReload,
		agentUpdateSupported: options.agentUpdateSupported,
		onConfigApplied:      runtimeState.setConfig, beforeReload: options.reloadMu.Lock, afterReload: options.reloadMu.Unlock,
	})
}

func collectCompletedManagedWorkers(workers map[string]managedConfigWorker, stopped map[string]managedConfig) error {
	for networkID, worker := range workers {
		select {
		case err := <-worker.done:
			worker.cancel()
			delete(workers, networkID)
			stopped[networkID] = currentManagedConfigRevision(worker.item, worker.runtime)
			if err != nil && !errors.Is(err, context.Canceled) {
				return fmt.Errorf("network %q stopped: %w", networkID, err)
			}
		default:
		}
	}
	return nil
}

func currentManagedConfigRevision(item managedConfig, runtimeState *managedConfigRuntime) managedConfig {
	item.config = runtimeState.config(item.config)
	item.revision = managedConfigRevision(item.config)
	item.captured = true
	if info, err := os.Stat(item.path); err == nil && info.Mode().IsRegular() {
		item.modTime = info.ModTime()
	}
	return item
}

func sameManagedConfigRevision(left, right managedConfig) bool {
	return left.path == right.path && left.modTime.Equal(right.modTime) && left.revision == right.revision
}

func reconcileManagedWorkers(configs []managedConfig, workers map[string]managedConfigWorker, stopped map[string]managedConfig, layout paths.Layout, start func(managedConfig) error) error {
	selected := make(map[string]managedConfig, len(configs))
	for index, item := range configs {
		if worker, active := workers[item.networkID]; active && (item.path != worker.item.path || item.profileScoped != worker.item.profileScoped) {
			if failed, rejected := stopped[item.networkID]; rejected && sameManagedConfigRevision(failed, item) {
				configs[index] = worker.item
				item = worker.item
				selected[item.networkID] = item
				continue
			}
			candidate, err := loadManagedConfigForStartup(item)
			if err == nil {
				err = validateManagedConfigKeys([]managedConfig{candidate})
			}
			if err == nil {
				validation := make([]managedConfig, 0, len(workers))
				for networkID, activeWorker := range workers {
					if networkID == item.networkID {
						continue
					}
					activeConfig := activeWorker.item
					activeConfig.config = activeWorker.runtime.config(activeConfig.config)
					validation = append(validation, activeConfig)
				}
				validation = append(validation, candidate)
				err = validateNetworkConflicts(validation, layout)
			}
			if err != nil {
				slog.Warn("replacement configuration is invalid; the network remains active with its previous configuration", "network_id", item.networkID, "error", err)
				configs[index] = worker.item
				item = worker.item
			} else {
				configs[index] = candidate
				item = candidate
			}
		} else if worker, active := workers[item.networkID]; active && reflect.DeepEqual(item.config, worker.runtime.config(worker.item.config)) {
			worker.item.modTime = item.modTime
			worker.item.revision = item.revision
			workers[item.networkID] = worker
			item = worker.item
		}
		selected[item.networkID] = item
	}
	ids := make([]string, 0, len(workers))
	originals := make(map[string]managedConfig, len(workers))
	for networkID, worker := range workers {
		item, exists := selected[networkID]
		if !exists || item.path != worker.item.path || item.profileScoped != worker.item.profileScoped {
			ids = append(ids, networkID)
		}
	}
	sort.Strings(ids)
	for _, networkID := range ids {
		worker := workers[networkID]
		worker.cancel()
		if err := <-worker.done; err != nil && !errors.Is(err, context.Canceled) {
			originals[networkID] = currentManagedConfigRevision(worker.item, worker.runtime)
			delete(workers, networkID)
			return fmt.Errorf("stop removed network %q: %w", networkID, err)
		}
		originals[networkID] = currentManagedConfigRevision(worker.item, worker.runtime)
		delete(workers, networkID)
		delete(stopped, networkID)
	}
	ids = ids[:0]
	for networkID, previous := range stopped {
		if _, exists := selected[networkID]; !exists {
			if _, err := os.Stat(previous.path); os.IsNotExist(err) {
				ids = append(ids, networkID)
			}
		}
	}
	for _, networkID := range ids {
		delete(stopped, networkID)
	}
	for _, item := range configs {
		if _, active := workers[item.networkID]; active {
			continue
		}
		if previous, wasStopped := stopped[item.networkID]; wasStopped && sameManagedConfigRevision(previous, item) {
			continue
		}
		delete(stopped, item.networkID)
		if err := start(item); err != nil {
			slog.Warn("could not start the newly configured network; other networks remain active", "network_id", item.networkID, "error", err)
			if original, replacing := originals[item.networkID]; replacing {
				if restoreErr := start(original); restoreErr != nil {
					slog.Warn("could not restore the previous network configuration; this network may be stopped", "network_id", item.networkID, "error", restoreErr)
				} else {
					stopped[item.networkID] = item
				}
			}
		}
	}
	return nil
}

func stopManagedWorkers(workers map[string]managedConfigWorker, cause error) error {
	ids := make([]string, 0, len(workers))
	for networkID := range workers {
		ids = append(ids, networkID)
	}
	sort.Strings(ids)
	var failures []error
	for _, networkID := range ids {
		worker := workers[networkID]
		worker.cancel()
		if err := <-worker.done; err != nil && !errors.Is(err, context.Canceled) {
			failures = append(failures, fmt.Errorf("stop network %q: %w", networkID, err))
		}
		delete(workers, networkID)
	}
	return errors.Join(cause, errors.Join(failures...))
}

func validateNetworkConflicts(configs []managedConfig, layout paths.Layout) error {
	prepared := make([]preparedNetworkConfig, 0, len(configs))
	for index := range configs {
		managed := configs[index]
		item := preparedNetworkConfig{managed: managed, prefixes: networkPrefixes(managed.config)}
		if runtime.GOOS == "linux" {
			name := managed.interfaceName
			if name == "" {
				stateLayout := layout
				if managed.profileScoped {
					stateLayout = networkLayout(layout, managed.networkID)
				}
				var exists bool
				var err error
				name, exists, err = local.ReadInterfaceChoice(stateLayout.StateDir, managed.networkID)
				if err != nil {
					return fmt.Errorf("network %q interface: %w", managed.networkID, err)
				}
				if !exists {
					name, err = ifname.Resolve(managed.networkID, managed.config.Network.Name, managed.config.Interface.Name)
					if err != nil {
						return fmt.Errorf("network %q interface: %w", managed.networkID, err)
					}
				}
			}
			item.interfaceName = name
			configs[index].interfaceName = name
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
				return fmt.Errorf("networks %q and %q have overlapping routes; update their interface.address or peers[].allowed_ips settings", firstID, secondID)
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
	for range 32 {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
		if err != nil {
			return 0, fmt.Errorf("allocate random WireGuard listen port: %w", err)
		}
		port := conn.LocalAddr().(*net.UDPAddr).Port
		if err := conn.Close(); err != nil {
			return 0, fmt.Errorf("release temporary WireGuard UDP port: %w", err)
		}
		if _, used := usedPorts[port]; !used {
			return port, nil
		}
	}
	return 0, errors.New("could not select an unassigned random WireGuard listen port")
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

func configuredListenPorts(configDir, _ string, networkID string) (int, map[int]string, error) {
	entries, err := os.ReadDir(configDir)
	if err != nil && !os.IsNotExist(err) {
		return 0, nil, errors.New("cannot read network configuration directory")
	}
	usedPorts := make(map[int]string)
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
			continue
		}
		usedPorts[cfg.Interface.ListenPort] = cfg.Network.ID
	}
	return existingPort, usedPorts, nil
}
