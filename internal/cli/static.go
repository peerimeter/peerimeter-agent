package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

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

type reloadOptions struct {
	path          string
	loadedConfig  *config.Config
	override      string
	interfaceName string
	ownership     string
	remote        func(context.Context) (config.Config, error)
	validate      func(config.Config) error
}

type staticCommandOptions struct {
	ctx                  context.Context
	commandName          string
	path                 string
	loadedConfig         *config.Config
	override             string
	layout               paths.Layout
	operator             string
	out                  io.Writer
	backend              platform.Backend
	remoteReload         func(context.Context) (config.Config, error)
	refresh              time.Duration
	disableHosts         bool
	hostsFilePath        string
	background           func(context.Context, agent.RecoveryRuntime)
	onReady              func()
	validateReload       func(config.Config) error
	onConfigApplied      func(config.Config)
	beforeReload         func()
	afterReload          func()
	agentUpdateSupported bool
}

var profileRegistrationMu sync.Mutex

func staticCommand(options staticCommandOptions) error {
	return staticCommandWithRefresh(options)
}

func staticCommandWithRefresh(options staticCommandOptions) error {
	return staticCommandWithBackground(options)
}

func staticCommandWithBackground(options staticCommandOptions) error {
	ctx, commandName, path, override, layout, operator, out, backend := options.ctx, options.commandName, options.path, options.override, options.layout, options.operator, options.out, options.backend
	remoteReload, refresh, disableHosts, hostsFilePath, background := options.remoteReload, options.refresh, options.disableHosts, options.hostsFilePath, options.background
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		path = resolved
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return errors.New("cannot make static config path absolute")
	}
	if commandName == "run" || commandName == "daemon" {
		installstate.TrustSudoUserForRun()
		secret.TrustSudoUser()
	}
	var cfg config.Config
	if options.loadedConfig != nil {
		cfg = *options.loadedConfig
	} else {
		cfg, err = config.Load(path)
		if err != nil {
			return err
		}
	}
	if override != "" {
		if runtime.GOOS != "linux" {
			return errors.New("--interface is supported only on Linux")
		}
		cfg.Interface.Name = override
		if err := config.Validate(cfg, runtime.GOOS); err != nil {
			return err
		}
	}
	private, err := keycheck.LoadAndVerifyInterfaceKey(cfg)
	if err != nil {
		return err
	}
	name := ""
	if runtime.GOOS == "linux" {
		name, err = ifname.Resolve(cfg.Network.ID, cfg.Network.Name, cfg.Interface.Name)
		if err != nil {
			return err
		}
	}
	if commandName == "validate-config" {
		return json.NewEncoder(out).Encode(map[string]any{"state": "valid", "version": cfg.Version, "network_id": cfg.Network.ID, "peer_count": len(cfg.Peers), "interface_name": name})
	}
	if err := local.ValidateOperator(operator); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	profileRegistrationMu.Lock()
	registrationLocked := true
	defer func() {
		if registrationLocked {
			profileRegistrationMu.Unlock()
		}
	}()
	startup, err := installstate.CaptureStartup(filepath.Dir(exe))
	if err != nil {
		return err
	}
	defer startup.Close()
	guard, err := local.Acquire(layout.StateDir)
	if err != nil {
		return err
	}
	defer guard.Close()
	if err := startup.Check(); err != nil {
		return err
	}
	if err := startup.RegisterProfile(installstate.Profile{StateDir: layout.StateDir, RuntimeDir: layout.RuntimeDir}); err != nil {
		return err
	}
	if err := startup.Close(); err != nil {
		return err
	}
	profileRegistrationMu.Unlock()
	registrationLocked = false
	if runtime.GOOS == "linux" {
		name, err = guard.InterfaceChoice(cfg.Network.ID, cfg.Network.Name, cfg.Interface.Name)
		if err != nil {
			return err
		}
	}
	token, err := guard.OwnershipToken()
	if err != nil {
		return err
	}
	desired := platform.Desired{Config: cfg, InterfaceName: name, PrivateKey: private, OwnershipToken: token}
	reload := buildReloadFunc(reloadOptions{path: path, override: override, interfaceName: name, ownership: token, remote: remoteReload, validate: options.validateReload})
	var retainedGuardTransferred bool
	releaseRetainedGuard := guard.Retain()
	defer func() {
		if !retainedGuardTransferred {
			_ = releaseRetainedGuard()
		}
	}()
	ready := func() error {
		if err := startup.Check(); err != nil {
			return err
		}
		profileRegistrationMu.Lock()
		defer profileRegistrationMu.Unlock()
		if err := installstate.RegisterProfile(filepath.Dir(exe), installstate.Profile{StateDir: layout.StateDir, RuntimeDir: layout.RuntimeDir, ClaimRuntime: true}); err != nil {
			return err
		}
		if options.onReady != nil {
			options.onReady()
		}
		retainedGuardTransferred = true
		return nil
	}
	var releaseOwnershipOnce sync.Once
	var releaseOwnershipErr error
	releaseOwnership := func() error {
		releaseOwnershipOnce.Do(func() {
			releaseOwnershipErr = errors.Join(
				installstate.ReleaseRuntime(filepath.Dir(exe), layout.StateDir, layout.RuntimeDir),
				releaseRetainedGuard(),
			)
		})
		return releaseOwnershipErr
	}
	replaceConfig := func(data []byte) (func() error, error) {
		previous, err := os.ReadFile(path)
		if err != nil {
			return nil, errors.New("cannot read the active configuration before sync")
		}
		if err := writeConfigFile(path, data); err != nil {
			return nil, errors.New("cannot securely update the active configuration")
		}
		return func() error { return writeConfigFile(path, previous) }, nil
	}
	return agent.RunManagedWithBackground(ctx, agent.ManagedOptions{
		Backend: backend, Desired: desired, Directory: layout.RuntimeDir, Reload: reload,
		DisableHosts:  disableHosts,
		HostsFilePath: hostsFilePath,
		Operator:      operator, InstanceID: local.InstanceID(layout.StateDir), BeforeServe: ready, OnClose: releaseOwnership,
		RefreshInterval: refresh, ConfigPath: path, ReplaceConfig: replaceConfig, Background: background,
		OnConfigApplied: options.onConfigApplied, BeforeReload: options.beforeReload, AfterReload: options.afterReload,
		AgentUpdateSupported: options.agentUpdateSupported,
		TermuxAppVersion:     currentManagedRuntimeTelemetry(backend).termuxAppVersion,
	})
}

const joinLockWait = 15 * time.Second

func acquireJoinLock(ctx context.Context, stateDir string) (io.Closer, error) {
	managedDir := filepath.Join(stateDir, "managed")
	if err := local.PrepareDirectory(managedDir); err != nil {
		return nil, fmt.Errorf("prepare managed network state: %w", err)
	}
	waitCtx, cancel := context.WithTimeout(ctx, joinLockWait)
	defer cancel()
	for {
		lock, err := installstate.LockNamed(managedDir, ".join.lock", false)
		if err == nil {
			return lock, nil
		}
		if !errors.Is(err, installstate.ErrLockBusy) {
			return nil, fmt.Errorf("serialize network startup: %w", err)
		}
		select {
		case <-waitCtx.Done():
			return nil, fmt.Errorf("wait for network startup lock: %w", waitCtx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func buildReloadFunc(options reloadOptions) func(context.Context) (platform.Desired, error) {
	return func(ctx context.Context) (platform.Desired, error) {
		next, err := loadReloadConfig(ctx, options)
		if err != nil {
			return platform.Desired{}, err
		}
		if err := validateReloadInterface(next, options.interfaceName); err != nil {
			return platform.Desired{}, err
		}
		if options.validate != nil {
			if err := options.validate(next); err != nil {
				return platform.Desired{}, err
			}
		}
		key, err := keycheck.LoadAndVerifyInterfaceKey(next)
		if err != nil {
			return platform.Desired{}, err
		}
		return platform.Desired{Config: next, InterfaceName: options.interfaceName, PrivateKey: key, OwnershipToken: options.ownership}, nil
	}
}

func loadReloadConfig(ctx context.Context, options reloadOptions) (config.Config, error) {
	var next config.Config
	var err error
	if options.remote != nil {
		next, err = options.remote(ctx)
	} else {
		next, err = config.Load(options.path)
	}
	if err != nil {
		return config.Config{}, err
	}
	if options.override != "" {
		next.Interface.Name = options.override
	}
	if err := config.Validate(next, runtime.GOOS); err != nil {
		return config.Config{}, err
	}
	return next, nil
}

func validateReloadInterface(cfg config.Config, currentName string) error {
	if runtime.GOOS == "linux" && cfg.Interface.Name != "" && cfg.Interface.Name != currentName {
		return errors.New("reload cannot rename a persisted local interface")
	}
	return nil
}
