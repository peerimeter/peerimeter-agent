// Package agent separates foreground lifetime from platform/service management.
package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"reflect"
	"runtime"
	"sync"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/hostfile"
	"github.com/peerimeter/peerimeter-agent/internal/local"
	"github.com/peerimeter/peerimeter-agent/internal/platform"
	"github.com/peerimeter/peerimeter-agent/internal/secret"
	"gopkg.in/yaml.v3"
)

func Run(ctx context.Context, backend platform.Backend, desired platform.Desired) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	session, err := backend.Start(ctx, desired)
	if err != nil {
		return err
	}
	<-ctx.Done()
	cleanupTimeout := 10 * time.Second
	if platform.IsAndroidVPN(backend) {
		cleanupTimeout = 15 * time.Second
	}
	cleanup, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
	defer cancel()
	if err := closeSessionWithFallback(cleanup, backend, session, desired.Config.Network.ID); err != nil {
		return errors.Join(errors.New("native tunnel cleanup failed"), err)
	}
	return nil
}

// ManagedOptions groups the configuration and callbacks for managed runtime.
type ManagedOptions struct {
	Backend              platform.Backend
	Desired              platform.Desired
	Directory            string
	Reload               func(context.Context) (platform.Desired, error)
	Operator             string
	InstanceID           string
	BeforeServe          func() error
	OnClose              func() error
	RefreshInterval      time.Duration
	ConfigPath           string
	ReplaceConfig        func([]byte) (func() error, error)
	Background           func(context.Context, RecoveryRuntime)
	DisableHosts         bool
	HostsFilePath        string
	OnConfigApplied      func(config.Config)
	BeforeReload         func()
	AfterReload          func()
	AgentUpdateSupported bool
	TermuxAppVersion     string
}

// RunManaged exposes only protected local control after the native tunnel starts.
// Reload validation happens before the backend touches OS state.
func RunManaged(ctx context.Context, options ManagedOptions) error {
	return RunManagedWithBackground(ctx, options)
}

// RunManagedWithRefresh periodically obtains desired state from reload while
// preserving the same local authenticated control surface as static mode.
func RunManagedWithRefresh(ctx context.Context, options ManagedOptions) error {
	return RunManagedWithBackground(ctx, options)
}

func RunManagedWithBackground(ctx context.Context, options ManagedOptions) (result error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	backend, desired, dir := options.Backend, options.Desired, options.Directory
	reload, operator, instanceID := options.Reload, options.Operator, options.InstanceID
	beforeServe, onClose := options.BeforeServe, options.OnClose
	interval, configPath, replaceConfig := options.RefreshInterval, options.ConfigPath, options.ReplaceConfig
	background := options.Background
	hostsEnabled := !options.DisableHosts
	session, err := backend.Start(ctx, desired)
	if err != nil {
		return err
	}
	backendDescription := platform.DescribeBackend(backend)
	slog.Info("native tunnel started", "network_id", desired.Config.Network.ID,
		"backend", backendDescription.Name, "wireguard_engine", backendDescription.WireGuardEngine,
		"stun_socket", backendDescription.STUNSocket)
	runner := managedRunner{backend: backend, session: session, desired: desired, currentDesired: desired, reload: reload, replaceConfig: replaceConfig, hostsEnabled: hostsEnabled, hostsFilePath: options.HostsFilePath, onConfigApplied: options.OnConfigApplied, beforeReload: options.BeforeReload, afterReload: options.AfterReload}
	if runner.onConfigApplied != nil {
		runner.onConfigApplied(desired.Config)
	}
	var closeControl func() error
	var quiesceControl func()
	defer func() {
		if quiesceControl != nil {
			quiesceControl()
		}
		cleanupTimeout := 10 * time.Second
		if platform.IsAndroidVPN(backend) {
			cleanupTimeout = 15 * time.Second
		}
		cleanup, done := context.WithTimeout(context.Background(), cleanupTimeout)
		defer done()
		result = errors.Join(result, runner.closeSession(cleanup))
		if hostsEnabled && runner.hostsManaged {
			result = errors.Join(result, hostfile.RemoveNetworkAt(runner.hostsFilePath, desired.Config.Network.ID))
		}
		if closeControl != nil {
			result = errors.Join(result, closeControl())
		}
	}()
	if hostsEnabled {
		if err := runner.syncHosts(ctx); err != nil {
			return err
		}
	}
	publicKey := managedPublicKey(desired.PrivateKey)
	closeControl, quiesceControl, err = local.ServeWithQuiesce(ctx, dir, local.Operations{Operator: operator, InstanceID: instanceID, NetworkID: desired.Config.Network.ID, ConfigPath: configPath, PublicKey: publicKey, HostsFileManaged: &hostsEnabled, AgentUpdateSupported: options.AgentUpdateSupported, RuntimeDescription: backendDescription, TermuxAppVersion: options.TermuxAppVersion, BeforeListen: beforeServe, OnClose: onClose,
		Config: func() ([]byte, error) {
			return runner.configJSON()
		},
		ApplyConfig: runner.applyConfig,
		Snapshot: func(ctx context.Context) (platform.Snapshot, error) {
			snapshot, err := runner.Snapshot(ctx)
			snapshot.InstanceID = instanceID
			return snapshot, err
		},
		Reload: runner.reconcile,
		Stop:   cancel,
	})
	if err != nil {
		return err
	}
	var workers sync.WaitGroup
	defer workers.Wait()
	workers.Add(1)
	go func() {
		defer workers.Done()
		runner.samplePeerHealth(ctx)
	}()
	if background != nil {
		workers.Add(1)
		go func() {
			defer workers.Done()
			background(ctx, &runner)
		}()
	}
	if hostsEnabled {
		workers.Add(1)
		go func() {
			defer workers.Done()
			runner.runHostsLoop(ctx)
		}()
	}
	if interval > 0 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			runner.runRefreshLoop(ctx, interval)
		}()
	}
	<-ctx.Done()
	slog.Info("stopping native tunnel", "network_id", desired.Config.Network.ID)
	return nil
}

func closeSessionWithFallback(ctx context.Context, backend platform.Backend, session platform.Session, networkID string) error {
	closeTimeout := 10 * time.Second
	stopper, supportsForceStop := session.(platform.SessionForceStopper)
	if supportsForceStop {
		closeTimeout = 5 * time.Second
	}
	var closeErr error
	if session != nil {
		closeCtx, cancelClose := context.WithTimeout(ctx, closeTimeout)
		closeErr = session.Close(closeCtx)
		cancelClose()
	}
	if !supportsForceStop {
		return closeErr
	}

	inspectCtx, cancelInspect := context.WithTimeout(ctx, 2*time.Second)
	snapshot, inspectErr := backend.Inspect(inspectCtx)
	cancelInspect()
	// The Android companion reports active VPN sessions as connected or up.
	// Close errors here indicate an unconfirmed companion stop; its disconnected
	// state confirms that local resources and the remote tunnel are stopped.
	if inspectErr == nil && snapshot.State != "connected" && snapshot.State != "up" {
		return nil
	}

	slog.Warn("Android VPN tunnel remains active after graceful stop; retrying session-bound stop", "network_id", networkID, "close_error", closeErr, "inspect_error", inspectErr)
	stopCtx, cancelStop := context.WithTimeout(ctx, 5*time.Second)
	stopErr := stopper.ForceStop(stopCtx)
	cancelStop()
	if errors.Is(stopErr, platform.ErrSessionReplaced) {
		if closeErr != nil && !errors.Is(closeErr, platform.ErrSessionReplaced) {
			return closeErr
		}
		slog.Info("Android VPN session was replaced during cleanup; leaving replacement active", "network_id", networkID)
		return nil
	}
	if stopErr != nil {
		return errors.Join(closeErr, fmt.Errorf("retry Android VPN session stop: %w", stopErr))
	}

	verifyCtx, cancelVerify := context.WithTimeout(ctx, 2*time.Second)
	defer cancelVerify()
	stopped, err := backend.Inspect(verifyCtx)
	if err != nil {
		return fmt.Errorf("verify Android VPN tunnel stopped after force stop: %w", err)
	}
	if stopped.State == "connected" || stopped.State == "up" {
		return errors.New("Android VPN tunnel is still active after force stop")
	}
	slog.Info("Android VPN tunnel stopped after session-bound stop retry", "network_id", networkID)
	return nil
}

const (
	restartStartReserve    = 2 * time.Second
	restartFallbackReserve = 2 * time.Second
	maxRestartConfigReload = 3 * time.Second
)

type managedRunner struct {
	backend             platform.Backend
	session             platform.Session
	desired             platform.Desired
	currentDesired      platform.Desired
	reload              func(context.Context) (platform.Desired, error)
	replaceConfig       func([]byte) (func() error, error)
	mu                  sync.Mutex
	hostsManaged        bool
	hostsEnabled        bool
	hostsFilePath       string
	peerHealth          peerHealthTracker
	recovering          bool
	sessionNeedsRestart bool
	recovered           map[string]recoveredEndpoint
	lastRecovery        map[string]platform.PeerRecovery
	onConfigApplied     func(config.Config)
	beforeReload        func()
	afterReload         func()
}

func (runner *managedRunner) closeSession(ctx context.Context) error {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	return closeSessionWithFallback(ctx, runner.backend, runner.session, runner.currentDesired.Config.Network.ID)
}

func (runner *managedRunner) ensureSessionLocked(ctx context.Context) error {
	if !runner.sessionNeedsRestart {
		return nil
	}
	if runner.backend == nil {
		return errors.New("managed WireGuard backend is unavailable")
	}
	desired := runner.currentDesired
	var reloadErr error
	reloaded := false
	if runner.reload != nil {
		reloadCtx, cancelReload, canReload := restartConfigReloadContext(ctx)
		var loaded platform.Desired
		var err error
		if canReload {
			loaded, err = runner.reload(reloadCtx)
		} else {
			err = context.DeadlineExceeded
		}
		cancelReload()
		if err != nil {
			reloadErr = err
		} else if err := runner.validateReloadedDesired(loaded); err != nil {
			reloadErr = err
		} else {
			desired = loaded
			reloaded = true
		}
	}
	candidateDiffers := reloaded && !reflect.DeepEqual(
		runner.withRecoveredEndpoints(desired),
		runner.withRecoveredEndpoints(runner.currentDesired),
	)
	if err := ctx.Err(); err != nil {
		return errors.Join(reloadErr, err)
	}
	startCtx, cancel, canStartReloaded := restartCandidateContext(ctx, candidateDiffers)
	defer cancel()
	if reloaded && !canStartReloaded {
		reloadErr = errors.Join(reloadErr, context.DeadlineExceeded)
		desired = runner.currentDesired
		reloaded = false
		startCtx, cancel, _ = restartCandidateContext(ctx, false)
		defer cancel()
	}
	session, startErr := runner.backend.Start(startCtx, runner.withRecoveredEndpoints(desired))
	if startErr != nil && candidateDiffers && ctx.Err() == nil {
		fallbackCtx, cancelFallback := context.WithTimeout(ctx, 15*time.Second)
		fallback, fallbackErr := runner.backend.Start(fallbackCtx, runner.withRecoveredEndpoints(runner.currentDesired))
		cancelFallback()
		if fallbackErr != nil {
			return errors.Join(reloadErr, startErr, fallbackErr)
		}
		session = fallback
		desired = runner.currentDesired
		reloadErr = errors.Join(reloadErr, startErr)
		reloaded = false
	} else if startErr != nil {
		return errors.Join(reloadErr, startErr)
	}
	runner.session = session
	runner.sessionNeedsRestart = false
	if reloaded && reloadErr == nil {
		runner.updateDesiredAfterRestart(desired)
	}
	return reloadErr
}

func restartCandidateContext(ctx context.Context, reserveFallback bool) (context.Context, context.CancelFunc, bool) {
	startTimeout := 15 * time.Second
	if reserveFallback {
		if deadline, ok := ctx.Deadline(); ok {
			remaining := time.Until(deadline) - restartFallbackReserve
			if remaining <= 0 {
				startCtx, cancel := context.WithCancel(ctx)
				return startCtx, cancel, false
			}
			if remaining < startTimeout {
				startTimeout = remaining
			}
		}
	}
	startCtx, cancel := context.WithTimeout(ctx, startTimeout)
	return startCtx, cancel, true
}

func restartConfigReloadContext(ctx context.Context) (context.Context, context.CancelFunc, bool) {
	reloadTimeout := maxRestartConfigReload
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline) - restartStartReserve - restartFallbackReserve
		if remaining <= 0 {
			reloadCtx, cancel := context.WithCancel(ctx)
			return reloadCtx, cancel, false
		}
		if remaining < reloadTimeout {
			reloadTimeout = remaining
		}
	}
	reloadCtx, cancel := context.WithTimeout(ctx, reloadTimeout)
	return reloadCtx, cancel, true
}

func (runner *managedRunner) validateReloadedDesired(next platform.Desired) error {
	if next.Config.Network.ID != runner.desired.Config.Network.ID || next.InterfaceName != runner.desired.InterfaceName {
		return errors.New("reload cannot change the local network identity or interface")
	}
	if next.PrivateKey != runner.desired.PrivateKey {
		return errors.New("reload cannot change the local WireGuard key")
	}
	return nil
}

func (runner *managedRunner) updateDesiredAfterRestart(next platform.Desired) {
	if runner.currentDesired.Config.Interface.ListenPort != next.Config.Interface.ListenPort {
		runner.peerHealth.peers = nil
	} else {
		previous := runner.withRecoveredEndpoints(runner.currentDesired)
		effective := runner.withRecoveredEndpoints(next)
		runner.peerHealth.invalidateChangedEndpoints(previous.Config.Peers, effective.Config.Peers)
	}
	runner.currentDesired = next
	if runner.onConfigApplied != nil {
		runner.onConfigApplied(next.Config)
	}
	runner.pruneRecovery(next.Config.Peers)
}

func (runner *managedRunner) reconcile(ctx context.Context) error {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	return runner.reconcileLocked(ctx)
}

func (runner *managedRunner) reconcileLocked(ctx context.Context) error {
	if runner.beforeReload != nil {
		runner.beforeReload()
	}
	if runner.afterReload != nil {
		defer runner.afterReload()
	}
	if runner.recovering {
		return errRecoveryInProgress
	}
	if err := runner.ensureSessionLocked(ctx); err != nil {
		return err
	}
	next, err := runner.reload(ctx)
	if err != nil {
		return err
	}
	if err := runner.validateReloadedDesired(next); err != nil {
		return err
	}
	if runner.currentDesired.Config.Interface.ListenPort != next.Config.Interface.ListenPort {
		runner.peerHealth.peers = nil
	} else {
		previous := runner.withRecoveredEndpoints(runner.currentDesired)
		effective := runner.withRecoveredEndpoints(next)
		runner.peerHealth.invalidateChangedEndpoints(previous.Config.Peers, effective.Config.Peers)
	}
	if err := runner.session.Reconcile(ctx, runner.withRecoveredEndpoints(next)); err != nil {
		return err
	}
	runner.currentDesired = next
	if runner.onConfigApplied != nil {
		runner.onConfigApplied(next.Config)
	}
	if runner.hostsEnabled {
		if err := runner.syncHostsLocked(ctx); err != nil {
			return err
		}
	}
	runner.pruneRecovery(next.Config.Peers)
	return nil
}

func (runner *managedRunner) applyConfig(ctx context.Context, data []byte) error {
	if runner.replaceConfig == nil {
		return errors.New("configuration updates are unavailable")
	}
	if len(data) > config.MaxSize {
		return errors.New("refreshed configuration exceeds the size limit")
	}
	runner.mu.Lock()
	defer runner.mu.Unlock()
	if runner.recovering {
		return errRecoveryInProgress
	}
	next, err := decodeRefreshedConfig(data)
	if err != nil {
		return err
	}
	if err := config.Validate(next, runtime.GOOS); err != nil {
		return errors.Join(errors.New("refreshed configuration is invalid"), err)
	}
	unchanged := runner.currentDesired.Config
	unchanged.Interface.Address = next.Interface.Address
	unchanged.Interface.MTU = next.Interface.MTU
	unchanged.Peers = next.Peers
	if !reflect.DeepEqual(next, unchanged) {
		return errors.New("sync may only update interface address, MTU, and peer list")
	}
	rollback, err := runner.replaceConfig(data)
	if err != nil {
		return err
	}
	err = runner.reconcileLocked(ctx)
	if err != nil && rollback != nil {
		err = errors.Join(err, rollback())
		recoveryCtx, cancelRecovery := context.WithTimeout(context.Background(), 10*time.Second)
		err = errors.Join(err, runner.reconcileLocked(recoveryCtx))
		cancelRecovery()
	}
	return err
}

func decodeRefreshedConfig(data []byte) (config.Config, error) {
	var next config.Config
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&next); err != nil {
		return config.Config{}, errors.New("cannot decode refreshed configuration")
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return config.Config{}, errors.New("refreshed configuration must contain one YAML document")
	}
	return next, nil
}

func (runner *managedRunner) configJSON() ([]byte, error) {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	return json.Marshal(runner.currentDesired.Config)
}

func (runner *managedRunner) runRefreshLoop(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			refreshCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			if err := runner.reconcile(refreshCtx); err != nil && !errors.Is(err, context.Canceled) {
				slog.Warn("managed network refresh failed", "network_id", runner.desired.Config.Network.ID, "error", err)
			}
			cancel()
		}
	}
}

func (runner *managedRunner) syncHosts(ctx context.Context) error {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	return runner.syncHostsLocked(ctx)
}

func (runner *managedRunner) syncHostsLocked(ctx context.Context) error {
	if err := runner.ensureSessionLocked(ctx); err != nil {
		return err
	}
	snapshot, err := runner.session.Snapshot(ctx)
	if err != nil {
		return err
	}
	entries := hostEntries(snapshot, runner.currentDesired.Config.Peers)
	if runner.currentDesired.Config.Network.Name == "" {
		return nil
	}
	if err := hostfile.SyncAt(runner.hostsFilePath, runner.desired.Config.Network.ID, runner.currentDesired.Config.Network.Name, entries); err != nil {
		return err
	}
	runner.hostsManaged = len(entries) > 0
	return nil
}

func hostEntries(snapshot platform.Snapshot, configuredPeers []config.Peer) []hostfile.Entry {
	names := make(map[string]string, len(configuredPeers))
	for _, peer := range configuredPeers {
		if peer.Name != "" {
			names[peer.PublicKey] = peer.Name
		}
	}
	entries := make([]hostfile.Entry, 0, len(snapshot.Peers))
	for _, peer := range snapshot.Peers {
		name := names[peer.PublicKey]
		if name == "" {
			continue
		}
		address, ok := wireGuardHostAddress(peer.AllowedIPs)
		if !ok {
			continue
		}
		entries = append(entries, hostfile.Entry{Name: name, Address: address})
	}
	return entries
}

func wireGuardHostAddress(allowedIPs []string) (string, bool) {
	for _, raw := range allowedIPs {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || prefix.Bits() != prefix.Addr().BitLen() {
			continue
		}
		return prefix.Addr().String(), true
	}
	return "", false
}

func (runner *managedRunner) runHostsLoop(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			syncCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			if err := runner.syncHosts(syncCtx); err != nil && !errors.Is(err, context.Canceled) {
				slog.Warn("hosts entries could not be refreshed", "network_id", runner.desired.Config.Network.ID, "error", err)
			}
			cancel()
		}
	}
}

func managedPublicKey(privateKey [32]byte) string {
	public, err := secret.Public(privateKey)
	if err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(public[:])
}
