package maintenance

import (
	"context"
	"errors"
	"fmt"
	"time"
)

const defaultSSHWaitTimeout = 10 * time.Minute
const defaultSSHPollInterval = 500 * time.Millisecond

// StartOptions configures a remote-safe maintenance update run.
type StartOptions struct {
	Config            Config
	ValidationOptions ValidationOptions
	TargetVersion     string
	ExpectedSHA256    string
	InstallDir        string
	MainMeshIP        string
	Executable        string
	SSHConnectionEnv  string
	SSHWaitTimeout    time.Duration
	SSHPollInterval   time.Duration
}

// SelfUpdateFunc performs the underlying version-pinned agent self-update.
type SelfUpdateFunc func(ctx context.Context, targetVersion, expectedSHA256 string) error

// Orchestrator coordinates the Phase 7.b maintenance tunnel, SSH verification,
// detached updater service, rollback retention, and recovery.
type Orchestrator struct {
	Store                    *StateStore
	Tunnels                  TunnelManager
	Updater                  DetachedUpdater
	SelfUpdate               SelfUpdateFunc
	SelfUpdateWithInstallDir func(ctx context.Context, installDir, targetVersion, expectedSHA256 string) error
	SSHPollInterval          time.Duration
	SSHWaitTimeout           time.Duration
}

// Preflight validates maintenance configuration and platform support without
// modifying the running main agent service.
func (o *Orchestrator) Preflight(cfg Config, opts ValidationOptions) error {
	return ValidateConfig(cfg, opts)
}

// StartUpdate validates preflight, starts the independent maintenance tunnel,
// waits for a fresh authenticated SSH session over the maintenance IP, and
// launches the detached OS-managed updater service.
func (o *Orchestrator) StartUpdate(ctx context.Context, opts StartOptions) (PendingUpdate, error) {
	if o.Store == nil || o.Tunnels == nil || o.Updater == nil {
		return PendingUpdate{}, errors.New("maintenance orchestrator is not fully initialized")
	}
	if err := o.Preflight(opts.Config, opts.ValidationOptions); err != nil {
		return PendingUpdate{}, fmt.Errorf("maintenance preflight failed (main service left running): %w", err)
	}
	if existing, ok, err := o.Store.Load(); err != nil {
		return PendingUpdate{}, err
	} else if ok && existing.RetainsMaintenance() && existing.Phase != PhaseCompleted {
		return existing, fmt.Errorf("a maintenance update (%s) is already active in phase %s", existing.ID, existing.Phase)
	}

	id, err := NewUpdateID()
	if err != nil {
		return PendingUpdate{}, err
	}
	state := PendingUpdate{
		Version:               StateSchemaVersion,
		ID:                    id,
		Phase:                 PhaseMaintenanceStarted,
		TargetVersion:         opts.TargetVersion,
		ExpectedSHA256:        opts.ExpectedSHA256,
		MaintenanceConfigPath: opts.Config.Path,
		InterfaceName:         opts.Config.InterfaceName,
		InstallDir:            opts.InstallDir,
		MaintenanceIP:         opts.Config.PrimaryIP(),
		MainMeshIP:            opts.MainMeshIP,
	}
	if status, statusErr := o.Tunnels.Status(ctx, opts.Config); statusErr != nil || !status.Active {
		if err := o.Tunnels.Start(ctx, opts.Config); err != nil {
			return PendingUpdate{}, fmt.Errorf("start maintenance tunnel (main service left running): %w", err)
		}
	}

	state.Phase = PhaseAwaitingMaintenanceSSH
	if localIP, ok := ParseSSHConnection(opts.SSHConnectionEnv); ok && localIP.String() == state.MaintenanceIP {
		now := time.Now().UTC()
		state.MaintenanceSSHConfirmedAt = &now
	}
	if err := o.Store.Save(state); err != nil {
		return state, err
	}

	if state.MaintenanceSSHConfirmedAt == nil {
		confirmed, err := o.waitForSSHConfirmation(ctx, state.ID, SSHChannelMaintenance, opts.SSHWaitTimeout, opts.SSHPollInterval)
		if err != nil {
			if errors.Is(err, errUpdateSuperseded) {
				return state, err
			}
			state.Phase = PhaseFailed
			state.Error = err.Error()
			_ = o.Store.Save(state)
			return state, err
		}
		state = confirmed
	}

	state.Phase = PhaseUpdating
	if err := o.Store.Save(state); err != nil {
		return state, err
	}
	if err := o.Updater.Launch(ctx, LaunchOptions{
		Executable: opts.Executable,
		StateDir:   o.Store.Dir,
	}); err != nil {
		state.Phase = PhaseFailed
		state.Error = err.Error()
		_ = o.Store.Save(state)
		return state, err
	}
	return state, nil
}

// RunPending executes the persisted update inside the detached OS-managed
// updater service, retaining maintenance access on failure/rollback and
// cleaning up only after fresh main-network SSH verification.
func (o *Orchestrator) RunPending(ctx context.Context) (PendingUpdate, error) {
	if o.Store == nil || o.Tunnels == nil || (o.SelfUpdate == nil && o.SelfUpdateWithInstallDir == nil) {
		return PendingUpdate{}, errors.New("maintenance orchestrator is not fully initialized")
	}
	state, ok, err := o.Store.Load()
	if err != nil {
		return PendingUpdate{}, err
	}
	if !ok {
		return PendingUpdate{}, errors.New("no pending maintenance update to run")
	}
	if state.Phase == PhaseCompleted {
		return state, nil
	}

	cfg, err := LoadConfig(state.MaintenanceConfigPath)
	if err != nil {
		state.Phase = PhaseFailed
		state.Error = err.Error()
		_ = o.Store.Save(state)
		return state, err
	}
	if status, statusErr := o.Tunnels.Status(ctx, cfg); statusErr != nil || !status.Active {
		if startErr := o.Tunnels.Start(ctx, cfg); startErr != nil {
			state.Phase = PhaseFailed
			state.Error = startErr.Error()
			_ = o.Store.Save(state)
			return state, startErr
		}
		if state.Phase == PhaseAwaitingMaintenanceSSH || state.Phase == PhaseMaintenanceStarted {
			state.MaintenanceSSHConfirmedAt = nil
			_ = o.Store.Save(state)
		}
	}

	if state.Phase == PhaseUpdating || state.Phase == PhaseAwaitingMaintenanceSSH || state.Phase == PhaseMaintenanceStarted {
		if state.MaintenanceSSHConfirmedAt == nil {
			err := errors.New("maintenance SSH connection was not confirmed before running update")
			_ = o.Store.WithLock(func() error {
				cur, ok, loadErr := o.Store.Load()
				if loadErr != nil || !ok || cur.ID != state.ID {
					return errUpdateSuperseded
				}
				cur.Phase = PhaseFailed
				cur.Error = err.Error()
				state = cur
				return o.Store.Save(cur)
			})
			return state, err
		}
		var updateErr error
		if o.SelfUpdateWithInstallDir != nil {
			updateErr = o.SelfUpdateWithInstallDir(ctx, state.InstallDir, state.TargetVersion, state.ExpectedSHA256)
		} else {
			updateErr = o.SelfUpdate(ctx, state.TargetVersion, state.ExpectedSHA256)
		}
		if updateErr != nil {
			if lockErr := o.Store.WithLock(func() error {
				cur, ok, loadErr := o.Store.Load()
				if loadErr != nil {
					return loadErr
				}
				if !ok || cur.ID != state.ID {
					return errUpdateSuperseded
				}
				cur.Phase = PhaseRollbackRetained
				cur.Error = updateErr.Error()
				state = cur
				return o.Store.Save(cur)
			}); errors.Is(lockErr, errUpdateSuperseded) {
				return state, errUpdateSuperseded
			}
			return state, fmt.Errorf("update failed; maintenance tunnel %s retained for recovery: %w", cfg.InterfaceName, updateErr)
		}
		if err := o.Store.WithLock(func() error {
			cur, ok, loadErr := o.Store.Load()
			if loadErr != nil {
				return loadErr
			}
			if !ok || cur.ID != state.ID {
				return errUpdateSuperseded
			}
			cur.Phase = PhaseAwaitingMainSSH
			cur.Error = ""
			state = cur
			return o.Store.Save(cur)
		}); err != nil {
			return state, err
		}
	}

	if state.Phase == PhaseAwaitingMainSSH {
		if state.MainSSHConfirmedAt == nil {
			confirmed, err := o.waitForSSHConfirmation(ctx, state.ID, SSHChannelMain, o.SSHWaitTimeout, o.SSHPollInterval)
			if err != nil {
				if errors.Is(err, errUpdateSuperseded) {
					return state, err
				}
				_ = o.Store.WithLock(func() error {
					cur, ok, loadErr := o.Store.Load()
					if loadErr != nil || !ok || cur.ID != state.ID {
						return nil
					}
					cur.Error = err.Error()
					state = cur
					return o.Store.Save(cur)
				})
				return state, fmt.Errorf("main-network SSH login not verified; maintenance tunnel %s retained (run confirm-ssh --channel main to resume): %w", cfg.InterfaceName, err)
			}
			state = confirmed
		}
		if err := o.Store.WithLock(func() error {
			cur, ok, loadErr := o.Store.Load()
			if loadErr != nil {
				return loadErr
			}
			if !ok || cur.ID != state.ID {
				return errUpdateSuperseded
			}
			if cur.MainSSHConfirmedAt == nil {
				return errors.New("main-network SSH confirmation missing before tunnel teardown")
			}
			if stopErr := o.Tunnels.Stop(ctx, cfg); stopErr != nil {
				cur.Error = stopErr.Error()
				_ = o.Store.Save(cur)
				return stopErr
			}
			cur.Phase = PhaseCompleted
			cur.Error = ""
			state = cur
			return o.Store.Save(cur)
		}); err != nil {
			return state, err
		}
	}

	return state, nil
}

// Recover restores the maintenance tunnel if a pending update was interrupted
// (for example, by an unexpected reboot) and still requires maintenance access.
func (o *Orchestrator) Recover(ctx context.Context) (PendingUpdate, bool, error) {
	if o.Store == nil || o.Tunnels == nil {
		return PendingUpdate{}, false, errors.New("maintenance orchestrator is not fully initialized")
	}
	var state PendingUpdate
	var ok bool
	err := o.Store.WithLock(func() error {
		var loadErr error
		state, ok, loadErr = o.Store.Load()
		if loadErr != nil || !ok {
			return loadErr
		}
		if !state.RetainsMaintenance() {
			return nil
		}
		cfg, cfgErr := LoadConfig(state.MaintenanceConfigPath)
		if cfgErr != nil {
			return cfgErr
		}
		if status, statusErr := o.Tunnels.Status(ctx, cfg); statusErr != nil || !status.Active {
			if startErr := o.Tunnels.Start(ctx, cfg); startErr != nil {
				return startErr
			}
		}
		return nil
	})
	return state, ok, err
}

var errUpdateSuperseded = errors.New("maintenance update was superseded or cleared")

func (o *Orchestrator) waitForSSHConfirmation(ctx context.Context, expectedID string, channel SSHChannel, timeout, interval time.Duration) (PendingUpdate, error) {
	if timeout <= 0 {
		timeout = o.SSHWaitTimeout
	}
	if timeout <= 0 {
		timeout = defaultSSHWaitTimeout
	}
	if interval <= 0 {
		interval = o.SSHPollInterval
	}
	if interval <= 0 {
		interval = defaultSSHPollInterval
	}
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		var state PendingUpdate
		var ok bool
		err := o.Store.WithLock(func() error {
			var loadErr error
			state, ok, loadErr = o.Store.Load()
			return loadErr
		})
		if err != nil {
			return PendingUpdate{}, err
		}
		if !ok || (expectedID != "" && state.ID != expectedID) {
			return PendingUpdate{}, errUpdateSuperseded
		}
		if channel == SSHChannelMaintenance && state.MaintenanceSSHConfirmedAt != nil {
			return state, nil
		}
		if channel == SSHChannelMain && state.MainSSHConfirmedAt != nil {
			return state, nil
		}
		select {
		case <-waitCtx.Done():
			return PendingUpdate{}, fmt.Errorf("timed out waiting for fresh %s SSH confirmation (`peerimeter-agent maintenance confirm-ssh --channel %s`)", channel, channel)
		case <-ticker.C:
		}
	}
}
