package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/installstate"
	"github.com/peerimeter/peerimeter-agent/internal/maintenance"
	"github.com/peerimeter/peerimeter-agent/internal/paths"
	"github.com/peerimeter/peerimeter-agent/internal/secret"
	"github.com/spf13/cobra"
)

type maintenanceCommonFlags struct {
	configPath string
	networkID  string
	stateDir   string
}

func addMaintenanceCommonFlags(cmd *cobra.Command, flags *maintenanceCommonFlags) {
	cmd.Flags().StringVar(&flags.configPath, "config", maintenance.DefaultConfigPath(), "Independent maintenance WireGuard configuration path")
	cmd.Flags().StringVar(&flags.networkID, "network-id", "", "Select a joined network's managed maintenance configuration")
	cmd.Flags().StringVar(&flags.stateDir, "state-dir", maintenance.DefaultStateDir(), "Agent persistent state directory")
}

func newMaintenanceCommand(app *application) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "maintenance",
		Short: "Manage independent maintenance tunnel and remote-safe self-updates",
		Long:  "Preconfigure, start, verify, and recover an independent OS-managed WireGuard maintenance tunnel so remote self-updates keep SSH access available while the main agent restarts.",
	}
	cmd.AddCommand(
		newMaintenancePreflightCommand(app),
		newMaintenanceStartCommand(app),
		newMaintenanceStopCommand(app),
		newMaintenanceReloadCommand(app),
		newMaintenanceStatusCommand(app),
		newMaintenanceConfirmSSHCommand(app),
		newMaintenanceUpdateCommand(app),
		newMaintenanceRunPendingCommand(app),
		newMaintenanceRunTunnelCommand(app),
		newMaintenanceRecoverCommand(app),
	)
	return cmd
}

func newMaintenanceRunTunnelCommand(app *application) *cobra.Command {
	var configPath string
	var serviceName string
	cmd := &cobra.Command{
		Use:    "run-tunnel",
		Short:  "Run the embedded maintenance tunnel helper",
		Hidden: true,
		Args:   noArguments,
		RunE: app.handle(func(cmd *cobra.Command) error {
			cfg, err := maintenance.LoadConfig(configPath)
			if err != nil {
				return err
			}
			if serviceName != "" && runtime.GOOS == "windows" && serviceName != maintenance.MaintenanceWindowsServiceName(cfg) {
				return errors.New("Windows maintenance service name does not match the selected config")
			}
			return maintenance.RunEmbeddedTunnel(cmd.Context(), cfg)
		}),
	}
	cmd.Flags().StringVar(&configPath, "config", "", "Protected maintenance tunnel config")
	cmd.Flags().StringVar(&serviceName, "service-name", "", "Windows service name")
	_ = cmd.MarkFlagRequired("config")
	return cmd
}

func newMaintenanceOrchestrator(app *application, stateDir string) *maintenance.Orchestrator {
	return &maintenance.Orchestrator{
		Store:   maintenance.NewStateStore(stateDir),
		Tunnels: maintenance.NewTunnelManager(),
		Updater: maintenance.NewDetachedUpdater(),
		SelfUpdateWithInstallDir: func(ctx context.Context, installDir, targetVersion, expectedSHA256 string) error {
			var resultBuf bytes.Buffer
			if err := selfUpdate(selfUpdateCommandOptions{
				ctx:            ctx,
				out:            &resultBuf,
				promptOut:      app.promptOut,
				in:             app.in,
				jsonOutput:     true,
				yes:            true,
				installDir:     installDir,
				targetVersion:  targetVersion,
				expectedDigest: expectedSHA256,
				colorMode:      app.color,
			}); err != nil {
				return err
			}
			var res selfUpdateResult
			if json.Unmarshal(resultBuf.Bytes(), &res) == nil {
				switch res.State {
				case "scheduled":
					if res.ResultFile != "" {
						return waitForWindowsSelfUpdateCompletion(ctx, res.ResultFile)
					}
				case "recovered", "recovery_scheduled":
					return fmt.Errorf("previous update was recovered (%s); requested update was not applied yet", res.State)
				}
			}
			return nil
		},
	}
}

func maintenanceGuardStores(stateDir, configPath string) []*maintenance.StateStore {
	stores := []*maintenance.StateStore{maintenance.NewStateStore(stateDir)}
	stateRoots := []string{stores[0].Dir}
	if sudoStateDir, ok := sudoUserManagedStateDir(); ok {
		stateRoots = append(stateRoots, sudoStateDir)
		stores = appendMaintenanceStateStore(stores, sudoStateDir)
	}
	for _, stateRoot := range stateRoots {
		managedDir := filepath.Join(stateRoot, "managed")
		if entries, err := os.ReadDir(managedDir); err == nil {
			for _, entry := range entries {
				if entry.IsDir() {
					stores = appendMaintenanceStateStore(stores, filepath.Join(managedDir, entry.Name()))
				}
			}
		}
	}
	if configPath != "" {
		stores = appendMaintenanceStateStore(stores, filepath.Dir(configPath))
	}
	return stores
}

func appendMaintenanceStateStore(stores []*maintenance.StateStore, dir string) []*maintenance.StateStore {
	store := maintenance.NewStateStore(dir)
	for _, existing := range stores {
		if existing.Dir == store.Dir {
			return stores
		}
	}
	return append(stores, store)
}

func maintenanceNetworkStateDir(cmd *cobra.Command, stateDir, networkID string) string {
	if cmd.Flags().Changed("state-dir") {
		return filepath.Join(stateDir, "managed", networkID)
	}
	layout, err := paths.Resolve(paths.Options{})
	if err != nil {
		return filepath.Join(stateDir, "managed", networkID)
	}
	sudoStateDir, _ := sudoUserManagedStateDir()
	layout, networkIDs, err := syncStateLayout(layout, false, sudoStateDir)
	if err == nil && containsNetwork(networkIDs, networkID) {
		return filepath.Join(layout.StateDir, "managed", networkID)
	}
	return filepath.Join(stateDir, "managed", networkID)
}

func maintenanceStateMatchesConfig(store *maintenance.StateStore, state maintenance.PendingUpdate, configPath string) bool {
	configPath, err := filepath.Abs(configPath)
	if err != nil {
		return false
	}
	configPath = filepath.Clean(configPath)
	if state.MaintenanceConfigPath != "" {
		savedPath, err := filepath.Abs(state.MaintenanceConfigPath)
		return err == nil && filepath.Clean(savedPath) == configPath
	}
	return store.Dir == filepath.Clean(filepath.Dir(configPath))
}

func maintenanceStateProtectsTunnel(store *maintenance.StateStore, state maintenance.PendingUpdate, configPath, interfaceName string) bool {
	return maintenanceStateMatchesConfig(store, state, configPath) ||
		(state.InterfaceName != "" && state.InterfaceName == interfaceName)
}

func resolveMaintenanceControlConfigPath(cmd *cobra.Command, flags maintenanceCommonFlags) (string, error) {
	if !cmd.Flags().Changed("config") && flags.networkID == "" {
		var savedPaths []string
		for _, store := range maintenanceGuardStores(flags.stateDir, "") {
			state, hasState, err := store.Load()
			if err != nil {
				return "", err
			}
			if hasState && state.MaintenanceConfigPath != "" {
				path := filepath.Clean(state.MaintenanceConfigPath)
				if !slices.Contains(savedPaths, path) {
					savedPaths = append(savedPaths, path)
				}
			}
		}
		if len(savedPaths) == 1 {
			return savedPaths[0], nil
		}
		if len(savedPaths) > 1 {
			return "", errors.New("multiple pending maintenance updates are available; pass --network-id to select one")
		}
	}
	return resolveMaintenanceConfigPath(cmd, flags)
}

func readWindowsUpdateCompletionResult(path string) (windowsUpdateResult, error) {
	if err := installstate.CheckPrivateFile(path); err != nil {
		return windowsUpdateResult{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return windowsUpdateResult{}, err
	}
	var result windowsUpdateResult
	if err := json.Unmarshal(data, &result); err != nil {
		return windowsUpdateResult{}, err
	}
	return result, nil
}

func waitForWindowsSelfUpdateCompletion(ctx context.Context, resultPath string) error {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	var lastErr error
	var errSince time.Time
	for {
		result, err := readWindowsUpdateCompletionResult(resultPath)
		if err == nil {
			lastErr = nil
			errSince = time.Time{}
			switch result.State {
			case "updated":
				return nil
			case "rolled_back":
				return &selfUpdateRolledBackError{cause: errors.New(result.Message)}
			case "failed":
				if result.Message != "" {
					return errors.New(result.Message)
				}
				return errors.New("Windows update helper failed")
			}
		} else {
			lastErr = err
			if errSince.IsZero() {
				errSince = time.Now()
			} else if time.Since(errSince) > 15*time.Second {
				return fmt.Errorf("read Windows update result %s: %w", resultPath, lastErr)
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func currentValidationOptions(selectedNetworkID string) (maintenance.ValidationOptions, string) {
	opts := maintenance.ValidationOptions{
		TargetOS:      runtime.GOOS,
		TermuxPackage: os.Getenv("TERMUX_APP__PACKAGE_NAME"),
	}
	var mainMeshIP string
	var selectedMainMeshIP string
	layout, err := paths.Resolve(paths.Options{})
	if err != nil {
		return opts, ""
	}
	var candidates []string
	if matches, globErr := filepath.Glob(filepath.Join(layout.ConfigDir, "*.yaml")); globErr == nil {
		candidates = append(candidates, matches...)
	}
	if matches, globErr := filepath.Glob(filepath.Join(layout.ConfigDir, "networks", "*.yaml")); globErr == nil {
		candidates = append(candidates, matches...)
	}
	for _, cfgPath := range candidates {
		cfg, loadErr := config.Load(cfgPath)
		if loadErr != nil {
			continue
		}
		if cfg.Network.CIDR != "" {
			if p, pErr := netip.ParsePrefix(cfg.Network.CIDR); pErr == nil {
				opts.MainAgentCIDRs = append(opts.MainAgentCIDRs, p)
			}
		}
		for _, addr := range cfg.Interface.Address {
			if p, pErr := netip.ParsePrefix(addr); pErr == nil {
				opts.MainAgentCIDRs = append(opts.MainAgentCIDRs, p)
				if mainMeshIP == "" {
					mainMeshIP = p.Addr().String()
				}
				if selectedNetworkID != "" && cfg.Network.ID == selectedNetworkID && selectedMainMeshIP == "" {
					selectedMainMeshIP = p.Addr().String()
				}
			}
		}
		if opts.MainAgentPublicKey == "" && cfg.Interface.PrivateKeyFile != "" {
			if privKey, keyErr := secret.Load(cfg.Interface.PrivateKeyFile); keyErr == nil {
				if pubKey, pubErr := secret.Public(privKey); pubErr == nil {
					opts.MainAgentPublicKey = base64.StdEncoding.EncodeToString(pubKey[:])
				}
			}
		}
	}
	if selectedNetworkID != "" {
		mainMeshIP = selectedMainMeshIP
	}
	return opts, mainMeshIP
}

func maintenanceConfigNetworkID(configPath string) string {
	networkDir := filepath.Dir(configPath)
	if filepath.Base(filepath.Dir(networkDir)) != "managed" {
		return ""
	}
	return filepath.Base(networkDir)
}

func newMaintenancePreflightCommand(app *application) *cobra.Command {
	var flags maintenanceCommonFlags
	cmd := &cobra.Command{
		Use:   "preflight",
		Short: "Validate independent maintenance tunnel configuration and OS support",
		Args:  noArguments,
		RunE: app.handle(func(cmd *cobra.Command) error {
			configPath, err := resolveMaintenanceConfigPath(cmd, flags)
			if err != nil {
				return err
			}
			cfg, err := maintenance.LoadConfig(configPath)
			if err != nil {
				return err
			}
			orch := newMaintenanceOrchestrator(app, flags.stateDir)
			valOpts, _ := currentValidationOptions(flags.networkID)
			if err := orch.Preflight(cfg, valOpts); err != nil {
				return err
			}
			return writeMaintenanceOutput(app.out, app.jsonOutput, map[string]any{
				"state":     "ok",
				"interface": cfg.InterfaceName,
				"address":   cfg.PrimaryIP(),
				"config":    cfg.Path,
			}, fmt.Sprintf("Maintenance preflight passed for %s (%s).\n", cfg.InterfaceName, cfg.PrimaryIP()))
		}),
	}
	addMaintenanceCommonFlags(cmd, &flags)
	return cmd
}

func newMaintenanceStartCommand(app *application) *cobra.Command {
	var flags maintenanceCommonFlags
	cmd := &cobra.Command{
		Use:   "start",
		Short: "Start the independent maintenance WireGuard tunnel",
		Args:  noArguments,
		RunE: app.handle(func(cmd *cobra.Command) error {
			configPath, err := resolveMaintenanceConfigPath(cmd, flags)
			if err != nil {
				return err
			}
			cfg, err := maintenance.LoadConfig(configPath)
			if err != nil {
				return err
			}
			orch := newMaintenanceOrchestrator(app, flags.stateDir)
			valOpts, _ := currentValidationOptions(flags.networkID)
			if err := orch.Preflight(cfg, valOpts); err != nil {
				return err
			}
			if err := orch.Tunnels.Start(cmd.Context(), cfg); err != nil {
				return err
			}
			return writeMaintenanceOutput(app.out, app.jsonOutput, map[string]any{
				"state":     "started",
				"interface": cfg.InterfaceName,
				"address":   cfg.PrimaryIP(),
			}, fmt.Sprintf("Started maintenance tunnel %s (%s).\n", cfg.InterfaceName, cfg.PrimaryIP()))
		}),
	}
	addMaintenanceCommonFlags(cmd, &flags)
	return cmd
}

func newMaintenanceStopCommand(app *application) *cobra.Command {
	var flags maintenanceCommonFlags
	var force bool
	cmd := &cobra.Command{
		Use:   "stop",
		Short: "Stop the independent maintenance WireGuard tunnel",
		Args:  noArguments,
		RunE: app.handle(func(cmd *cobra.Command) error {
			cfgPath, err := resolveMaintenanceControlConfigPath(cmd, flags)
			if err != nil {
				return err
			}
			cfg, err := maintenance.LoadConfig(cfgPath)
			if err != nil {
				return err
			}
			stores := maintenanceGuardStores(flags.stateDir, cfgPath)
			type loadedState struct {
				store *maintenance.StateStore
				state maintenance.PendingUpdate
			}
			var loaded []loadedState
			for _, store := range stores {
				state, hasState, loadErr := store.Load()
				if loadErr != nil {
					return loadErr
				}
				if !hasState {
					continue
				}
				loaded = append(loaded, loadedState{store: store, state: state})
				if maintenanceStateProtectsTunnel(store, state, cfgPath, cfg.InterfaceName) && state.RetainsMaintenance() && !force {
					return fmt.Errorf("pending maintenance update %s is in phase %s; complete main-network SSH verification or pass --force to stop explicitly", state.ID, state.Phase)
				}
			}
			tunnels := maintenance.NewTunnelManager()
			if err := tunnels.Stop(cmd.Context(), cfg); err != nil {
				return err
			}
			if force {
				for _, item := range loaded {
					if !maintenanceStateMatchesConfig(item.store, item.state, cfgPath) {
						continue
					}
					if clearErr := item.store.Clear(); clearErr != nil {
						return clearErr
					}
				}
			}
			return writeMaintenanceOutput(app.out, app.jsonOutput, map[string]any{
				"state":     "stopped",
				"interface": cfg.InterfaceName,
			}, fmt.Sprintf("Stopped maintenance tunnel %s.\n", cfg.InterfaceName))
		}),
	}
	addMaintenanceCommonFlags(cmd, &flags)
	cmd.Flags().BoolVar(&force, "force", false, "Explicitly stop maintenance access even when an update is retained or failed")
	return cmd
}

func newMaintenanceReloadCommand(app *application) *cobra.Command {
	var flags maintenanceCommonFlags
	var force bool
	cmd := &cobra.Command{
		Use:   "reload",
		Short: "Reload the independent maintenance WireGuard tunnel",
		Args:  noArguments,
		RunE: app.handle(func(cmd *cobra.Command) error {
			cfgPath, err := resolveMaintenanceControlConfigPath(cmd, flags)
			if err != nil {
				return err
			}
			cfg, err := maintenance.LoadConfig(cfgPath)
			if err != nil {
				return err
			}
			for _, store := range maintenanceGuardStores(flags.stateDir, cfgPath) {
				state, hasState, loadErr := store.Load()
				if loadErr != nil {
					return loadErr
				}
				if hasState && maintenanceStateProtectsTunnel(store, state, cfgPath, cfg.InterfaceName) && state.RetainsMaintenance() && !force {
					return fmt.Errorf("pending maintenance update %s is in phase %s; complete main-network SSH verification or pass --force to reload explicitly", state.ID, state.Phase)
				}
			}
			orch := newMaintenanceOrchestrator(app, flags.stateDir)
			valOpts, _ := currentValidationOptions(flags.networkID)
			if err := orch.Preflight(cfg, valOpts); err != nil {
				return err
			}
			if status, stErr := orch.Tunnels.Status(cmd.Context(), cfg); stErr == nil && status.Active {
				if err := orch.Tunnels.Stop(cmd.Context(), cfg); err != nil {
					return err
				}
			}
			if err := orch.Tunnels.Start(cmd.Context(), cfg); err != nil {
				return err
			}
			return writeMaintenanceOutput(app.out, app.jsonOutput, map[string]any{
				"state":     "reloaded",
				"interface": cfg.InterfaceName,
				"address":   cfg.PrimaryIP(),
			}, fmt.Sprintf("Reloaded maintenance tunnel %s (%s).\n", cfg.InterfaceName, cfg.PrimaryIP()))
		}),
	}
	addMaintenanceCommonFlags(cmd, &flags)
	cmd.Flags().BoolVar(&force, "force", false, "Explicitly reload maintenance access even when an update is retained or failed")
	return cmd
}

func newMaintenanceStatusCommand(app *application) *cobra.Command {
	var flags maintenanceCommonFlags
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show maintenance tunnel and pending remote-safe update status",
		Args:  noArguments,
		RunE: app.handle(func(cmd *cobra.Command) error {
			cfgPath, err := resolveMaintenanceControlConfigPath(cmd, flags)
			if err != nil {
				return err
			}
			var state maintenance.PendingUpdate
			hasState := false
			for _, store := range maintenanceGuardStores(flags.stateDir, cfgPath) {
				candidate, found, loadErr := store.Load()
				if loadErr != nil {
					return loadErr
				}
				if found && maintenanceStateMatchesConfig(store, candidate, cfgPath) {
					state, hasState = candidate, true
				}
			}
			cfg, cfgErr := maintenance.LoadConfig(cfgPath)
			if cfgErr != nil {
				return cfgErr
			}
			tunnelStatus, statusErr := maintenance.NewTunnelManager().Status(cmd.Context(), cfg)
			if statusErr != nil {
				return statusErr
			}
			payload := map[string]any{
				"tunnel": tunnelStatus,
			}
			if hasState {
				payload["pending_update"] = state
			}
			human := fmt.Sprintf("Maintenance tunnel %s: active=%v\n", tunnelStatus.Interface, tunnelStatus.Active)
			if hasState {
				human += fmt.Sprintf("Pending update %s: phase=%s\n", state.ID, state.Phase)
			}
			return writeMaintenanceOutput(app.out, app.jsonOutput, payload, human)
		}),
	}
	addMaintenanceCommonFlags(cmd, &flags)
	return cmd
}

func newMaintenanceConfirmSSHCommand(app *application) *cobra.Command {
	var stateDir, channel, networkID string
	var verifyEnv bool
	cmd := &cobra.Command{
		Use:   "confirm-ssh",
		Short: "Confirm a fresh authenticated SSH connection over maintenance or main network",
		Args:  noArguments,
		RunE: app.handle(func(cmd *cobra.Command) error {
			resolvedStateDir := stateDir
			if networkID != "" {
				resolvedStateDir = maintenanceNetworkStateDir(cmd, stateDir, networkID)
			}
			store := maintenance.NewStateStore(resolvedStateDir)
			state, err := maintenance.ConfirmSSH(store, maintenance.SSHChannel(strings.ToLower(strings.TrimSpace(channel))), os.Getenv("SSH_CONNECTION"), verifyEnv)
			if err != nil {
				return err
			}
			return writeMaintenanceOutput(app.out, app.jsonOutput, state, fmt.Sprintf("Confirmed %s SSH connection for update %s (phase=%s).\n", channel, state.ID, state.Phase))
		}),
	}
	cmd.Flags().StringVar(&stateDir, "state-dir", maintenance.DefaultStateDir(), "Agent persistent state directory")
	cmd.Flags().StringVar(&networkID, "network-id", "", "Joined network whose managed update state should be confirmed")
	cmd.Flags().StringVar(&channel, "channel", "", "SSH channel to confirm: maintenance or main")
	cmd.Flags().BoolVar(&verifyEnv, "verify-ssh-env", true, "Verify SSH_CONNECTION local IP matches the expected channel IP")
	_ = cmd.MarkFlagRequired("channel")
	return cmd
}

func newMaintenanceUpdateCommand(app *application) *cobra.Command {
	var flags maintenanceCommonFlags
	var targetVersion, expectedSHA256, mainMeshIP string
	var yes bool
	var waitTimeout time.Duration
	cmd := &cobra.Command{
		Use:   "update",
		Short: "Start a remote-safe agent update protected by the maintenance tunnel",
		Args:  noArguments,
		RunE: app.handle(func(cmd *cobra.Command) error {
			if !yes {
				return errors.New("remote-safe maintenance update requires --yes")
			}
			configPath, err := resolveMaintenanceConfigPath(cmd, flags)
			if err != nil {
				return err
			}
			cfg, err := maintenance.LoadConfig(configPath)
			if err != nil {
				return err
			}
			exe, err := os.Executable()
			if err != nil {
				return err
			}
			stateDir := flags.stateDir
			if !cmd.Flags().Changed("config") {
				stateDir = filepath.Dir(configPath)
			}
			orch := newMaintenanceOrchestrator(app, stateDir)
			selectedNetworkID := flags.networkID
			if selectedNetworkID == "" && !cmd.Flags().Changed("config") {
				selectedNetworkID = maintenanceConfigNetworkID(configPath)
			}
			valOpts, derivedMainIP := currentValidationOptions(selectedNetworkID)
			if strings.TrimSpace(mainMeshIP) == "" {
				mainMeshIP = derivedMainIP
			}
			if strings.TrimSpace(mainMeshIP) == "" {
				return errors.New("could not determine main-network mesh IP; pass --main-ip so post-update main-network SSH can be verified")
			}
			state, err := orch.StartUpdate(cmd.Context(), maintenance.StartOptions{
				Config:            cfg,
				ValidationOptions: valOpts,
				TargetVersion:     targetVersion,
				ExpectedSHA256:    expectedSHA256,
				InstallDir:        filepath.Dir(exe),
				MainMeshIP:        mainMeshIP,
				Executable:        exe,
				SSHConnectionEnv:  os.Getenv("SSH_CONNECTION"),
				SSHWaitTimeout:    waitTimeout,
			})
			if err != nil {
				return err
			}
			return writeMaintenanceOutput(app.out, app.jsonOutput, state, fmt.Sprintf("Launched OS-managed maintenance update %s (phase=%s).\n", state.ID, state.Phase))
		}),
	}
	addMaintenanceCommonFlags(cmd, &flags)
	cmd.Flags().StringVar(&targetVersion, "version", "", "Target stable release tag (default latest)")
	cmd.Flags().StringVar(&expectedSHA256, "sha256", "", "Expected SHA-256 artifact digest")
	cmd.Flags().StringVar(&mainMeshIP, "main-ip", "", "Expected main mesh IP for post-update SSH verification")
	cmd.Flags().BoolVar(&yes, "yes", false, "Confirm remote-safe maintenance update")
	cmd.Flags().DurationVar(&waitTimeout, "ssh-timeout", 10*time.Minute, "Maximum time to wait for fresh SSH confirmation")
	return cmd
}

func newMaintenanceRunPendingCommand(app *application) *cobra.Command {
	var stateDir string
	var waitTimeout time.Duration
	cmd := &cobra.Command{
		Use:    "run-pending",
		Short:  "Execute a pending maintenance-protected update under the OS-managed service",
		Hidden: true,
		Args:   noArguments,
		RunE: app.handle(func(cmd *cobra.Command) error {
			orch := newMaintenanceOrchestrator(app, stateDir)
			orch.SSHWaitTimeout = waitTimeout
			state, err := orch.RunPending(cmd.Context())
			if err != nil {
				return err
			}
			return writeMaintenanceOutput(app.out, app.jsonOutput, state, fmt.Sprintf("Maintenance update %s finished in phase %s.\n", state.ID, state.Phase))
		}),
	}
	cmd.Flags().StringVar(&stateDir, "state-dir", maintenance.DefaultStateDir(), "Agent persistent state directory")
	cmd.Flags().DurationVar(&waitTimeout, "ssh-timeout", 10*time.Minute, "Maximum time to wait for fresh main-network SSH confirmation")
	return cmd
}

func newMaintenanceRecoverCommand(app *application) *cobra.Command {
	var stateDir string
	var networkID string
	cmd := &cobra.Command{
		Use:   "recover",
		Short: "Restore maintenance tunnel access for an interrupted or retained update",
		Args:  noArguments,
		RunE: app.handle(func(cmd *cobra.Command) error {
			resolvedStateDir := stateDir
			if networkID != "" {
				resolvedStateDir = maintenanceNetworkStateDir(cmd, stateDir, networkID)
			}
			orch := newMaintenanceOrchestrator(app, resolvedStateDir)
			state, ok, err := orch.Recover(cmd.Context())
			if err != nil {
				return err
			}
			if !ok {
				return writeMaintenanceOutput(app.out, app.jsonOutput, map[string]any{"state": "none"}, "No pending maintenance update to recover.\n")
			}
			return writeMaintenanceOutput(app.out, app.jsonOutput, state, fmt.Sprintf("Recovered maintenance state %s (phase=%s, tunnel_retained=%v).\n", state.ID, state.Phase, state.RetainsMaintenance()))
		}),
	}
	cmd.Flags().StringVar(&stateDir, "state-dir", maintenance.DefaultStateDir(), "Agent persistent state directory")
	cmd.Flags().StringVar(&networkID, "network-id", "", "Joined network whose managed update state should be recovered")
	return cmd
}

func writeMaintenanceOutput(out io.Writer, jsonOutput bool, payload any, human string) error {
	if jsonOutput {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(payload)
	}
	_, err := io.WriteString(out, human)
	return err
}
