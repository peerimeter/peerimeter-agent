package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/agent"
	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/local"
	"github.com/peerimeter/peerimeter-agent/internal/logging"
	"github.com/peerimeter/peerimeter-agent/internal/paths"
	"github.com/peerimeter/peerimeter-agent/internal/platform"
	"github.com/peerimeter/peerimeter-agent/internal/service"
	"github.com/spf13/cobra"
)

const defaultDaemonSyncInterval = 5 * time.Minute
const defaultDaemonHealthGrace = 30 * time.Second

type daemonOptions struct {
	path, override, operator, networkID string
	interval                            time.Duration
	healthGrace                         time.Duration
	debug                               bool
	manageHosts                         bool
	serviceMode                         bool
	hostsFilePath                       string
	paths                               paths.Options
}

func newDaemonCommand(app *application) *cobra.Command {
	var path, override, operator, networkID, hostsFilePath string
	var manageHosts, serviceMode bool
	var interval, healthGrace time.Duration
	var options paths.Options
	cmd := &cobra.Command{
		Use:   "daemon",
		Short: "Run configured networks and sync joined networks continuously",
		Long:  "Without --config, load every YAML network from config-dir and run each in its own local runtime. Refresh joined networks at startup and periodically, and watch config-dir for networks added or removed while the daemon is running. Sync failures are logged and retried at the next interval.",
		Args:  noArguments,
		RunE: app.handle(func(cmd *cobra.Command) error {
			return runDaemon(cmd, app, daemonOptions{path: path, override: override, operator: operator, networkID: networkID, interval: interval, healthGrace: healthGrace, debug: app.debug, manageHosts: manageHosts, serviceMode: serviceMode, hostsFilePath: hostsFilePath, paths: options})
		}),
	}
	cmd.Flags().StringVar(&path, "config", "", "Direct static YAML path (overrides installed config-dir/service.yaml)")
	cmd.Flags().StringVar(&networkID, "network", "", "Run only this configured network (defaults to all)")
	cmd.Flags().StringVar(&override, "interface", "", "Linux-only initial local interface name override")
	cmd.Flags().StringVar(&operator, "operator", "", "Authorized local username/UID or Windows account/SID")
	cmd.Flags().DurationVar(&interval, "sync-interval", defaultDaemonSyncInterval, "How often to sync the joined network after startup")
	cmd.Flags().DurationVar(&healthGrace, "health-grace", defaultDaemonHealthGrace, "Minimum unanswered traffic duration before marking a path degraded")
	cmd.Flags().BoolVar(&manageHosts, "manage-hosts", true, "Add and remove peer entries in the system hosts file")
	cmd.Flags().BoolVar(&serviceMode, "service-mode", false, "")
	cmd.Flags().Lookup("service-mode").Hidden = true
	cmd.Flags().StringVar(&hostsFilePath, "hosts-file", "", "Hosts file path (defaults to the OS hosts file; Nix-on-Droid uses /etc/custom_hosts)")
	directoryFlags(cmd, &options)
	return cmd
}

func runDaemon(cmd *cobra.Command, app *application, opts daemonOptions) error {
	if opts.interval <= 0 {
		return errors.New("--sync-interval must be greater than zero")
	}
	if opts.healthGrace <= 0 {
		return errors.New("--health-grace must be greater than zero")
	}
	opts.paths = useSudoUserConfigDir(opts.paths)
	layout, err := paths.Resolve(opts.paths)
	if err != nil {
		return err
	}
	var logOutput io.Writer = os.Stderr
	if opts.serviceMode || service.IsNativeServiceProcess() {
		logFile, err := logging.OpenDaemonLog()
		if err != nil {
			return err
		}
		defer logFile.Close()
		logOutput = independentLogWriter{logFile, os.Stderr}
	}
	restoreLogger, err := withDaemonLoggerLevel(app.jsonOutput, app.debug, logOutput)
	if err != nil {
		return err
	}
	defer restoreLogger()
	slog.Info("starting peerimeter agent", "command", cmd.Name(), "version", Version)
	disableHosts := !opts.manageHosts
	canRecover := platform.SupportsEndpointRecovery(app.backend)
	if opts.path != "" {
		if opts.networkID != "" {
			return errors.New("--network cannot be used with --config")
		}
		activeConfig, err := config.Load(opts.path)
		if err != nil {
			return err
		}
		profileOptions := opts.paths
		profileOptions.RuntimeDir = layout.RuntimeDir
		background := func(ctx context.Context, runner agent.RecoveryRuntime) {
			runner.SetHealthGrace(opts.healthGrace)
			manageHosts := opts.manageHosts
			runDaemonNetwork(daemonNetworkOptions{ctx: ctx, runner: runner, backend: app.backend, base: layout, paths: profileOptions, networkID: activeConfig.Network.ID, interval: opts.interval, canRecover: canRecover, debug: opts.debug, hostsFileManaged: &manageHosts})
		}
		return staticCommandWithBackground(staticCommandOptions{ctx: cmd.Context(), commandName: cmd.Name(), path: opts.path, override: opts.override, layout: layout, operator: opts.operator, out: app.out, backend: app.backend, disableHosts: disableHosts, hostsFilePath: opts.hostsFilePath, background: background})
	}
	preferSudoState := sudoUserConfigDirectorySelected(opts.paths.ConfigDir)
	configs, err := loadDaemonManagedConfigs(layout, opts.networkID)
	if err != nil {
		return err
	}
	return runManagedConfigs(managedConfigsRunOptions{ctx: cmd.Context(), commandName: cmd.Name(), networkID: opts.networkID, override: opts.override, operator: opts.operator, layout: layout, configs: configs, out: app.out, backend: app.backend, disableHosts: disableHosts, hostsFilePath: opts.hostsFilePath, agentUpdateSupported: service.IsNativeServiceProcess() && managedAgentUpdateCapability(true), background: func(ctx context.Context, item managedConfig, profile paths.Layout, runner agent.RecoveryRuntime) {
		runner.SetHealthGrace(opts.healthGrace)
		profileOptions := opts.paths
		profileOptions.RuntimeDir = profile.RuntimeDir
		manageHosts := opts.manageHosts
		runDaemonNetwork(daemonNetworkOptions{ctx: ctx, runner: runner, backend: app.backend, base: layout, paths: profileOptions, networkID: item.networkID, preferSudoState: preferSudoState, interval: opts.interval, canRecover: canRecover, debug: opts.debug, hostsFileManaged: &manageHosts, allowAgentUpdates: true, nativeService: service.IsNativeServiceProcess()})
	}})
}

func loadDaemonManagedConfigs(layout paths.Layout, networkID string) ([]managedConfig, error) {
	configs, _, failures, err := discoverDaemonConfigsForWatch(layout)
	if err != nil {
		return nil, err
	}
	for _, failure := range failures {
		slog.Warn("daemon skipped invalid network configuration", "error", failure)
	}
	if networkID == "" {
		return configs, nil
	}
	if !config.ValidIdentifier(networkID) {
		return nil, errors.New("--network is invalid")
	}
	selected, err := matchingConfig(configs, networkID)
	if err != nil {
		return nil, nil
	}
	return selected, nil
}

type activeDaemonSyncOptions struct {
	ctx             context.Context
	layout          paths.Layout
	paths           paths.Options
	networkID       string
	preferSudoState bool
	debug           bool
}

func syncActiveDaemonNetwork(input activeDaemonSyncOptions) error {
	ctx, layout, options, activeNetworkID, preferSudoState, debug := input.ctx, input.layout, input.paths, input.networkID, input.preferSudoState, input.debug
	sudoStateDir, _ := sudoUserManagedStateDir()
	options, joined, err := daemonSyncOptions(layout, options, activeNetworkID, sudoStateDir, preferSudoState)
	if err != nil {
		return err
	}
	if !joined {
		return local.Request(ctx, options.RuntimeDir, "reload", io.Discard)
	}
	var output, diagnostic bytes.Buffer
	if code := Execute(ctx, daemonSyncArgs(options, activeNetworkID, debug), &output, &diagnostic); code != 0 {
		if message := strings.TrimSpace(diagnostic.String()); message != "" {
			return fmt.Errorf("sync command failed: %s", message)
		}
		return errors.New("sync command failed")
	}
	return logDaemonSyncResult(output.String())
}

func daemonSyncOptions(layout paths.Layout, options paths.Options, networkID, sudoStateDir string, preferSudoState bool) (paths.Options, bool, error) {
	if options.StateDir != "" {
		networks, err := managedNetworkIDs(layout.StateDir)
		if err != nil {
			return options, false, err
		}
		return options, containsNetwork(networks, networkID), nil
	}
	if preferSudoState && sudoStateDir != "" {
		networks, err := managedNetworkIDs(sudoStateDir)
		if err != nil {
			return options, false, err
		}
		if containsNetwork(networks, networkID) {
			options.StateDir = sudoStateDir
			return options, true, nil
		}
		return options, false, nil
	}
	networks, err := managedNetworkIDs(layout.StateDir)
	if err != nil {
		return options, false, err
	}
	if containsNetwork(networks, networkID) {
		return options, true, nil
	}
	if sudoStateDir == "" {
		return options, false, nil
	}
	networks, err = managedNetworkIDs(sudoStateDir)
	if err != nil {
		return options, false, err
	}
	if !containsNetwork(networks, networkID) {
		return options, false, nil
	}
	options.StateDir = sudoStateDir
	return options, true, nil
}

func containsNetwork(networks []string, networkID string) bool {
	for _, id := range networks {
		if id == networkID {
			return true
		}
	}
	return false
}

func logDaemonSyncResult(output string) error {
	message := strings.TrimSpace(output)
	if message == "" {
		return errors.New("sync completed without a result summary")
	}
	slog.Info(message)
	return nil
}

func runPeriodicSync(ctx context.Context, interval time.Duration, syncOnce func(context.Context) error) {
	if ctx.Err() != nil {
		return
	}
	if err := syncOnce(ctx); err != nil && ctx.Err() == nil {
		slog.Warn("could not sync network configuration; check the error details and agent or service availability", "error", err)
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := syncOnce(ctx); err != nil && ctx.Err() == nil {
				slog.Warn("could not sync network configuration; check the error details and agent or service availability", "error", err)
			}
		}
	}
}

func daemonSyncArgs(options paths.Options, networkID string, debug bool) []string {
	args := []string{"sync"}
	if networkID != "" {
		args = append(args, "--network-id", networkID)
	}
	if options.ConfigDir != "" {
		args = append(args, "--config-dir", options.ConfigDir)
	}
	if options.StateDir != "" {
		args = append(args, "--state-dir", options.StateDir)
	}
	if options.RuntimeDir != "" {
		args = append(args, "--runtime-dir", options.RuntimeDir)
	}
	if debug {
		args = append(args, "--debug")
	}
	return args
}
