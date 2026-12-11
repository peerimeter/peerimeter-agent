package cli

import (
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/logging"
	"github.com/peerimeter/peerimeter-agent/internal/paths"
	"github.com/spf13/cobra"
)

func withJSONStderrLogger(enabled bool) (func(), error) {
	if !enabled {
		return func() {}, nil
	}
	settings, err := config.LoadEnvironment()
	if err != nil {
		return nil, err
	}
	handler, err := logging.NewHandlerWithLevel("json", settings.LogLevel, os.Stderr)
	if err != nil {
		return nil, err
	}
	previous := slog.Default()
	slog.SetDefault(slog.New(handler))
	return func() { slog.SetDefault(previous) }, nil
}

func withDaemonLogger(jsonOutput bool, out io.Writer) (func(), error) {
	return withDaemonLoggerLevel(jsonOutput, false, out)
}

func withDaemonLoggerLevel(jsonOutput, debug bool, out io.Writer) (func(), error) {
	settings, err := config.LoadEnvironment()
	if err != nil {
		return nil, err
	}
	format := settings.LogFormat
	if jsonOutput {
		format = "json"
	}
	level := settings.LogLevel
	if debug {
		level = "debug"
	}
	handler, err := logging.NewDaemonHandlerWithLevel(format, level, out)
	if err != nil {
		return nil, err
	}
	previous := slog.Default()
	slog.SetDefault(slog.New(handler))
	return func() { slog.SetDefault(previous) }, nil
}

type independentLogWriter []io.Writer

func (writers independentLogWriter) Write(data []byte) (int, error) {
	written := 0
	var writeError error
	for _, writer := range writers {
		n, err := writer.Write(data)
		if n > written {
			written = n
		}
		if err == nil && n != len(data) {
			err = io.ErrShortWrite
		}
		writeError = errors.Join(writeError, err)
	}
	return written, writeError
}

func newRunCommand(app *application) *cobra.Command {
	var path, override, operator, networkID, hostsFilePath string
	var manageHosts bool
	var options paths.Options
	cmd := &cobra.Command{Use: "run", Short: "Run configured WireGuard networks in the foreground", Args: noArguments, RunE: app.handle(func(cmd *cobra.Command) error {
		return runForeground(cmd, app, daemonOptions{path: path, override: override, operator: operator, networkID: networkID, manageHosts: manageHosts, hostsFilePath: hostsFilePath, paths: options})
	})}
	cmd.Flags().StringVar(&path, "config", "", "Direct static YAML path (runs only this network)")
	cmd.Flags().StringVar(&networkID, "network", "", "Run only this configured network (defaults to all)")
	cmd.Flags().StringVar(&override, "interface", "", "Linux-only initial local interface name override")
	cmd.Flags().StringVar(&operator, "operator", "", "Authorized local username/UID or Windows account/SID")
	cmd.Flags().BoolVar(&manageHosts, "manage-hosts", true, "Add and remove peer entries in the system hosts file")
	cmd.Flags().StringVar(&hostsFilePath, "hosts-file", "", "Hosts file path (defaults to the OS hosts file; Nix-on-Droid uses /etc/custom_hosts)")
	directoryFlags(cmd, &options)
	return cmd
}

func runForeground(cmd *cobra.Command, app *application, opts daemonOptions) error {
	restoreLogger, err := withDaemonLoggerLevel(app.jsonOutput, app.debug, os.Stderr)
	if err != nil {
		return err
	}
	defer restoreLogger()
	slog.Info("starting peerimeter agent", "command", cmd.Name(), "version", Version)

	opts.paths = useSudoUserConfigDir(opts.paths)
	layout, err := paths.Resolve(opts.paths)
	if err != nil {
		return err
	}
	disableHosts := !opts.manageHosts
	if opts.path != "" {
		if opts.networkID != "" {
			return errors.New("--network cannot be used with --config")
		}
		return staticCommandWithBackground(staticCommandOptions{ctx: cmd.Context(), commandName: cmd.Name(), path: opts.path, override: opts.override, layout: layout, operator: opts.operator, out: app.out, backend: app.backend, disableHosts: disableHosts, hostsFilePath: opts.hostsFilePath})
	}
	configs, err := loadSelectedManagedConfigs(layout, opts.networkID)
	if err != nil {
		return err
	}
	return runManagedConfigs(managedConfigsRunOptions{ctx: cmd.Context(), commandName: cmd.Name(), override: opts.override, operator: opts.operator, layout: layout, configs: configs, out: app.out, backend: app.backend, disableHosts: disableHosts, hostsFilePath: opts.hostsFilePath})
}

func useSudoUserConfigDir(options paths.Options) paths.Options {
	if options.ConfigDir != "" || runtime.GOOS == "windows" || os.Geteuid() != 0 || os.Getenv("SUDO_USER") == "" {
		return options
	}
	if configDir, ok := sudoUserConfigDir(os.Getenv("SUDO_HOME")); ok {
		options.ConfigDir = configDir
	}
	return options
}

func sudoUserConfigDirectorySelected(configDir string) bool {
	if runtime.GOOS == "windows" || os.Geteuid() != 0 || os.Getenv("SUDO_USER") == "" {
		return false
	}
	sudoConfigDir, ok := sudoUserConfigDir(os.Getenv("SUDO_HOME"))
	return ok && configDir == sudoConfigDir
}

func sudoUserConfigDir(home string) (string, bool) {
	if !filepath.IsAbs(home) {
		return "", false
	}
	configDir := filepath.Join(home, ".config", "peerimeter-agent")
	info, err := os.Stat(configDir)
	return configDir, err == nil && info.IsDir()
}
