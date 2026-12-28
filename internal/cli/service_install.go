package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"

	"github.com/peerimeter/peerimeter-agent/internal/installstate"
	"github.com/peerimeter/peerimeter-agent/internal/keycheck"
	"github.com/peerimeter/peerimeter-agent/internal/paths"
	"github.com/peerimeter/peerimeter-agent/internal/secret"
	"github.com/peerimeter/peerimeter-agent/internal/service"
	"github.com/spf13/cobra"
)

func prepareDirectoryService(ctx context.Context, cfg *service.Config) error {
	if cfg.ConfigPath == "" {
		cfg.DirectoryMode = true
	}
	if cfg.Operator == "" {
		cfg.Operator = sudoServiceOperator()
	}
	installstate.TrustSudoUserForRun()
	secret.TrustSudoUser()
	if !cfg.DirectoryMode {
		return nil
	}
	layout, err := paths.Resolve(paths.Options{ConfigDir: cfg.ConfigDirectory, StateDir: cfg.StateDirectory, RuntimeDir: cfg.RuntimeDirectory})
	if err != nil {
		return err
	}
	if err := service.PrepareDirectory(layout.ConfigDir); err != nil {
		return err
	}
	if err := service.PrepareDirectory(layout.StateDir); err != nil {
		return err
	}
	managedDir := filepath.Join(layout.StateDir, "managed")
	if err := service.PrepareDirectory(managedDir); err != nil {
		return err
	}
	joinLock, err := acquireJoinLock(ctx, layout.StateDir)
	if err != nil {
		return err
	}
	defer joinLock.Close()
	configs, err := discoverManagedConfigsWithMissing(layout, true)
	if errors.Is(err, errNoManagedConfigurations) {
		configs, err = nil, nil
	}
	if err != nil {
		return err
	}
	if err := validateNetworkConflicts(configs, layout); err != nil {
		return err
	}
	for _, item := range configs {
		if _, err := keycheck.LoadAndVerifyInterfaceKey(item.config); err != nil {
			return err
		}
	}
	// Restore machine-only ACLs on existing joined files and managed state
	// (acquireJoinLock may have touched managed/) before Manage validates them.
	if err := service.SecureDirectoryFiles(*cfg); err != nil {
		return err
	}
	return nil
}

func prepareAndInstallDirectoryService(ctx context.Context, cfg service.Config) error {
	if err := prepareDirectoryService(ctx, &cfg); err != nil {
		return err
	}
	return service.Manage("install", cfg)
}

func newServiceInstallCommand(app *application) *cobra.Command {
	var cfg service.Config
	cmd := &cobra.Command{Use: "install", Short: "Install and register the native OS service", Args: noArguments, RunE: app.handleResponse(func(cmd *cobra.Command) error {
		if err := prepareDirectoryService(cmd.Context(), &cfg); err != nil {
			return err
		}
		return serviceAction(app, "install", cfg)
	})}
	cmd.Flags().StringVar(&cfg.ConfigPath, "config", "", "Absolute source YAML path (when omitted, load all networks from config-dir)")
	cmd.Flags().StringVar(&cfg.Operator, "operator", "", "Authorized local user (defaults to SUDO_USER when run via sudo)")
	cmd.Flags().StringArrayVar(&cfg.Environment, "env", nil, "Service environment variable in KEY=VALUE form (can be repeated)")
	serviceDirectories(cmd, &cfg)
	return cmd
}

func sudoServiceOperator() string {
	if runtime.GOOS == "windows" || os.Geteuid() != 0 {
		return ""
	}
	return os.Getenv("SUDO_USER")
}
