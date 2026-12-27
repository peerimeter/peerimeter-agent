package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"

	"github.com/peerimeter/peerimeter-agent/internal/installstate"
	"github.com/peerimeter/peerimeter-agent/internal/keycheck"
	"github.com/peerimeter/peerimeter-agent/internal/local"
	"github.com/peerimeter/peerimeter-agent/internal/paths"
	"github.com/peerimeter/peerimeter-agent/internal/secret"
	"github.com/peerimeter/peerimeter-agent/internal/service"
	"github.com/spf13/cobra"
)

func prepareAndInstallDirectoryService(ctx context.Context, cfg service.Config) error {
	if cfg.ConfigPath == "" && runtime.GOOS != "windows" {
		cfg.DirectoryMode = true
	}
	if cfg.Operator == "" {
		cfg.Operator = sudoServiceOperator()
	}
	installstate.TrustSudoUserForRun()
	secret.TrustSudoUser()
	if cfg.DirectoryMode {
		layout, err := paths.Resolve(paths.Options{ConfigDir: cfg.ConfigDirectory, StateDir: cfg.StateDirectory, RuntimeDir: cfg.RuntimeDirectory})
		if err != nil {
			return err
		}
		if err := local.PrepareDirectory(layout.ConfigDir); err != nil {
			return err
		}
		managedDir := filepath.Join(layout.StateDir, "managed")
		if err := local.PrepareDirectory(managedDir); err != nil {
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
	}
	return service.Manage("install", cfg)
}

func newServiceInstallCommand(app *application) *cobra.Command {
	var cfg service.Config
	cmd := &cobra.Command{Use: "install", Short: "Install and register the native OS service", Args: noArguments, RunE: app.handleResponse(func(cmd *cobra.Command) error {
		if cfg.ConfigPath == "" && runtime.GOOS != "windows" {
			cfg.DirectoryMode = true
		}
		if cfg.Operator == "" {
			cfg.Operator = sudoServiceOperator()
		}
		installstate.TrustSudoUserForRun()
		secret.TrustSudoUser()
		if cfg.DirectoryMode {
			layout, err := paths.Resolve(paths.Options{ConfigDir: cfg.ConfigDirectory, StateDir: cfg.StateDirectory, RuntimeDir: cfg.RuntimeDirectory})
			if err != nil {
				return err
			}
			if err := local.PrepareDirectory(layout.ConfigDir); err != nil {
				return err
			}
			managedDir := filepath.Join(layout.StateDir, "managed")
			if err := local.PrepareDirectory(managedDir); err != nil {
				return err
			}
			joinLock, err := acquireJoinLock(cmd.Context(), layout.StateDir)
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
		}
		return serviceAction(app, "install", cfg)
	})}
	cmd.Flags().StringVar(&cfg.ConfigPath, "config", "", "Absolute source YAML path (when omitted on Linux/macOS, load config-dir)")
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
