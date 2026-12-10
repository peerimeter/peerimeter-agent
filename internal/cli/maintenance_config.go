package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
	"github.com/peerimeter/peerimeter-agent/internal/maintenance"
	"github.com/peerimeter/peerimeter-agent/internal/paths"
	"github.com/spf13/cobra"
)

func resolveMaintenanceConfigPath(cmd *cobra.Command, flags maintenanceCommonFlags) (string, error) {
	if cmd.Flags().Changed("config") {
		return flags.configPath, nil
	}
	stateDirExplicit := cmd.Flags().Changed("state-dir")
	stateDir := ""
	standaloneConfigPath := flags.configPath
	if stateDirExplicit {
		stateDir = flags.stateDir
		standaloneConfigPath = filepath.Join(stateDir, maintenance.DefaultConfigFileName)
	}
	if flags.networkID == "" {
		info, err := os.Stat(standaloneConfigPath)
		if err == nil {
			if !info.Mode().IsRegular() {
				return "", diagnostic.WithResource(errors.New("maintenance config is not a regular file"), standaloneConfigPath, "operation=inspect; reason=not_regular_file")
			}
			return standaloneConfigPath, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", diagnostic.WithResource(errors.New("cannot inspect maintenance config"), standaloneConfigPath, "operation=inspect; reason="+err.Error())
		}
	}

	layout, err := paths.Resolve(paths.Options{StateDir: stateDir})
	if err != nil {
		return "", err
	}
	sudoStateDir, _ := sudoUserManagedStateDir()
	layout, networkIDs, err := syncStateLayout(layout, stateDirExplicit, sudoStateDir)
	if err != nil {
		return "", err
	}
	return resolveManagedMaintenanceConfigPath(filepath.Join(layout.StateDir, maintenance.DefaultConfigFileName), layout.StateDir, networkIDs, flags.networkID)
}

func resolveManagedMaintenanceConfigPath(defaultPath, stateDir string, networkIDs []string, selectedNetworkID string) (string, error) {
	selectedIDs, err := selectManagedNetworkIDs(networkIDs, selectedNetworkID)
	if err != nil {
		return "", err
	}
	configPaths, err := managedMaintenanceConfigPaths(stateDir, selectedIDs)
	if err != nil {
		return "", err
	}
	if len(configPaths) == 1 {
		return configPaths[0], nil
	}
	if len(configPaths) > 1 {
		var networkNames []string
		for _, path := range configPaths {
			networkNames = append(networkNames, filepath.Base(filepath.Dir(path)))
		}
		return "", fmt.Errorf("multiple managed maintenance configs are available; pass --network-id with one of: %s", strings.Join(networkNames, ", "))
	}
	if selectedNetworkID != "" {
		return "", fmt.Errorf("maintenance config for network %q is missing; configure a maintenance peer for this node in the Service, then run `pma sync`", selectedNetworkID)
	}
	return "", diagnostic.WithResource(errors.New("maintenance config was not found; configure a maintenance peer for this node in the Service and run `pma sync`, or provide a WireGuard config with --config"), defaultPath, "operation=resolve; reason=config_missing")
}

func managedMaintenanceConfigPaths(stateDir string, networkIDs []string) ([]string, error) {
	var configPaths []string
	for _, networkID := range networkIDs {
		path := managedMaintenanceConfigPath(stateDir, networkID)
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, diagnostic.WithResource(errors.New("cannot inspect managed maintenance config"), path, "operation=inspect; reason="+err.Error())
		}
		if !info.Mode().IsRegular() {
			return nil, diagnostic.WithResource(errors.New("managed maintenance config is not a regular file"), path, "operation=inspect; reason=not_regular_file")
		}
		configPaths = append(configPaths, path)
	}
	return configPaths, nil
}

func managedMaintenanceConfigPath(stateDir, networkID string) string {
	return filepath.Join(stateDir, "managed", networkID, maintenance.DefaultConfigFileName)
}
