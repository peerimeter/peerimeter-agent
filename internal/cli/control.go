package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
	"github.com/peerimeter/peerimeter-agent/internal/hostfile"
	"github.com/peerimeter/peerimeter-agent/internal/local"
	"github.com/peerimeter/peerimeter-agent/internal/paths"
	"github.com/peerimeter/peerimeter-agent/internal/platform"
	"github.com/spf13/cobra"
)

func newControlCommand(app *application, name, short, operation string) *cobra.Command {
	var options paths.Options
	var networkID, hostsFilePath string
	if operation == "stop" && runtime.GOOS == "windows" {
		short += "; also closes unused Peerimeter adapters when their state lock and tunnel address match"
	}
	cmd := &cobra.Command{Use: name, Short: short, Args: noArguments, RunE: app.handleResponse(func(cmd *cobra.Command) error {
		if platform.IsAndroidVPN(app.backend) && operation == "stop" {
			snapshot, snapshotErr := app.backend.Inspect(cmd.Context())
			if networkID == "" && snapshotErr == nil {
				networkID = snapshot.NetworkID
			}
			layout, err := paths.Resolve(options)
			if err != nil {
				return err
			}
			// Cancel foreground workers first. Android's synchronous STOP below is
			// the final barrier; workers cannot issue a new START.
			if _, err := requestAllNetworks(cmd.Context(), layout, networkID, operation, io.Discard); err != nil {
				if !allErrorsMatch(err, local.ErrNotReachable, errRuntimeUnavailable) {
					return err
				}
			}
			controller, ok := app.backend.(interface {
				Stop(context.Context, string) error
			})
			if !ok {
				return errors.New("Android VPN stop is unavailable")
			}
			if err := controller.Stop(cmd.Context(), networkID); err != nil {
				return err
			}
			if err := removeHostsAfterStop(hostsFilePath, networkID); err != nil {
				return err
			}
			return json.NewEncoder(app.out).Encode(map[string]string{"state": "stopped"})
		}
		layout, err := paths.Resolve(options)
		if err != nil {
			return err
		}
		succeeded, err := requestAllNetworks(cmd.Context(), layout, networkID, operation, app.out)
		if operation == "stop" && runtime.GOOS == "windows" {
			stopped, cleanupComplete, cleanupErr := stopUnusedWindowsAdapters(cmd.Context(), layout, networkID)
			if cleanupErr != nil {
				if errors.Is(cleanupErr, context.Canceled) || errors.Is(cleanupErr, context.DeadlineExceeded) {
					return errors.Join(err, cleanupErr)
				}
				return errors.Join(err, cleanupErr)
			}
			if cleanupComplete && stopped > 0 && allErrorsMatch(err, local.ErrNotReachable, errRuntimeUnavailable) {
				if hostsFilePath != "" {
					if cleanupErr := removeHostsAfterStop(hostsFilePath, networkID); cleanupErr != nil {
						return cleanupErr
					}
				}
				return json.NewEncoder(app.out).Encode(map[string]any{"state": "stopped", "adapter_count": stopped})
			}
		}
		if succeeded == 0 {
			err = explainMissingAgentConfig(layout, networkID, err)
		}
		if err != nil {
			return err
		}
		if operation == "stop" && hostsFilePath != "" {
			if networkID != "" {
				return hostfile.RemoveNetworkAt(hostsFilePath, networkID)
			}
			return hostfile.RemoveAllAt(hostsFilePath)
		}
		return nil
	})}
	directoryFlags(cmd, &options)
	cmd.Flags().StringVar(&networkID, "network", "", "Configured network ID (defaults to all networks)")
	cmd.Flags().StringVar(&hostsFilePath, "hosts-file", "", "Hosts file path (defaults to the OS hosts file; Nix-on-Droid uses /etc/custom_hosts)")
	return cmd
}

type windowsStopTarget struct {
	networkID string
	stateDirs []string
	addresses []string
}

func windowsStopTargets(ctx context.Context, layout paths.Layout, requestedID string) ([]windowsStopTarget, error) {
	targets := make(map[string]windowsStopTarget)
	add := func(id string, addresses []string) {
		if !config.ValidIdentifier(id) || requestedID != "" && id != requestedID {
			return
		}
		if existing, exists := targets[id]; exists {
			if len(existing.addresses) == 0 && len(addresses) > 0 {
				existing.addresses = append([]string(nil), addresses...)
				targets[id] = existing
			}
			return
		}
		profileStateDir := networkLayout(layout, id).StateDir
		stateDirs := []string{layout.StateDir}
		if profileStateDir != layout.StateDir {
			stateDirs = append(stateDirs, profileStateDir)
		}
		targets[id] = windowsStopTarget{networkID: id, stateDirs: stateDirs, addresses: append([]string(nil), addresses...)}
	}
	if configs, err := discoverWindowsStopConfigs(layout, requestedID); err != nil {
		return nil, err
	} else {
		for _, item := range configs {
			add(item.networkID, item.config.Interface.Address)
		}
	}
	if ids, err := managedNetworkIDs(layout.StateDir); err != nil {
		return nil, err
	} else {
		for _, id := range ids {
			add(id, nil)
		}
	}
	runtimes, runtimeErr := networkRuntimeLayouts(ctx, layout, "")
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if runtimeErr == nil {
		for _, item := range runtimes {
			if item.networkID != "" {
				add(item.networkID, nil)
			}
		}
	}
	if requestedID != "" {
		add(requestedID, nil)
	}
	result := make([]windowsStopTarget, 0, len(targets))
	for _, target := range targets {
		result = append(result, target)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].networkID < result[j].networkID })
	return result, nil
}

func discoverWindowsStopConfigs(layout paths.Layout, requestedID string) ([]managedConfig, error) {
	entries, err := os.ReadDir(layout.ConfigDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, diagnostic.WithResource(errors.New("cannot read network configuration directory during Windows adapter cleanup"), layout.ConfigDir, "operation=read;reason="+err.Error())
	}
	managedIDs, err := managedNetworkIDs(layout.StateDir)
	if err != nil {
		return nil, err
	}
	managed := make(map[string]bool, len(managedIDs))
	for _, id := range managedIDs {
		managed[id] = true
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
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".yaml" {
			continue
		}
		if requestedID != "" && entry.Name() != "service.yaml" && entry.Name() != requestedID+".yaml" {
			continue
		}
		item, _, err := loadManagedConfigEntry(layout.ConfigDir, entry)
		if err != nil {
			continue
		}
		if requestedID != "" && item.Network.ID != requestedID {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		profileScoped := entry.Name() != "service.yaml" || managed[item.Network.ID]
		configs = append(configs, managedConfig{networkID: item.Network.ID, config: item, profileScoped: profileScoped, modTime: info.ModTime()})
	}
	return configs, nil
}

func stopUnusedWindowsAdapters(ctx context.Context, layout paths.Layout, requestedID string) (int, bool, error) {
	targets, err := windowsStopTargets(ctx, layout, requestedID)
	if err != nil {
		return 0, false, err
	}
	stopped := 0
	complete := true
	var failures []error
	type stateLockResult struct {
		guard *local.Guard
		busy  bool
		err   error
	}
	stateLocks := make(map[string]stateLockResult)
	for _, target := range targets {
		if err := ctx.Err(); err != nil {
			failures = append(failures, err)
			complete = false
			break
		}
		var guards []*local.Guard
		locked := true
		for _, stateDir := range target.stateDirs {
			result, exists := stateLocks[stateDir]
			if !exists {
				guard, err := local.TryAcquireExisting(stateDir)
				result = stateLockResult{guard: guard, busy: errors.Is(err, local.ErrBusy)}
				if err != nil && !result.busy {
					result.err = err
				}
				stateLocks[stateDir] = result
				if guard != nil {
					defer guard.Close()
				}
			}
			if result.busy {
				locked = false
				break
			}
			if result.err != nil {
				complete = false
				failures = append(failures, result.err)
				locked = false
				break
			}
			if result.guard != nil {
				guards = append(guards, result.guard)
			}
		}
		if !locked {
			for _, guard := range guards {
				_ = guard.Close()
			}
			complete = false
			continue
		}
		found, checked, err := platform.StopUnusedWindowsAdapter(ctx, target.networkID, target.addresses)
		if err != nil {
			complete = false
			failures = append(failures, err)
			continue
		}
		if !checked {
			complete = false
		}
		if found {
			stopped++
		}
	}
	return stopped, complete, errors.Join(failures...)
}

func removeHostsAfterStop(path, networkID string) error {
	if networkID == "" {
		return hostfile.RemoveAllAt(path)
	}
	return hostfile.RemoveNetworkAt(path, networkID)
}

func allErrorsMatch(err error, tolerated ...error) bool {
	if err == nil {
		return false
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		children := joined.Unwrap()
		if len(children) == 0 {
			return false
		}
		for _, child := range children {
			if !allErrorsMatch(child, tolerated...) {
				return false
			}
		}
		return true
	}
	if wrapped, ok := err.(interface{ Unwrap() error }); ok {
		return allErrorsMatch(wrapped.Unwrap(), tolerated...)
	}
	for _, target := range tolerated {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}
