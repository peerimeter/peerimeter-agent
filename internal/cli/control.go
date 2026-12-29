package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"

	"github.com/peerimeter/peerimeter-agent/internal/hostfile"
	"github.com/peerimeter/peerimeter-agent/internal/local"
	"github.com/peerimeter/peerimeter-agent/internal/paths"
	"github.com/peerimeter/peerimeter-agent/internal/platform"
	"github.com/spf13/cobra"
)

func newControlCommand(app *application, name, short, operation string) *cobra.Command {
	var options paths.Options
	var networkID, hostsFilePath string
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
