package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
	"github.com/peerimeter/peerimeter-agent/internal/installstate"
	"github.com/peerimeter/peerimeter-agent/internal/local"
	"github.com/peerimeter/peerimeter-agent/internal/paths"
	"github.com/peerimeter/peerimeter-agent/internal/revocation"
	"github.com/peerimeter/peerimeter-agent/internal/secret"
	"github.com/spf13/cobra"
)

const leaveStopTimeout = 15 * time.Second

func newLeaveCommand(app *application) *cobra.Command {
	var dirs paths.Options
	var nodeID, apiURL string
	var allowInsecureHTTP bool
	cmd := &cobra.Command{
		Use:   "leave <network-id>",
		Short: "Stop and remove this agent's local enrollment for a network",
		Long:  "Stop the selected network, unregister this node from the service, and remove its local configuration, private key, and enrollment credentials.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return app.handleResponse(func(cmd *cobra.Command) error {
				return runLeave(cmd.Context(), args[0], nodeID, apiURL, allowInsecureHTTP, dirs, app.out, app.debug)
			})(cmd, args)
		},
	}
	cmd.Flags().StringVar(&nodeID, "node-id", "", "Node ID (required when legacy enrollment metadata is missing)")
	cmd.Flags().StringVar(&apiURL, "api-url", "", "Service API URL (required when legacy enrollment metadata is missing)")
	cmd.Flags().BoolVar(&allowInsecureHTTP, "allow-insecure-http", false, "Allow an HTTP API URL for trusted local development services")
	directoryFlags(cmd, &dirs)
	return cmd
}

func runLeave(ctx context.Context, networkID, nodeIDOverride, apiURL string, allowInsecureHTTP bool, dirs paths.Options, out io.Writer, debug bool) error {
	installstate.TrustSudoUserForRun()
	secret.TrustSudoUser()
	if !config.ValidIdentifier(networkID) {
		return errors.New("network ID is invalid")
	}
	layout, err := paths.Resolve(dirs)
	if err != nil {
		return err
	}
	if err := installstate.CheckDirectory(layout.ConfigDir); err != nil {
		return err
	}
	managedDir := filepath.Join(layout.StateDir, "managed")
	lock, err := acquireJoinLock(ctx, layout.StateDir)
	if err != nil {
		return fmt.Errorf("serialize network leave: %w", err)
	}
	defer lock.Close()
	metadataPath := filepath.Join(managedDir, networkID+".yaml")
	var metadata managedNetworkMetadata
	var nodeID string
	if _, statErr := os.Lstat(metadataPath); os.IsNotExist(statErr) {
		if err := validateLegacyEnrollment(layout.ConfigDir, managedDir, networkID); err != nil {
			return err
		}
		if !config.ValidIdentifier(nodeIDOverride) || strings.TrimSpace(apiURL) == "" {
			return errors.New("legacy enrollment requires --node-id and --api-url to unregister it remotely")
		}
		nodeID = nodeIDOverride
	} else if statErr != nil {
		return fmt.Errorf("cannot inspect managed enrollment metadata: %w", statErr)
	} else {
		metadata, err = readManagedNetworkMetadata(layout.StateDir, networkID)
		if err != nil {
			return err
		}
		if metadata.NetworkID != networkID {
			return errors.New("managed network metadata does not match the requested network")
		}
		nodeID = metadata.NodeID
		if !config.ValidIdentifier(nodeID) {
			return errors.New("managed network metadata contains an invalid node ID")
		}
		if nodeIDOverride != "" && nodeIDOverride != nodeID {
			return errors.New("--node-id does not match the saved enrollment")
		}
	}
	if err := installstate.CheckDirectory(managedDir); err != nil {
		return err
	}
	if err := validateLeaveConfiguration(layout.ConfigDir, networkID); err != nil {
		return err
	}
	if err := rejectMatchingServiceSnapshot(layout.ConfigDir, networkID); err != nil {
		return err
	}
	stateLayout := networkLayout(layout, networkID)
	removalPaths := []string{
		filepath.Join(layout.ConfigDir, networkID+".yaml"),
		filepath.Join(layout.ConfigDir, networkID+".key"),
		filepath.Join(managedDir, networkID+".token"),
		filepath.Join(managedDir, networkID+".yaml"),
		filepath.Join(managedDir, networkID+".revoke"),
	}
	if stateLayout.StateDir != layout.StateDir {
		removalPaths = append(removalPaths, filepath.Join(stateLayout.StateDir, "network.yaml"))
	}
	if err := rejectSharedNetworkKey(layout.ConfigDir, networkID); err != nil {
		return err
	}
	for _, path := range removalPaths {
		if err := validateManagedFileForRemoval(path); err != nil {
			return err
		}
	}
	var unregisterRemote func(context.Context) error
	if !metadata.Unregistered {
		unregisterKey, err := revocation.LoadPrivateKey(filepath.Join(managedDir, networkID+".revoke"))
		if err != nil {
			return errors.New("self-unregistration key is unavailable; remove this node from the service and rejoin before leaving")
		}
		client, err := managedServiceClient(serviceConfigOptions{networkID: networkID, apiURL: apiURL, allowInsecureHTTP: allowInsecureHTTP, debug: debug}, layout)
		if err != nil {
			return err
		}
		unregisterRemote = func(ctx context.Context) error {
			return client.UnregisterNode(ctx, networkID, nodeID, unregisterKey)
		}
	}
	stateLayout, stateGuard, err := stopManagedNetwork(ctx, layout, networkID)
	if err != nil {
		return err
	}
	if stateGuard != nil {
		defer stateGuard.Close()
	}
	if unregisterRemote != nil {
		if err := unregisterRemote(ctx); err != nil {
			return err
		}
		if err := revocation.RotatePrivateKey(filepath.Join(managedDir, networkID+".revoke")); err != nil {
			return fmt.Errorf("remote node was unregistered but the local retry key could not be rotated: %w", err)
		}
		metadata.Version = 1
		metadata.APIURL = apiURL
		metadata.NetworkID = networkID
		metadata.NodeID = nodeID
		metadata.AllowInsecureHTTP = allowInsecureHTTP || metadata.AllowInsecureHTTP
		metadata.Unregistered = true
		if err := saveManagedNetworkMetadata(layout.StateDir, metadata); err != nil {
			return fmt.Errorf("remote node was unregistered but local cleanup state could not be saved: %w", err)
		}
	}
	for _, path := range []string{
		filepath.Join(layout.ConfigDir, networkID+".yaml"),
		filepath.Join(layout.ConfigDir, networkID+".key"),
		filepath.Join(managedDir, networkID+".token"),
		filepath.Join(managedDir, networkID+".revoke"),
	} {
		if err := removeManagedFile(path); err != nil {
			return err
		}
	}
	if stateLayout.StateDir != layout.StateDir {
		if err := removeManagedFile(filepath.Join(stateLayout.StateDir, "network.yaml")); err != nil {
			return err
		}
		_ = os.Remove(stateLayout.StateDir)
		_ = os.Remove(stateLayout.RuntimeDir)
	}
	if err := removeManagedFile(filepath.Join(managedDir, networkID+".yaml")); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(map[string]string{
		"state":              "left",
		"network_id":         networkID,
		"remote_node_record": "revoked",
	})
}

func validateLeaveConfiguration(configDir, networkID string) error {
	path := filepath.Join(configDir, networkID+".yaml")
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return fmt.Errorf("cannot inspect network configuration before leaving: %w", err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		return fmt.Errorf("cannot verify the network configuration before leaving: %w", err)
	}
	if cfg.Network.ID != networkID {
		return errors.New("network configuration no longer matches the enrollment; refusing to remove it")
	}
	expectedKey := filepath.Join(configDir, networkID+".key")
	if !sameFilesystemPath(cfg.Interface.PrivateKeyFile, expectedKey) {
		return errors.New("network configuration points to a different private key; refusing to remove it")
	}
	return nil
}

func rejectMatchingServiceSnapshot(configDir, networkID string) error {
	if networkID == "service" {
		return nil
	}
	path := filepath.Join(configDir, "service.yaml")
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return fmt.Errorf("inspect service configuration snapshot: %w", err)
	}
	snapshot, err := config.Load(path)
	if err != nil {
		return fmt.Errorf("cannot verify the service configuration snapshot before leaving: %w", err)
	}
	if snapshot.Network.ID == networkID {
		return errors.New("the network is also configured in service.yaml; remove that configuration before leaving")
	}
	return nil
}

func validateLegacyEnrollment(configDir, managedDir, networkID string) error {
	tokenPath := filepath.Join(managedDir, networkID+".token")
	token, err := secret.ReadProtectedText(tokenPath, maxCredentialFileBytes)
	if err != nil || strings.TrimSpace(token) == "" {
		return errors.New("managed enrollment metadata is missing and the saved credential is unavailable")
	}
	if err := validateLeaveConfiguration(configDir, networkID); err != nil {
		return err
	}
	configPath := filepath.Join(configDir, networkID+".yaml")
	if _, err := os.Lstat(configPath); os.IsNotExist(err) {
		return errors.New("managed enrollment metadata is missing and the network configuration is unavailable")
	}
	for _, path := range []string{tokenPath, configPath, filepath.Join(configDir, networkID+".key"), filepath.Join(managedDir, networkID+".revoke")} {
		if err := validateManagedFileForRemoval(path); err != nil {
			return err
		}
	}
	return nil
}

func stopManagedNetwork(ctx context.Context, layout paths.Layout, networkID string) (paths.Layout, *local.Guard, error) {
	stopCtx, cancel := context.WithTimeout(ctx, leaveStopTimeout)
	defer cancel()
	runtimeLayout, err := controlNetworkLayout(stopCtx, layout, networkID)
	if err != nil {
		return paths.Layout{}, nil, err
	}
	if err := local.Request(stopCtx, runtimeLayout.RuntimeDir, "stop", io.Discard); err != nil && !errors.Is(err, local.ErrNotReachable) {
		return paths.Layout{}, nil, fmt.Errorf("stop network %q: %w", networkID, err)
	}
	stateLayout := networkLayout(layout, networkID)
	if runtimeLayout.RuntimeDir == layout.RuntimeDir {
		stateLayout = layout
	}
	for {
		guard, err := local.Acquire(stateLayout.StateDir)
		if err == nil {
			return stateLayout, guard, nil
		}
		if !errors.Is(err, local.ErrBusy) {
			return paths.Layout{}, nil, fmt.Errorf("reserve network %q state for leave: %w", networkID, err)
		}
		select {
		case <-stopCtx.Done():
			return paths.Layout{}, nil, fmt.Errorf("wait for network %q to stop: %w", networkID, stopCtx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func removeManagedFile(path string) error {
	if err := validateManagedFileForRemoval(path); err != nil {
		return err
	}
	_, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err := os.Remove(path); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return diagnostic.WithResource(errors.New("cannot remove managed network file"), path, err.Error())
	}
	return nil
}

func validateManagedFileForRemoval(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return diagnostic.WithResource(errors.New("cannot inspect managed network file"), path, err.Error())
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return diagnostic.WithResource(errors.New("refusing to remove a non-regular managed network file"), path, "mode="+info.Mode().String())
	}
	if err := installstate.CheckPrivateFile(path); err != nil {
		return diagnostic.WithResource(errors.New("refusing to remove an untrusted managed network file"), path, err.Error())
	}
	return nil
}

func rejectSharedNetworkKey(configDir, networkID string) error {
	keyPath, err := filepath.Abs(filepath.Join(configDir, networkID+".key"))
	if err != nil {
		return errors.New("cannot resolve the network key path before leaving")
	}
	if resolved, resolveErr := filepath.EvalSymlinks(keyPath); resolveErr == nil {
		keyPath = resolved
	}
	entries, err := os.ReadDir(configDir)
	if err != nil {
		return fmt.Errorf("cannot inspect remaining network configurations: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".yaml" || entry.Name() == networkID+".yaml" {
			continue
		}
		cfg, _, err := loadManagedConfigEntry(configDir, entry)
		if err != nil {
			return err
		}
		configuredKey, err := filepath.Abs(cfg.Interface.PrivateKeyFile)
		if err != nil {
			return fmt.Errorf("cannot resolve private key for network %q", cfg.Network.ID)
		}
		if resolved, resolveErr := filepath.EvalSymlinks(configuredKey); resolveErr == nil {
			configuredKey = resolved
		}
		if sameFilesystemPath(configuredKey, keyPath) {
			return fmt.Errorf("network %q also uses the key; refusing to remove it", cfg.Network.ID)
		}
	}
	return nil
}

func sameFilesystemPath(first, second string) bool {
	firstResolved, firstErr := filepath.EvalSymlinks(first)
	secondResolved, secondErr := filepath.EvalSymlinks(second)
	if firstErr == nil && secondErr == nil {
		return filepath.Clean(firstResolved) == filepath.Clean(secondResolved)
	}
	return filepath.Clean(first) == filepath.Clean(second)
}
