package cli

import (
	"context"
	"crypto/sha256"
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
	"github.com/peerimeter/peerimeter-agent/internal/serviceapi"
	"github.com/spf13/cobra"
)

const leaveStopTimeout = 15 * time.Second

func newLeaveCommand(app *application) *cobra.Command {
	var dirs paths.Options
	var nodeID, apiURL string
	var allowInsecureHTTP bool
	var localOnly bool
	cmd := &cobra.Command{
		Use:   "leave [network-id]",
		Short: "Stop and remove this agent's enrollment for selected networks",
		Long:  "Stop the selected networks, unregister this node from the service, and remove their local configuration, private keys, and enrollment credentials. Omit the network ID in a terminal to select one or more joined networks. Scripts and --json require a network ID. Use --local-only to remove local files without contacting the service; check the dashboard to confirm whether the server peer record still needs removal.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return app.handle(func(cmd *cobra.Command) error {
				leave := func(networkID string) error {
					return app.handleResponse(func(cmd *cobra.Command) error {
						return runLeave(cmd.Context(), networkID, nodeID, apiURL, allowInsecureHTTP, localOnly, dirs, app.out, app.debug)
					})(cmd, nil)
				}
				if len(args) == 1 {
					return leave(args[0])
				}
				if app.jsonOutput || !interactiveTerminal(cmd, app.promptOut) {
					return errors.New("specify a network ID with 'peerimeter-agent leave <network-id>' when running without an interactive terminal or with --json")
				}
				networkIDs, err := selectNetworksToLeave(cmd.Context(), cmd.InOrStdin(), app.promptOut, dirs, localOnly, shouldColor(app.promptOut, app.color))
				if err != nil {
					return err
				}
				if len(networkIDs) > 1 && (nodeID != "" || apiURL != "") {
					return errors.New("select a single network when using --node-id or --api-url")
				}
				return leaveSelectedNetworks(cmd.Context(), networkIDs, leave)
			})(cmd, nil)
		},
	}
	cmd.Flags().StringVar(&nodeID, "node-id", "", "Node ID (required when legacy enrollment metadata is missing)")
	cmd.Flags().StringVar(&apiURL, "api-url", "", "Service API URL (required when legacy enrollment metadata is missing)")
	cmd.Flags().BoolVar(&allowInsecureHTTP, "allow-insecure-http", false, "Allow an HTTP API URL for trusted local development services")
	cmd.Flags().BoolVar(&localOnly, "local-only", false, "Remove local network files without contacting the service; remove the peer in the dashboard")
	directoryFlags(cmd, &dirs)
	return cmd
}

func leaveSelectedNetworks(ctx context.Context, networkIDs []string, leave func(string) error) error {
	var failures []error
	for _, networkID := range networkIDs {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(failures, err)...)
		}
		if err := leave(networkID); err != nil {
			failures = append(failures, fmt.Errorf("leave network %q: %w", networkID, err))
		}
	}
	return errors.Join(failures...)
}

func runLeave(ctx context.Context, networkID, nodeIDOverride, apiURL string, allowInsecureHTTP, localOnly bool, dirs paths.Options, out io.Writer, debug bool) (result error) {
	installstate.TrustSudoUserForRun()
	secret.TrustSudoUser()
	if !config.ValidIdentifier(networkID) {
		return errors.New("network ID is invalid")
	}
	installDir, err := resolveLeaveInstallDirectory()
	if err != nil {
		return err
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
	defer func() {
		result = errors.Join(result, closeLeaveResource(lock, filepath.Join(managedDir, ".join.lock"), "release network leave coordination lock"))
	}()
	if localOnly {
		return runLocalOnlyLeaveWithInstallDir(ctx, layout, networkID, managedDir, nodeIDOverride, installDir, out)
	}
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
		revocationKeyPath := filepath.Join(managedDir, networkID+".revoke")
		unregisterKey, err := revocation.LoadPrivateKey(revocationKeyPath)
		if err != nil {
			return leaveKeyReadError(revocationKeyPath, err)
		}
		client, err := managedServiceClient(serviceConfigOptions{networkID: networkID, apiURL: apiURL, allowInsecureHTTP: allowInsecureHTTP, debug: debug}, layout)
		if err != nil {
			return err
		}
		unregisterRemote = func(ctx context.Context) error {
			err := client.UnregisterNode(ctx, networkID, nodeID, unregisterKey)
			if errors.Is(err, serviceapi.ErrNotFound) {
				return diagnostic.WithResource(errors.New("Peerimeter Service could not find this node; verify the saved network and node identity, or use 'peerimeter-agent leave --local-only' if the node was already removed"), filepath.Join(managedDir, networkID+".revoke"), "operation=unregister; reason=not_found; network_id="+networkID+"; node_id="+nodeID)
			}
			return err
		}
	}
	stateLayout, stateGuard, err := stopManagedNetwork(ctx, layout, networkID)
	if err != nil {
		return err
	}
	if stateGuard != nil {
		defer func() {
			if stateGuard != nil {
				result = errors.Join(result, closeLeaveResource(stateGuard, stateLayout.StateDir, "release network state lock after leave"))
			}
		}()
	}
	if stateLayout.StateDir != layout.StateDir {
		if err := installstate.ValidateProfileRelease(installDir, stateLayout.StateDir, stateLayout.RuntimeDir); err != nil {
			return profileReleaseError(err, stateLayout.StateDir)
		}
	}
	if unregisterRemote != nil {
		if err := unregisterRemote(ctx); err != nil {
			return err
		}
		if err := revocation.RotatePrivateKey(filepath.Join(managedDir, networkID+".revoke")); err != nil {
			return fmt.Errorf("the node was removed from Peerimeter Service, but local cleanup could not rotate its retry key; check local state directory access and retry cleanup: %w", err)
		}
		metadata.Version = 1
		metadata.APIURL = apiURL
		metadata.NetworkID = networkID
		metadata.NodeID = nodeID
		metadata.AllowInsecureHTTP = allowInsecureHTTP || metadata.AllowInsecureHTTP
		metadata.Unregistered = true
		if err := saveManagedNetworkMetadata(layout.StateDir, metadata); err != nil {
			return fmt.Errorf("the node was removed from Peerimeter Service, but local cleanup state could not be saved; check local state directory access and retry cleanup: %w", err)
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
		if err := removeManagedFile(filepath.Join(stateLayout.StateDir, "ownership")); err != nil {
			return err
		}
		if err := removeStoppedNetworkProfile(installDir, stateLayout, &stateGuard); err != nil {
			return err
		}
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

func runLocalOnlyLeave(ctx context.Context, layout paths.Layout, networkID, managedDir string, out io.Writer) error {
	return runLocalOnlyLeaveWithNodeID(ctx, layout, networkID, managedDir, "", out)
}

func runLocalOnlyLeaveWithNodeID(ctx context.Context, layout paths.Layout, networkID, managedDir, nodeIDOverride string, out io.Writer) (result error) {
	installDir, err := resolveLeaveInstallDirectory()
	if err != nil {
		return err
	}
	return runLocalOnlyLeaveWithInstallDir(ctx, layout, networkID, managedDir, nodeIDOverride, installDir, out)
}

func runLocalOnlyLeaveWithInstallDir(ctx context.Context, layout paths.Layout, networkID, managedDir, nodeIDOverride, installDir string, out io.Writer) (result error) {
	stateLayout := networkLayout(layout, networkID)
	metadataPath := filepath.Join(managedDir, networkID+".yaml")
	cleanupMarkerPath := filepath.Join(managedDir, networkID+".leave-state")
	legacyCleanupMarkerPath := filepath.Join(managedDir, networkID+".leave.yaml")
	if info, err := os.Lstat(managedDir); err == nil && !info.IsDir() {
		return diagnostic.WithResource(errors.New("cannot inspect managed enrollment metadata"), metadataPath, "operation=inspect; reason=metadata_path_unavailable")
	} else if err != nil && !os.IsNotExist(err) {
		return diagnostic.WithResource(errors.New("cannot inspect managed enrollment metadata"), metadataPath, "operation=inspect; reason=metadata_path_unavailable")
	}
	managedEvidence := false
	remoteStatus := "unknown"
	var metadata managedNetworkMetadata
	metadataExists := false
	if _, err := os.Lstat(metadataPath); err == nil {
		metadata, err = readManagedNetworkMetadata(layout.StateDir, networkID)
		if err != nil {
			return err
		}
		if metadata.NetworkID != networkID || !config.ValidIdentifier(metadata.NodeID) {
			return errors.New("managed network metadata does not match the requested network")
		}
		if nodeIDOverride != "" && nodeIDOverride != metadata.NodeID {
			return errors.New("--node-id does not match the saved enrollment")
		}
		managedEvidence = true
		metadataExists = true
		if metadata.Unregistered {
			remoteStatus = "previously_revoked"
		}
	} else if !os.IsNotExist(err) {
		return diagnostic.WithResource(errors.New("cannot inspect managed enrollment metadata"), metadataPath, "operation=inspect; reason=metadata_path_unavailable")
	}
	marker, markerExists, err := readLegacyCleanupMarker(cleanupMarkerPath)
	if err != nil {
		return err
	}
	if !markerExists {
		marker, markerExists, err = readLegacyCleanupMarker(legacyCleanupMarkerPath)
		if err != nil {
			return err
		}
		if markerExists {
			cleanupMarkerPath = legacyCleanupMarkerPath
		}
	}
	if markerExists {
		managedEvidence = true
	}
	tokenPath := filepath.Join(managedDir, networkID+".token")
	tokenExists := false
	if _, err := os.Lstat(tokenPath); err == nil {
		managedEvidence = true
		tokenExists = true
		if _, err := secret.ReadProtectedText(tokenPath, maxCredentialFileBytes); err != nil {
			return diagnostic.WithResource(errors.New("managed CLI credential is not readable safely"), tokenPath, "operation=read; reason=missing_or_unsafe_file")
		}
	} else if !os.IsNotExist(err) {
		return diagnostic.WithResource(errors.New("cannot inspect managed CLI credential"), tokenPath, "operation=inspect; reason=credential_path_unavailable")
	}
	revocationPath := filepath.Join(managedDir, networkID+".revoke")
	revocationExists := false
	if _, err := os.Lstat(revocationPath); err == nil {
		managedEvidence = true
		revocationExists = true
	} else if !os.IsNotExist(err) {
		return diagnostic.WithResource(errors.New("cannot inspect managed revocation key"), revocationPath, "operation=inspect; reason=key_path_unavailable")
	}
	if !managedEvidence {
		removed, err := removeEmptyRuntimeProfile(stateLayout.RuntimeDir)
		if err != nil {
			return err
		}
		if removed {
			return json.NewEncoder(out).Encode(map[string]string{
				"state":              "left_local_only",
				"network_id":         networkID,
				"remote_node_record": "unknown",
				"local_config":       "not_present",
				"next_action":        "this command did not contact the service; verify the peer in the dashboard and remove it if it remains",
			})
		}
		return errors.New("no managed enrollment evidence exists for this network; static configurations are not removed by leave --local-only")
	}
	if err := installstate.CheckDirectory(managedDir); err != nil {
		return err
	}
	removeConfig := metadataExists && (!metadata.CLIPending || metadata.CLIConfigOwned)
	removeKey := metadataExists && (!metadata.CLIPending || metadata.CLIKeyOwned)
	removeRuntimeConfig := metadataExists && (!metadata.CLIPending || metadata.CLIConfigOwned)
	stopNetwork := removeConfig
	ambiguousLegacyConfig := false
	configWasPresent := false
	if revocationExists && !metadataExists && !markerExists && !tokenExists {
		for _, suffix := range []string{".yaml", ".key"} {
			path := filepath.Join(layout.ConfigDir, networkID+suffix)
			if _, statErr := os.Lstat(path); statErr == nil {
				ambiguousLegacyConfig = true
			} else if !os.IsNotExist(statErr) {
				return diagnostic.WithResource(errors.New("cannot inspect local network file without ownership metadata"), path, "operation=inspect; reason=path_unavailable")
			}
		}
	}
	if metadataExists && metadata.CLIManaged && removeKey {
		keyPath := filepath.Join(layout.ConfigDir, networkID+".key")
		if _, statErr := os.Lstat(keyPath); statErr == nil {
			if metadata.CLIKeyFingerprint == "" {
				removeConfig, removeKey, removeRuntimeConfig, stopNetwork = false, false, false, false
				ambiguousLegacyConfig = true
			} else if fingerprint, keyErr := privateKeyFingerprint(keyPath); keyErr != nil {
				return keyErr
			} else if fingerprint != metadata.CLIKeyFingerprint {
				removeConfig, removeKey, removeRuntimeConfig, stopNetwork = false, false, false, false
				ambiguousLegacyConfig = true
			}
		} else if !os.IsNotExist(statErr) {
			return diagnostic.WithResource(errors.New("cannot inspect managed WireGuard private key"), keyPath, "operation=inspect; reason=key_path_unavailable")
		}
	}
	if metadataExists && metadata.CLIManaged && removeConfig {
		configPath := filepath.Join(layout.ConfigDir, networkID+".yaml")
		if _, statErr := os.Lstat(configPath); statErr == nil {
			fingerprint, fingerprintErr := configFileFingerprint(configPath)
			if fingerprintErr != nil {
				return fingerprintErr
			}
			if metadata.CLIConfigFingerprint == "" || fingerprint != metadata.CLIConfigFingerprint {
				removeConfig, removeKey, removeRuntimeConfig, stopNetwork = false, false, false, false
				ambiguousLegacyConfig = true
			}
		} else if !os.IsNotExist(statErr) {
			return diagnostic.WithResource(errors.New("cannot inspect managed network configuration"), configPath, "operation=inspect; reason=config_path_unavailable")
		}
	}
	if markerExists {
		if err := validateLegacyCleanupMarker(layout.ConfigDir, networkID, marker); err != nil {
			return err
		}
		removeConfig, removeKey, removeRuntimeConfig, stopNetwork = true, true, true, true
		configWasPresent = true
	} else if !metadataExists && tokenExists {
		configPath := filepath.Join(layout.ConfigDir, networkID+".yaml")
		keyPath := filepath.Join(layout.ConfigDir, networkID+".key")
		_, configErr := os.Lstat(configPath)
		_, keyErr := os.Lstat(keyPath)
		configPresent := configErr == nil
		keyPresent := keyErr == nil
		if configErr != nil && !os.IsNotExist(configErr) {
			return diagnostic.WithResource(errors.New("cannot inspect legacy network configuration"), configPath, "operation=inspect; reason=config_path_unavailable")
		}
		if keyErr != nil && !os.IsNotExist(keyErr) {
			return diagnostic.WithResource(errors.New("cannot inspect legacy network key"), keyPath, "operation=inspect; reason=key_path_unavailable")
		}
		if configPresent && keyPresent && validateVerifiedLegacyEnrollment(layout.ConfigDir, networkID) == nil && !managedTokenIsCLI(tokenPath) {
			removeConfig, removeKey, removeRuntimeConfig, stopNetwork = true, true, true, true
			configWasPresent = true
			marker, err = createLegacyCleanupMarker(layout.ConfigDir, networkID)
			if err != nil {
				return err
			}
			if err := saveLegacyCleanupMarker(cleanupMarkerPath, marker); err != nil {
				return err
			}
		} else if configPresent || keyPresent {
			ambiguousLegacyConfig = true
		}
	}
	if removeConfig {
		if err := validateLeaveConfiguration(layout.ConfigDir, networkID); err != nil {
			return err
		}
		if err := rejectMatchingServiceSnapshot(layout.ConfigDir, networkID); err != nil {
			return err
		}
	}
	if removeConfig {
		configPath := filepath.Join(layout.ConfigDir, networkID+".yaml")
		if _, statErr := os.Lstat(configPath); statErr == nil {
			configWasPresent = true
		} else if !os.IsNotExist(statErr) {
			return diagnostic.WithResource(errors.New("cannot inspect network configuration before cleanup"), configPath, "operation=inspect; reason=config_path_unavailable")
		}
	}
	if removeKey {
		if err := rejectSharedNetworkKey(layout.ConfigDir, networkID); err != nil {
			return err
		}
	}
	removalPaths := []string{filepath.Join(managedDir, networkID+".token"), filepath.Join(managedDir, networkID+".revoke")}
	if removeConfig {
		removalPaths = append(removalPaths, filepath.Join(layout.ConfigDir, networkID+".yaml"))
	}
	if removeKey {
		removalPaths = append(removalPaths, filepath.Join(layout.ConfigDir, networkID+".key"))
	}
	if removeRuntimeConfig && stateLayout.StateDir != layout.StateDir {
		removalPaths = append(removalPaths, filepath.Join(stateLayout.StateDir, "network.yaml"))
	}
	for _, path := range removalPaths {
		if err := validateManagedFileForRemoval(path); err != nil {
			return err
		}
	}
	var stateGuard *local.Guard
	if stopNetwork {
		var err error
		stateLayout, stateGuard, err = stopManagedNetwork(ctx, layout, networkID)
		if err != nil {
			return err
		}
		if stateGuard != nil {
			defer func() {
				if stateGuard != nil {
					result = errors.Join(result, closeLeaveResource(stateGuard, stateLayout.StateDir, "release network state lock after leave"))
				}
			}()
		}
	}
	if removeRuntimeConfig && stateLayout.StateDir != layout.StateDir {
		if err := installstate.ValidateProfileRelease(installDir, stateLayout.StateDir, stateLayout.RuntimeDir); err != nil {
			return profileReleaseError(err, stateLayout.StateDir)
		}
	}
	filesToRemove := make([]string, 0, 4)
	if removeConfig {
		filesToRemove = append(filesToRemove, filepath.Join(layout.ConfigDir, networkID+".yaml"))
	}
	if removeKey {
		filesToRemove = append(filesToRemove, filepath.Join(layout.ConfigDir, networkID+".key"))
	}
	for _, path := range filesToRemove {
		if err := removeManagedFile(path); err != nil {
			return err
		}
	}
	if removeRuntimeConfig && stateLayout.StateDir != layout.StateDir {
		if err := removeManagedFile(filepath.Join(stateLayout.StateDir, "network.yaml")); err != nil {
			return err
		}
		if err := removeManagedFile(filepath.Join(stateLayout.StateDir, "ownership")); err != nil {
			return err
		}
		if err := removeStoppedNetworkProfile(installDir, stateLayout, &stateGuard); err != nil {
			return err
		}
	}
	for _, path := range []string{filepath.Join(managedDir, networkID+".token"), filepath.Join(managedDir, networkID+".revoke")} {
		if err := removeManagedFile(path); err != nil {
			return err
		}
	}
	if metadataExists {
		if err := removeManagedFile(metadataPath); err != nil {
			return err
		}
	}
	localConfigState := "not_present"
	if removeConfig && configWasPresent {
		localConfigState = "removed"
	} else if ambiguousLegacyConfig || hasUnownedPendingFiles(layout.ConfigDir, networkID, metadata) {
		localConfigState = "retained"
	}
	nextAction := "this command did not contact the service; verify the peer in the dashboard and remove it if it remains"
	if ambiguousLegacyConfig {
		nextAction = "local configuration and key were retained and the tunnel was left running because managed ownership could not be verified; stop the tunnel, back up and inspect those files, then move or remove them manually if appropriate. This command did not contact the service; verify the peer in the dashboard and remove it if it remains"
	}
	if markerExists || marker.ConfigHash != "" {
		if err := removeManagedFile(cleanupMarkerPath); err != nil {
			return err
		}
	}
	return json.NewEncoder(out).Encode(map[string]string{
		"state":              "left_local_only",
		"network_id":         networkID,
		"remote_node_record": remoteStatus,
		"local_config":       localConfigState,
		"next_action":        nextAction,
	})
}

func removeEmptyRuntimeProfile(path string) (bool, error) {
	empty, err := isEmptyRuntimeProfile(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, diagnostic.WithResource(errors.New("cannot inspect network runtime profile; check runtime directory access"), path, "operation=read; reason=runtime_profile_unavailable")
	}
	if !empty {
		return false, nil
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return false, diagnostic.WithResource(errors.New("cannot remove empty network runtime profile; check runtime directory access"), path, "operation=remove; reason=runtime_profile_cleanup_failed")
	}
	return true, nil
}

func validateVerifiedLegacyEnrollment(configDir, networkID string) error {
	if err := validateLeaveConfiguration(configDir, networkID); err != nil {
		return err
	}
	keyPath := filepath.Join(configDir, networkID+".key")
	if _, err := secret.Load(keyPath); err != nil {
		return err
	}
	for _, path := range []string{filepath.Join(configDir, networkID+".yaml"), keyPath} {
		if err := validateManagedFileForRemoval(path); err != nil {
			return err
		}
	}
	if err := rejectMatchingServiceSnapshot(configDir, networkID); err != nil {
		return err
	}
	return rejectSharedNetworkKey(configDir, networkID)
}

type legacyCleanupMarker struct {
	NetworkID  string `json:"network_id"`
	ConfigHash string `json:"config_hash"`
	KeyHash    string `json:"key_hash"`
}

func createLegacyCleanupMarker(configDir, networkID string) (legacyCleanupMarker, error) {
	var marker legacyCleanupMarker
	marker.NetworkID = networkID
	for path, target := range map[string]*string{
		filepath.Join(configDir, networkID+".yaml"): &marker.ConfigHash,
		filepath.Join(configDir, networkID+".key"):  &marker.KeyHash,
	} {
		if err := validateManagedFileForRemoval(path); err != nil {
			return legacyCleanupMarker{}, err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return legacyCleanupMarker{}, diagnostic.WithResource(errors.New("cannot read verified legacy enrollment file"), path, "operation=read; reason=cleanup_marker_failed")
		}
		digest := sha256.Sum256(data)
		*target = fmt.Sprintf("%x", digest[:])
	}
	return marker, nil
}

func saveLegacyCleanupMarker(path string, marker legacyCleanupMarker) error {
	data, err := json.Marshal(marker)
	if err != nil {
		return errors.New("cannot encode verified legacy cleanup state")
	}
	return saveManagedToken(path, string(data))
}

func readLegacyCleanupMarker(path string) (legacyCleanupMarker, bool, error) {
	data, err := secret.ReadProtectedText(path, maxCredentialFileBytes)
	if err != nil {
		if _, statErr := os.Lstat(path); os.IsNotExist(statErr) {
			return legacyCleanupMarker{}, false, nil
		}
		return legacyCleanupMarker{}, false, diagnostic.WithResource(errors.New("legacy cleanup state is not readable safely"), path, "operation=read; reason=cleanup_marker_unavailable")
	}
	var marker legacyCleanupMarker
	if err := json.Unmarshal([]byte(data), &marker); err != nil || !config.ValidIdentifier(marker.NetworkID) || marker.ConfigHash == "" || marker.KeyHash == "" {
		return legacyCleanupMarker{}, false, diagnostic.WithResource(errors.New("legacy cleanup state is invalid"), path, "operation=decode; reason=cleanup_marker_invalid")
	}
	return marker, true, nil
}

func validateLegacyCleanupMarker(configDir, networkID string, marker legacyCleanupMarker) error {
	if marker.NetworkID != networkID {
		return errors.New("legacy cleanup state does not match the requested network")
	}
	for _, candidate := range []struct{ path, expected string }{
		{filepath.Join(configDir, networkID+".yaml"), marker.ConfigHash},
		{filepath.Join(configDir, networkID+".key"), marker.KeyHash},
	} {
		if err := validateManagedFileForRemoval(candidate.path); err != nil {
			return err
		}
		data, err := os.ReadFile(candidate.path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return diagnostic.WithResource(errors.New("cannot inspect verified legacy enrollment file"), candidate.path, "operation=read; reason=cleanup_retry_failed")
		}
		digest := sha256.Sum256(data)
		if fmt.Sprintf("%x", digest[:]) != candidate.expected {
			return diagnostic.WithResource(errors.New("legacy enrollment file changed during cleanup; refusing to remove it"), candidate.path, "operation=compare; reason=content_changed")
		}
	}
	return nil
}

func managedTokenIsCLI(path string) bool {
	token, err := secret.ReadProtectedText(path, maxCredentialFileBytes)
	return err == nil && strings.HasPrefix(strings.TrimSpace(token), "pmcli_")
}

func hasUnownedPendingFiles(configDir, networkID string, metadata managedNetworkMetadata) bool {
	if !metadata.CLIPending {
		return false
	}
	for _, candidate := range []struct {
		path  string
		owned bool
	}{
		{path: filepath.Join(configDir, networkID+".yaml"), owned: metadata.CLIConfigOwned},
		{path: filepath.Join(configDir, networkID+".key"), owned: metadata.CLIKeyOwned},
	} {
		if _, err := os.Lstat(candidate.path); err == nil && !candidate.owned {
			return true
		}
	}
	return false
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

func closeLeaveResource(closer io.Closer, resource, action string) error {
	if err := closer.Close(); err != nil {
		return diagnostic.WithResource(errors.New(action+" failed; check local state directory access"), resource, "operation=close; cause="+err.Error())
	}
	return nil
}

func leaveKeyReadError(path string, cause error) error {
	resource, detail, ok := diagnostic.Resource(cause)
	if !ok {
		resource = path
		detail = "operation=read; cause=" + cause.Error()
	}
	return diagnostic.WithResource(errors.New("self-unregistration key is unavailable; remove this node from the service and rejoin before leaving"), resource, detail)
}

func removeLeaveDirectory(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		entries, readErr := os.ReadDir(path)
		if readErr == nil && containsOnlyLeaveLockFiles(entries) {
			return nil
		}
		return diagnostic.WithResource(errors.New("network files were removed but an empty state directory could not be removed; check local state directory access and retry leave"), path, "operation=remove; cause="+err.Error())
	}
	return nil
}

func removeStoppedNetworkProfile(installDir string, layout paths.Layout, guard **local.Guard) error {
	if err := installstate.ReleaseProfile(installDir, layout.StateDir, layout.RuntimeDir); err != nil {
		return profileReleaseError(err, layout.StateDir)
	}
	if *guard != nil {
		current := *guard
		*guard = nil
		if err := closeLeaveResource(current, layout.StateDir, "release network state lock after leave"); err != nil {
			return err
		}
	}
	for _, directory := range []string{layout.StateDir, layout.RuntimeDir} {
		if err := removeLeaveDirectory(directory); err != nil {
			return err
		}
	}
	return nil
}

func profileReleaseError(err error, stateDir string) error {
	message := errors.New("network state profile could not be released; check local state directory access and retry leave")
	if resource, detail, ok := diagnostic.Resource(err); ok {
		return diagnostic.WithResource(message, resource, detail)
	}
	return diagnostic.WithResource(message, stateDir, "operation=release_profile; cause="+err.Error())
}

func resolveLeaveInstallDirectory() (string, error) {
	executable, err := os.Executable()
	if err != nil {
		return "", diagnostic.WithResource(errors.New("cannot identify the Peerimeter installation; no network files were removed"), "agent executable", "operation=resolve; cause="+err.Error())
	}
	if executable == "" {
		return "", diagnostic.WithResource(errors.New("cannot identify the Peerimeter installation; no network files were removed"), "agent executable", "operation=resolve; reason=empty_path")
	}
	return filepath.Dir(executable), nil
}

func containsOnlyLeaveLockFiles(entries []os.DirEntry) bool {
	if len(entries) == 0 {
		return false
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() || (entry.Name() != "agent.lock" && entry.Name() != "runtime.lock") {
			return false
		}
	}
	return true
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
