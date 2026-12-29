package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/discovery"
	"github.com/peerimeter/peerimeter-agent/internal/local"
	"github.com/peerimeter/peerimeter-agent/internal/paths"
	"github.com/peerimeter/peerimeter-agent/internal/secret"
	"github.com/peerimeter/peerimeter-agent/internal/serviceapi"
	"github.com/spf13/cobra"
)

func newSyncCommand(app *application) *cobra.Command {
	var networkID, nodeID, apiURL, configPath string
	var allowInsecureHTTP bool
	var dirs paths.Options
	cmd := &cobra.Command{
		Use:   "sync",
		Short: "Refresh all joined networks or select one with --network-id",
		Long:  "For each selected joined network, sync updates this node's primary interface addresses in the Service API, then pulls the current peer list and applies it to that network's running configuration. It verifies each selected network matches its running agent. --config, if supplied, must identify the selected active file. Windows UNC config paths are not supported. Joined networks without saved YAML metadata must be rejoined or synced with --api-url and --node-id on every invocation. Manual overrides do not restore scheduled daemon sync; rejoin to save metadata for scheduled sync. By default all joined networks are selected; --network-id selects one. Pass --network-id to sync a network without metadata, and repeat the command for each affected network. Ordinary sync preserves the last registered public endpoint.",
		Args:  noArguments,
		RunE: app.handle(func(cmd *cobra.Command) error {
			return runSync(cmd.Context(), app, syncOptions{networkID: networkID, nodeID: nodeID, apiURL: apiURL, configPath: configPath, allowInsecureHTTP: allowInsecureHTTP, dirs: dirs})
		}),
	}
	cmd.Flags().StringVar(&networkID, "network-id", "", "Joined network ID (defaults to all joined networks)")
	cmd.Flags().StringVar(&nodeID, "node-id", "", "Node ID (defaults to the joined node; required if not saved)")
	cmd.Flags().StringVar(&configPath, "config", "", "WireGuard configuration path (must match the running agent's active config)")
	cmd.Flags().StringVar(&apiURL, "api-url", "", "Service API URL (required on each sync without saved YAML metadata)")
	cmd.Flags().BoolVar(&allowInsecureHTTP, "allow-insecure-http", false, "Allow a non-local HTTP API URL (sends the enrollment token without TLS)")
	directoryFlags(cmd, &dirs)
	return cmd
}

type syncOptions struct {
	networkID         string
	nodeID            string
	apiURL            string
	configPath        string
	allowInsecureHTTP bool
	dirs              paths.Options
}

func runSync(ctx context.Context, app *application, opts syncOptions) error {
	if runtime.GOOS != "windows" && os.Geteuid() == 0 && os.Getenv("SUDO_USER") != "" {
		secret.TrustSudoUser()
	}
	layout, err := paths.Resolve(opts.dirs)
	if err != nil {
		return err
	}
	sudoStateDir, _ := sudoUserManagedStateDir()
	layout, networks, err := syncStateLayout(layout, opts.dirs.StateDir != "", sudoStateDir)
	if err != nil {
		return err
	}
	if len(networks) == 0 {
		if opts.networkID != "" {
			return errors.New("no joined network credentials found; run join before syncing Service API peers")
		}
		if _, err := syncManagedNetwork(ctx, app, opts, layout, ""); err != nil {
			return err
		}
		return writeSyncResult(app.out, app.jsonOutput, nil, 0)
	}
	selected, err := selectManagedNetworkIDs(networks, opts.networkID)
	if err != nil {
		return err
	}
	if len(selected) > 1 && (opts.configPath != "" || opts.nodeID != "" || opts.apiURL != "") {
		return errors.New("--config, --node-id and --api-url require selecting one network with --network-id")
	}
	originalOutput := app.out
	app.out = io.Discard
	defer func() { app.out = originalOutput }()
	var failures []error
	peerCount := 0
	for _, networkID := range selected {
		count, err := syncManagedNetwork(ctx, app, opts, layout, networkID)
		if err != nil {
			failures = append(failures, fmt.Errorf("network %q: %w", networkID, err))
		} else {
			peerCount += count
		}
	}
	if err := errors.Join(failures...); err != nil {
		return err
	}
	return writeSyncResult(originalOutput, app.jsonOutput, selected, peerCount)
}

func writeSyncResult(out io.Writer, jsonOutput bool, networkIDs []string, peerCount int) error {
	if jsonOutput {
		result := map[string]any{"state": "reconciled", "peer_count": peerCount}
		if len(networkIDs) == 1 {
			result["network_id"] = networkIDs[0]
		} else if len(networkIDs) > 1 {
			result["network_ids"] = networkIDs
		}
		return json.NewEncoder(out).Encode(result)
	}
	if len(networkIDs) == 0 {
		_, err := fmt.Fprintln(out, "Synced local configuration.")
		return err
	}
	networkLabel := "networks"
	if len(networkIDs) == 1 {
		networkLabel = "network"
	}
	peerLabel := "peers"
	if peerCount == 1 {
		peerLabel = "peer"
	}
	_, err := fmt.Fprintf(out, "Synced %d %s and %d %s: %s.\n", len(networkIDs), networkLabel, peerCount, peerLabel, strings.Join(networkIDs, ", "))
	return err
}

func syncStateLayout(layout paths.Layout, stateDirExplicit bool, sudoStateDir string) (paths.Layout, []string, error) {
	networks, err := managedNetworkIDs(layout.StateDir)
	if err != nil {
		return paths.Layout{}, nil, err
	}
	if len(networks) > 0 || stateDirExplicit || sudoStateDir == "" {
		return layout, networks, nil
	}
	userNetworks, err := managedNetworkIDs(sudoStateDir)
	if err != nil {
		return paths.Layout{}, nil, err
	}
	if len(userNetworks) > 0 {
		layout.StateDir = sudoStateDir
		return layout, userNetworks, nil
	}
	return layout, networks, nil
}

func sudoUserManagedStateDir() (string, bool) {
	if runtime.GOOS == "windows" || os.Geteuid() != 0 || os.Getenv("SUDO_USER") == "" {
		return "", false
	}
	uid, err := strconv.ParseUint(os.Getenv("SUDO_UID"), 10, 32)
	if err != nil || uid == 0 {
		return "", false
	}
	account, err := user.LookupId(strconv.FormatUint(uid, 10))
	if err != nil || !filepath.IsAbs(account.HomeDir) {
		return "", false
	}
	return sudoUserStateDir(account.HomeDir, os.Getenv("XDG_STATE_HOME"))
}

func sudoUserStateDir(home, xdgStateHome string) (string, bool) {
	if !filepath.IsAbs(home) {
		return "", false
	}
	if !filepath.IsAbs(xdgStateHome) {
		xdgStateHome = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(xdgStateHome, "peerimeter-agent"), true
}

func syncManagedNetwork(ctx context.Context, app *application, opts syncOptions, layout paths.Layout, networkID string) (int, error) {
	if networkID == "" {
		err := local.Request(ctx, layout.RuntimeDir, "reload", io.Discard)
		return 0, explainMissingAgentConfig(layout, networkID, err)
	}
	runtimeLayout, err := controlNetworkLayout(ctx, layout, networkID)
	if err != nil {
		return 0, err
	}
	runtimeDir := runtimeLayout.RuntimeDir
	metadata, metadataErr := readManagedNetworkMetadata(layout.StateDir, networkID)
	if metadataErr != nil && opts.apiURL == "" {
		return 0, metadataErr
	}
	nodeID := opts.nodeID
	if nodeID == "" && metadataErr == nil {
		nodeID = metadata.NodeID
	}
	if nodeID == "" {
		return 0, errors.New("--node-id is required because this network has no saved node ID")
	}
	serviceAPIURL := opts.apiURL
	if serviceAPIURL == "" && metadataErr == nil {
		serviceAPIURL = metadata.APIURL
	}
	serviceOptions := serviceConfigOptions{networkID: networkID, apiURL: opts.apiURL, allowInsecureHTTP: opts.allowInsecureHTTP, debug: app.debug}
	identity, err := local.GetIdentity(ctx, runtimeDir)
	if err != nil {
		return 0, explainMissingAgentConfig(layout, networkID, err)
	}
	if identity.NetworkID != networkID {
		return 0, fmt.Errorf("running agent network %q does not match selected network %q", identity.NetworkID, networkID)
	}
	if identity.PublicKey == "" {
		return 0, errors.New("running agent did not report its public key; restart it with the updated agent before syncing")
	}
	runtimeTelemetry := managedRuntimeTelemetry{
		wireGuardEngine: identity.WireGuardEngine, wireGuardBackend: identity.WireGuardBackend,
		stunSocket: identity.STUNSocket, termuxAppVersion: identity.TermuxAppVersion,
	}
	_, err = syncConfigPath(opts.configPath, identity.ConfigPath)
	if err != nil {
		return 0, err
	}
	configData, err := local.GetConfig(ctx, runtimeDir, identity)
	if err != nil {
		return 0, err
	}
	var current config.Config
	if err := json.Unmarshal(configData, &current); err != nil {
		return 0, errors.New("running agent returned an invalid configuration")
	}
	client, err := managedServiceClient(serviceOptions, layout)
	if err != nil {
		return 0, err
	}
	if current.Network.ID != networkID {
		return 0, errors.New("joined configuration network ID does not match --network-id")
	}
	syncID := serviceapi.NewEventID()
	ctx = serviceapi.WithSyncID(ctx, syncID)
	reportSyncAudit(syncAuditOptions{ctx: ctx, client: client, networkID: networkID, nodeID: nodeID, syncID: syncID, kind: "sync_started"})
	result := "underlay_unavailable"
	defer func() {
		reportSyncAudit(syncAuditOptions{ctx: context.WithoutCancel(ctx), client: client, networkID: networkID, nodeID: nodeID, syncID: syncID, kind: "sync_finished", result: result})
	}()
	underlay, err := discovery.PrimaryUnderlay(ctx)
	if err != nil {
		return 0, err
	}
	result = "registration_failed"
	nodeCfg, hasNodeCfg, cfgErr := client.GetNodeConfig(ctx, networkID, nodeID)
	if cfgErr != nil {
		return 0, cfgErr
	}
	authType, cliDeviceID, err := managedSyncAuthIdentity(layout.StateDir, networkID, metadata, metadataErr)
	if err != nil {
		return 0, err
	}
	var desiredMTU int
	var desiredKeepAlive *int
	if hasNodeCfg {
		if nodeCfg.MTU >= 576 && nodeCfg.MTU <= 65535 {
			current.Interface.MTU = nodeCfg.MTU
			desiredMTU = nodeCfg.MTU
		}
		if nodeCfg.KeepAlive != nil && *nodeCfg.KeepAlive >= 0 && *nodeCfg.KeepAlive <= 65535 {
			desiredKeepAlive = nodeCfg.KeepAlive
		}
	}
	registered, err := refreshManagedRegistration(managedRegistrationOptions{
		ctx: ctx, client: client, networkID: networkID, nodeID: nodeID, publicKey: identity.PublicKey,
		underlay: underlay, desired: current, revocationKeyFile: filepath.Join(layout.StateDir, "managed", networkID+".revoke"),
		hostsFileManaged: identity.HostsFileManaged, keepAlive: desiredKeepAlive, backend: app.backend, runtimeTelemetry: &runtimeTelemetry, authType: authType, cliDeviceID: cliDeviceID,
		agentUpdateSupported: identity.AgentUpdateSupported,
	})
	if err != nil {
		return 0, err
	}
	result = "peer_fetch_failed"
	peerListETag := ""
	if metadataErr == nil && metadata.NodeID == nodeID && sameServiceEndpoint(metadata.APIURL, serviceAPIURL) && metadata.PeerListConfigDigest != "" &&
		managedPeerConfigDigest(current.Peers, underlay.Addresses, managedPeerKeepAlive(desiredKeepAlive)) == metadata.PeerListConfigDigest {
		peerListETag = metadata.PeerListETag
	}
	updated, responseETag, err := refreshManagedPeers(managedPeerRefreshOptions{
		ctx: ctx, client: client, networkID: networkID, nodeID: nodeID, underlay: underlay.Addresses,
		desired: current, tunnelAddress: registered.TunnelAddress, mtu: desiredMTU, keepAlive: desiredKeepAlive,
		peerListETag: peerListETag,
	})
	if err != nil {
		return 0, err
	}
	result = "reconcile_failed"
	if err := config.Validate(updated, runtime.GOOS); err != nil {
		return 0, err
	}
	data, err := config.MarshalYAML(updated)
	if err != nil {
		return 0, err
	}
	if err := local.ApplyConfig(ctx, runtimeDir, identity, data, app.out); err != nil {
		return 0, fmt.Errorf("cannot apply refreshed peer configuration: %w", err)
	}
	if metadataErr == nil && metadata.NodeID == nodeID && sameServiceEndpoint(metadata.APIURL, serviceAPIURL) {
		configDigest := managedPeerConfigDigest(updated.Peers, underlay.Addresses, managedPeerKeepAlive(desiredKeepAlive))
		if err := cacheManagedPeerListRevision(ctx, layout.StateDir, metadata, responseETag, configDigest); err != nil {
			slog.Warn("could not cache the peer-list revision", "network_id", networkID, "error", err)
		}
	}
	result = "applied"
	return len(updated.Peers), nil
}

func cacheManagedPeerListRevision(ctx context.Context, stateDir string, expected managedNetworkMetadata, etag, configDigest string) error {
	lock, err := acquireJoinLock(ctx, stateDir)
	if err != nil {
		return err
	}
	defer lock.Close()

	current, err := readManagedNetworkMetadata(stateDir, expected.NetworkID)
	if err != nil || current.Unregistered || current.NodeID != expected.NodeID || !sameServiceEndpoint(current.APIURL, expected.APIURL) {
		return nil
	}
	if current.PeerListETag == etag && current.PeerListConfigDigest == configDigest {
		return nil
	}
	current.PeerListETag = etag
	current.PeerListConfigDigest = configDigest
	return saveManagedNetworkMetadata(stateDir, current)
}

type syncAuditOptions struct {
	ctx       context.Context
	client    *serviceapi.Client
	networkID string
	nodeID    string
	syncID    string
	kind      string
	result    string
}

func reportSyncAudit(options syncAuditOptions) {
	audit, cancel := context.WithTimeout(options.ctx, 2*time.Second)
	defer cancel()
	// Existing services and file-backed services can still accept ordinary sync.
	_ = options.client.ReportAudit(audit, options.networkID, options.nodeID, []serviceapi.AuditEvent{{
		EventID: serviceapi.NewEventID(), Kind: options.kind, SyncID: options.syncID, OccurredAt: time.Now().UTC(), Result: options.result,
	}})
}

func selectManagedNetworkIDs(networks []string, requestedID string) ([]string, error) {
	if requestedID == "" {
		return networks, nil
	}
	for _, networkID := range networks {
		if networkID == requestedID {
			return []string{requestedID}, nil
		}
	}
	return nil, errors.New("no saved credential found for --network-id")
}

func syncConfigPath(override, runtimePath string) (string, error) {
	if runtimePath == "" {
		return "", errors.New("running agent did not report its configuration path; restart it with the updated agent before syncing")
	}
	if !filepath.IsAbs(runtimePath) || runtime.GOOS == "windows" && strings.HasPrefix(strings.ReplaceAll(runtimePath, "/", "\\"), `\\`) {
		return "", errors.New("cannot resolve running agent configuration path")
	}
	runtimePath = filepath.Clean(runtimePath)
	if override == "" {
		return runtimePath, nil
	}
	var err error
	override, err = filepath.EvalSymlinks(override)
	if err != nil {
		return "", errors.New("cannot resolve --config path")
	}
	override, err = filepath.Abs(override)
	if err != nil {
		return "", errors.New("cannot resolve --config path")
	}
	pathsMatch := filepath.Clean(override) == runtimePath
	if runtime.GOOS == "windows" {
		pathsMatch = strings.EqualFold(filepath.Clean(override), runtimePath)
	}
	if !pathsMatch {
		return "", errors.New("--config must identify the configuration file used by the running agent")
	}
	return runtimePath, nil
}
