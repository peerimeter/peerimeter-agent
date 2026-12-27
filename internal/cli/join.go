package cli

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
	"github.com/peerimeter/peerimeter-agent/internal/discovery"
	"github.com/peerimeter/peerimeter-agent/internal/local"
	"github.com/peerimeter/peerimeter-agent/internal/paths"
	"github.com/peerimeter/peerimeter-agent/internal/platform"
	"github.com/peerimeter/peerimeter-agent/internal/revocation"
	"github.com/peerimeter/peerimeter-agent/internal/secret"
	"github.com/peerimeter/peerimeter-agent/internal/serviceapi"
	"github.com/peerimeter/peerimeter-agent/internal/stunprobe"
	"github.com/spf13/cobra"
)

const (
	defaultPersistentKeepaliveSeconds = 25
	maxCredentialFileBytes            = 16 << 10
)

type registeredPeer struct {
	Version             int                           `json:"version"`
	NodeID              string                        `json:"node_id"`
	PublicKey           string                        `json:"public_key"`
	TunnelAddress       string                        `json:"tunnel_address"`
	ListenPort          int                           `json:"listen_port"`
	LocalAddresses      []string                      `json:"local_addresses"`
	PrimaryInterface    string                        `json:"primary_interface"`
	PublicEndpoint      string                        `json:"public_endpoint"`
	EndpointCandidate   *serviceapi.EndpointCandidate `json:"endpoint_candidate,omitempty"`
	MaintenanceEndpoint string                        `json:"maintenance_endpoint,omitempty"`
}

type peerEntry struct {
	id       string
	peer     registeredPeer
	endpoint string
}

type managedNetworkMetadata struct {
	Version              int    `json:"version" yaml:"version"`
	APIURL               string `json:"api_url" yaml:"api_url"`
	NetworkID            string `json:"network_id" yaml:"network_id"`
	NodeID               string `json:"node_id" yaml:"node_id"`
	CLIManaged           bool   `json:"cli_managed,omitempty" yaml:"cli_managed,omitempty"`
	CLIDeviceID          string `json:"cli_device_id,omitempty" yaml:"cli_device_id,omitempty"`
	CLICredentialID      string `json:"cli_credential_id,omitempty" yaml:"cli_credential_id,omitempty"`
	CLIPending           bool   `json:"cli_pending,omitempty" yaml:"cli_pending,omitempty"`
	CLIConfigOwned       bool   `json:"cli_config_owned,omitempty" yaml:"cli_config_owned,omitempty"`
	CLIConfigFingerprint string `json:"cli_config_fingerprint,omitempty" yaml:"cli_config_fingerprint,omitempty"`
	CLIKeyOwned          bool   `json:"cli_key_owned,omitempty" yaml:"cli_key_owned,omitempty"`
	CLIKeyFingerprint    string `json:"cli_key_fingerprint,omitempty" yaml:"cli_key_fingerprint,omitempty"`
	AllowInsecureHTTP    bool   `json:"allow_insecure_http,omitempty" yaml:"allow_insecure_http,omitempty"`
	Unregistered         bool   `json:"unregistered,omitempty" yaml:"unregistered,omitempty"`
	PeerListETag         string `json:"peer_list_etag,omitempty" yaml:"peer_list_etag,omitempty"`
	PeerListConfigDigest string `json:"peer_list_config_digest,omitempty" yaml:"peer_list_config_digest,omitempty"`
}

type joinRemoteRegistrationError struct {
	state string
	err   error
}

func (failure *joinRemoteRegistrationError) Error() string { return failure.err.Error() }
func (failure *joinRemoteRegistrationError) Unwrap() error { return failure.err }

func defaultNodeID(hostname string) (string, error) {
	id := strings.TrimSpace(hostname)
	id = strings.TrimSuffix(id, ".localdomain")
	if id == "" {
		return "", errors.New("cannot determine hostname for default node ID")
	}
	return id, nil
}

func eligiblePeerEntries(underlay []string, peers map[string]json.RawMessage) ([]peerEntry, []string) {
	entries := make([]peerEntry, 0, len(peers))
	routes := make([]string, 0, len(peers))
	for peerID, raw := range peers {
		var peer registeredPeer
		if err := json.Unmarshal(raw, &peer); err != nil || peer.Version != 1 || peer.NodeID != peerID || peer.PublicKey == "" || peer.TunnelAddress == "" {
			continue
		}
		endpoint, ok := discovery.SelectEndpoint(underlay, peer.LocalAddresses, peer.ListenPort, peer.PublicEndpoint)
		if !ok {
			continue
		}
		entries = append(entries, peerEntry{id: peerID, peer: peer, endpoint: endpoint})
		routes = append(routes, peer.TunnelAddress+"/32")
	}
	return entries, routes
}

type managedPeerRefreshOptions struct {
	ctx           context.Context
	client        *serviceapi.Client
	networkID     string
	nodeID        string
	peerListETag  string
	underlay      []string
	desired       config.Config
	tunnelAddress string
	mtu           int
	keepAlive     *int
}

func refreshManagedPeers(options managedPeerRefreshOptions) (config.Config, string, error) {
	ctx, client, networkID, nodeID, underlay, desired := options.ctx, options.client, options.networkID, options.nodeID, options.underlay, options.desired
	peers, etag, notModified, err := client.PullPeersConditional(ctx, networkID, nodeID, options.peerListETag)
	if err != nil {
		return config.Config{}, "", err
	}
	if notModified && etag == "" {
		etag = options.peerListETag
	}
	if options.tunnelAddress != "" {
		addr, err := netip.ParseAddr(options.tunnelAddress)
		if err != nil || !addr.Is4() {
			return config.Config{}, "", errors.New("service returned an invalid tunnel address")
		}
		desired.Interface.Address = []string{addr.String() + "/32"}
	}
	if options.mtu >= 576 && options.mtu <= 65535 {
		desired.Interface.MTU = options.mtu
	}
	keepAlive := managedPeerKeepAlive(options.keepAlive)
	if !notModified {
		desired.Peers = nil
		entries, routes := eligiblePeerEntries(underlay, peers.Peers)
		for _, entry := range entries {
			peer := entry.peer
			endpoint := entry.endpoint
			if discovery.EndpointConflictsWithRoutes(endpoint, routes) {
				endpoint = peer.PublicEndpoint
				if endpoint == "" || discovery.EndpointConflictsWithRoutes(endpoint, routes) {
					continue
				}
			}
			desired.Peers = append(desired.Peers, config.Peer{Name: peer.NodeID, PublicKey: peer.PublicKey, AllowedIPs: []string{peer.TunnelAddress + "/32"}, Endpoint: endpoint, PersistentKeepaliveSeconds: keepAlive})
		}
	}
	return desired, etag, nil
}

func managedPeerKeepAlive(override *int) int {
	if override != nil && *override >= 0 && *override <= 65535 {
		return *override
	}
	return defaultPersistentKeepaliveSeconds
}

func managedPeerConfigDigest(peers []config.Peer, underlay []string, keepAlive int) string {
	ordered := append([]config.Peer(nil), peers...)
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].Name != ordered[j].Name {
			return ordered[i].Name < ordered[j].Name
		}
		return ordered[i].PublicKey < ordered[j].PublicKey
	})
	orderedUnderlay := append([]string(nil), underlay...)
	sort.Strings(orderedUnderlay)
	encoded, err := json.Marshal(struct {
		Peers     []config.Peer
		Underlay  []string
		KeepAlive int
	}{Peers: ordered, Underlay: orderedUnderlay, KeepAlive: keepAlive})
	if err != nil {
		return ""
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:])
}

func newJoinCommand(app *application) *cobra.Command {
	var nodeID, operator, token, tokenFile, apiURL, authMode string
	var allowInsecureHTTP bool
	var listenPort int
	var dirs paths.Options
	cmd := &cobra.Command{Use: "join", Short: "Register this agent with a service-managed network", Args: noArguments, RunE: app.handleResponse(func(cmd *cobra.Command) error {
		tokenFileSet := cmd.Flags().Changed("token-file")
		if cmd.Flags().Changed("token") && strings.TrimSpace(token) == "" {
			return errors.New("explicit --token cannot be empty")
		}
		if token != "" && tokenFileSet {
			return errors.New("--token and --token-file cannot be used together")
		}
		parsedAuthMode, err := parseJoinAuthMode(authMode)
		if err != nil {
			return err
		}
		selectedTokenFile := selectJoinTokenInput(token, tokenFile, tokenFileSet)
		if token == "" && !tokenFileSet {
			if ready, err := implicitJoinTokenReady(app.in); err != nil {
				return err
			} else if ready {
				selectedTokenFile = "-"
			}
		}
		return runJoin(cmd.Context(), app, joinOptions{nodeID: nodeID, operator: operator, token: token, tokenFile: selectedTokenFile, tokenFileSet: tokenFileSet, apiURL: apiURL, authMode: parsedAuthMode, listenPort: listenPort, listenPortSet: cmd.Flags().Changed("listen-port"), allowInsecureHTTP: allowInsecureHTTP, dirs: dirs})
	})}
	cmd.Long = "Register this agent using a network-scoped join token, browser authorization, or QR code authorization. Tokens may be supplied with --token or --token-file; use --token-file - to read from stdin. With no token input, an interactive terminal offers browser authorization (local callback) or QR code authorization (scan/open URL on another device and enter the 8-digit code). API URLs without a scheme default to https://. The node ID defaults to the machine hostname. Start a tunnel separately with run --config."
	cmd.Flags().StringVar(&token, "token", "", "Join token (prefer --token-file for sensitive values)")
	cmd.Flags().StringVar(&tokenFile, "token-file", "", "Read join token from this file, or - for stdin")
	cmd.Flags().StringVar(&apiURL, "api-url", "", "Service API URL for authorization (defaults to https:// when scheme is omitted)")
	cmd.Flags().StringVar(&authMode, "auth-mode", "", "Authorization mode when no token is supplied: browser or qr_code")
	cmd.Flags().StringVar(&nodeID, "node-id", "", "Optional stable node ID (defaults to hostname)")
	cmd.Flags().IntVar(&listenPort, "listen-port", 0, "WireGuard UDP listen port (allocated automatically when omitted)")
	cmd.Flags().StringVar(&operator, "operator", "", "Authorized local username/UID or Windows account/SID")
	cmd.Flags().BoolVar(&allowInsecureHTTP, "allow-insecure-http", false, "Allow non-local HTTP API URLs (sends credentials without TLS)")
	directoryFlags(cmd, &dirs)
	return cmd
}

func selectJoinTokenInput(token, tokenFile string, tokenFileSet bool) string {
	if token != "" {
		return ""
	}
	if tokenFileSet {
		return tokenFile
	}
	return ""
}

type joinOptions struct {
	nodeID            string
	operator          string
	token             string
	tokenFile         string
	tokenFileSet      bool
	apiURL            string
	authMode          string
	listenPort        int
	listenPortSet     bool
	allowInsecureHTTP bool
	dirs              paths.Options
}

func runJoin(ctx context.Context, app *application, opts joinOptions) error {
	if opts.tokenFileSet && opts.tokenFile == "" {
		return errors.New("--token-file requires a file path or - for stdin")
	}
	if opts.token == "" && opts.tokenFile == "" && !opts.tokenFileSet {
		return runInteractiveOrBrowserJoin(ctx, app, opts)
	}
	token, err := readJoinToken(opts.token, opts.tokenFile, app.in)
	if err != nil {
		if errors.Is(err, errEmptyJoinToken) {
			if opts.token != "" {
				return errors.New("explicit --token cannot be empty")
			}
			if opts.tokenFileSet {
				return errors.New("explicit join token file is empty")
			}
			if opts.apiURL != "" && !opts.tokenFileSet {
				return runInteractiveOrBrowserJoin(ctx, app, opts)
			}
			return errors.New("no join token was provided; use --api-url for browser or QR code enrollment, or provide --token/--token-file")
		}
		return err
	}
	bundle, err := serviceapi.DecodeJoinTokenWithInsecureHTTP(token, opts.allowInsecureHTTP)
	if err != nil {
		return err
	}
	return runJoinBundle(ctx, app, opts, bundle)
}

func runInteractiveOrBrowserJoin(ctx context.Context, app *application, opts joinOptions) error {
	mode := opts.authMode
	if mode == "" {
		selected, err := promptJoinAuthMode(app.in, app.promptOut, shouldColor(app.promptOut, app.color))
		if err != nil {
			return err
		}
		mode = selected
	}
	if mode == cliAuthModeQRCode {
		return runQRCodeJoin(ctx, app, opts)
	}
	return runBrowserJoin(ctx, app, opts)
}

func runJoinBundle(ctx context.Context, app *application, opts joinOptions, bundle serviceapi.JoinBundle) error {
	return runJoinBundleWithLock(ctx, app, opts, bundle, nil)
}

func runJoinBundleWithLock(ctx context.Context, app *application, opts joinOptions, bundle serviceapi.JoinBundle, existingLock io.Closer) error {
	client := serviceapi.NewWithDebug(bundle, app.debug)
	networkID := bundle.NetworkID
	layout, err := paths.Resolve(opts.dirs)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(layout.ConfigDir, 0o700); err != nil {
		return diagnostic.WithResource(errors.New("cannot create protected agent configuration directory"), layout.ConfigDir, "operation=create; reason=directory_unavailable")
	}
	if err := localJoinDirectory(layout.ConfigDir); err != nil {
		return err
	}
	if err := local.ValidateOperator(opts.operator); err != nil {
		return err
	}
	if existingLock == nil {
		joinLock, err := acquireJoinLock(ctx, layout.StateDir)
		if err != nil {
			return fmt.Errorf("cannot serialize network enrollment: %w", err)
		}
		defer joinLock.Close()
	}
	nodeID, err := resolveNodeID(opts.nodeID)
	if err != nil {
		return err
	}
	metadataPath := filepath.Join(layout.StateDir, "managed", networkID+".yaml")
	previousMetadata, previousMetadataErr := readManagedNetworkMetadata(layout.StateDir, networkID)
	if previousMetadataErr == nil && !previousMetadata.Unregistered && previousMetadata.NodeID != nodeID {
		return errors.New("this network is already joined with a different node ID; leave it before changing the ID")
	}
	if previousMetadataErr != nil {
		if _, statErr := os.Lstat(metadataPath); statErr == nil {
			return errors.New("existing managed network metadata is not readable safely")
		} else if !os.IsNotExist(statErr) {
			return errors.New("cannot inspect existing managed network metadata")
		}
	}
	tokenPath := filepath.Join(layout.StateDir, "managed", networkID+".token")
	_, tokenStatErr := os.Lstat(tokenPath)
	if tokenStatErr != nil && !os.IsNotExist(tokenStatErr) {
		return diagnostic.WithResource(errors.New("cannot inspect saved managed service credential"), tokenPath, tokenStatErr.Error())
	}
	if tokenStatErr == nil {
		existingToken, readErr := secret.ReadProtectedText(tokenPath, maxCredentialFileBytes)
		if readErr != nil {
			return diagnostic.WithResource(errors.New("existing managed service credential is not readable safely"), tokenPath, "operation=read; reason=missing_or_unsafe_file")
		}
		if err := validateSavedCredentialForJoin(tokenPath, existingToken, bundle.EnrollmentToken, previousMetadataErr == nil && previousMetadata.CLIManaged); err != nil {
			return err
		}
	}
	if previousMetadataErr == nil && previousMetadata.CLIPending {
		if err := validatePendingFileOwnership(layout.ConfigDir, networkID, previousMetadata); err != nil {
			return err
		}
	}
	network, err := client.GetNetwork(ctx, networkID)
	if err != nil {
		return err
	}
	if err := validateJoinableNetwork(network); err != nil {
		return err
	}
	opts.listenPort, err = resolveOrAllocateJoinPort(opts, layout, networkID)
	if err != nil {
		return err
	}
	keyPath := filepath.Join(layout.ConfigDir, networkID+".key")
	_, publicText, keyCreated, err := loadOrGenerateNetworkKey(keyPath)
	if err != nil {
		return err
	}
	if keyCreated {
		if err := markPendingCLIKeyOwned(layout.StateDir, layout.ConfigDir, networkID); err != nil {
			return errors.Join(err, removeManagedFile(keyPath))
		}
	}
	revocationKeyPath := filepath.Join(layout.StateDir, "managed", networkID+".revoke")
	if previousMetadataErr == nil && previousMetadata.Unregistered {
		if err := removeManagedFile(revocationKeyPath); err != nil {
			return err
		}
		if previousMetadata.NodeID != nodeID {
			previousMetadata.CLIManaged = false
			previousMetadata.CLIDeviceID = ""
			previousMetadata.CLICredentialID = ""
			previousMetadata.CLIPending = false
			previousMetadata.CLIConfigOwned = false
			previousMetadata.CLIConfigFingerprint = ""
			previousMetadata.CLIKeyOwned = false
		}
		previousMetadata.NodeID = nodeID
		previousMetadata.APIURL = bundle.APIURL
		previousMetadata.AllowInsecureHTTP = opts.allowInsecureHTTP
		previousMetadata.Unregistered = false
		if err := saveManagedNetworkMetadata(layout.StateDir, previousMetadata); err != nil {
			return err
		}
	}
	revocationPrivateKey, err := revocation.LoadOrCreatePrivateKey(revocationKeyPath)
	if err != nil {
		return err
	}
	revocationKey, err := revocation.PublicKey(revocationPrivateKey)
	if err != nil {
		return err
	}
	underlay, err := discovery.PrimaryUnderlay(ctx)
	if err != nil {
		return err
	}
	publicEndpoint := ""
	if mapped, err := stunprobe.Probe(opts.listenPort, ""); err == nil {
		publicEndpoint = mapped.MappedAddress
	} else {
		// LAN candidates still work when STUN is unavailable.
		fmt.Fprintln(os.Stderr, joinSTUNFallbackMessage())
	}
	ipv6Status := discovery.DetectIPv6Status(underlay.Name)
	defaultKeepAlive := defaultPersistentKeepaliveSeconds
	telemetry := currentManagedRuntimeTelemetry(app.backend)
	registration := serviceapi.NodeRegistration{
		Version: 1, AgentCLIVersion: Version, PublicKey: publicText, RevocationKey: revocationKey, ListenPort: opts.listenPort, PrimaryInterface: underlay.Name,
		LocalAddresses: underlay.Addresses, PublicEndpoint: publicEndpoint,
		OS:              runtime.GOOS,
		Arch:            runtime.GOARCH,
		AuthType:        managedAuthType(previousMetadataErr == nil && previousMetadata.CLIManaged),
		CLIDeviceID:     managedCLIDeviceID(previousMetadata, previousMetadataErr == nil),
		WireGuardEngine: telemetry.wireGuardEngine, WireGuardBackend: telemetry.wireGuardBackend,
		STUNSocket: telemetry.stunSocket, TermuxAppVersion: telemetry.termuxAppVersion,
		MTU:       platform.EffectiveMTU(0),
		KeepAlive: &defaultKeepAlive,
		IPv6:      &serviceapi.NodeIPv6Status{PrimaryInterface: ipv6Status.PrimaryInterface, Global: ipv6Status.Global},
	}
	registered, err := client.RegisterNode(ctx, networkID, nodeID, registration)
	if errors.Is(err, serviceapi.ErrPublicEndpointConflict) {
		fmt.Fprintf(os.Stderr, "Public endpoint %s is already registered in this network; trying another WireGuard listen port\n", publicEndpoint)
		registered, registration, err = retryPublicEndpointConflict(
			ctx,
			registration,
			func(ctx context.Context, candidate serviceapi.NodeRegistration) (serviceapi.RegisteredNode, error) {
				return client.RegisterNode(ctx, networkID, nodeID, candidate)
			},
			stunprobe.Probe,
			func(port int) error {
				return ensureListenPortAvailable(layout.ConfigDir, layout.StateDir, networkID, port)
			},
		)
		if err == nil {
			opts.listenPort = registration.ListenPort
			publicEndpoint = registration.PublicEndpoint
			fmt.Fprintf(os.Stderr, "Using WireGuard listen port %d with public endpoint %s\n", opts.listenPort, publicEndpoint)
		}
	}
	if err != nil {
		if errors.Is(err, serviceapi.ErrPublicEndpointConflict) {
			return err
		}
		return &joinRemoteRegistrationError{state: "unknown", err: err}
	}
	if err := storeRegisteredCredential(tokenPath, bundle.EnrollmentToken); err != nil {
		return &joinRemoteRegistrationError{state: "registered", err: fmt.Errorf("node was registered but managed service credential could not be saved: %w", err)}
	}
	if err := saveManagedNetworkMetadata(layout.StateDir, managedNetworkMetadata{
		Version: 1, APIURL: bundle.APIURL, NetworkID: networkID, NodeID: nodeID, AllowInsecureHTTP: opts.allowInsecureHTTP,
	}); err != nil {
		return &joinRemoteRegistrationError{state: "registered", err: fmt.Errorf("node was registered but managed enrollment metadata could not be saved: %w", err)}
	}
	address, err := netip.ParseAddr(registered.TunnelAddress)
	prefix, prefixErr := netip.ParsePrefix(network.CIDR)
	if err != nil || prefixErr != nil || !prefix.Contains(address) {
		return &joinRemoteRegistrationError{state: "registered", err: errors.New("service assigned a tunnel address outside the network CIDR")}
	}
	desired := config.Config{Version: 1, Mode: "static", Network: config.Network{ID: network.ID, Name: network.Name, CIDR: network.CIDR}, Interface: config.Interface{PrivateKeyFile: keyPath, Address: []string{address.String() + "/32"}, ListenPort: opts.listenPort}}
	initial, _, err := refreshManagedPeers(managedPeerRefreshOptions{ctx: ctx, client: client, networkID: networkID, nodeID: nodeID, underlay: underlay.Addresses, desired: desired})
	if err != nil {
		return &joinRemoteRegistrationError{state: "registered", err: err}
	}
	if err := persistJoinedNetworkState(layout, bundle, nodeID, opts.allowInsecureHTTP, initial); err != nil {
		return &joinRemoteRegistrationError{state: "registered", err: err}
	}
	if err := json.NewEncoder(app.out).Encode(map[string]any{"state": "registered", "network_id": networkID, "node_id": nodeID, "tunnel_address": registered.TunnelAddress, "peer_count": len(initial.Peers)}); err != nil {
		return &joinRemoteRegistrationError{state: "registered", err: err}
	}
	return nil
}

func validateJoinableNetwork(network serviceapi.NetworkResource) error {
	if network.Kind != "maintenance" {
		return nil
	}
	if network.ParentNetworkID != "" {
		return fmt.Errorf("network %q is a maintenance-only network for %q; join the parent mesh network instead", network.ID, network.ParentNetworkID)
	}
	return fmt.Errorf("network %q is a maintenance-only network and cannot be joined as a regular mesh network", network.ID)
}

func validateSavedCredentialForJoin(path, existing, incoming string, cliManaged bool) error {
	if !cliManaged && !strings.HasPrefix(strings.TrimSpace(existing), "pmcli_") {
		return nil
	}
	return validateSavedManagedCredential(path, incoming)
}

func storeRegisteredCredential(path, credential string) error {
	previous, err := secret.ReadProtectedText(path, maxCredentialFileBytes)
	if err == nil {
		previous = strings.TrimSpace(previous)
		if previous == credential {
			return nil
		}
		if strings.HasPrefix(previous, "pmcli_") || strings.HasPrefix(credential, "pmcli_") {
			return diagnostic.WithResource(errors.New("a different managed CLI credential is already stored for this network"), path, "operation=compare; reason=credential_mismatch")
		}
		if err := secret.ReplaceProtectedText(path, credential); err != nil {
			return diagnostic.WithResource(errors.New("cannot replace registered network credential"), path, "operation=write; reason=credential_update_failed")
		}
		return nil
	}
	if _, statErr := os.Lstat(path); statErr == nil {
		return diagnostic.WithResource(errors.New("existing managed service credential is not readable safely"), path, "operation=read; reason=missing_or_unsafe_file")
	} else if !os.IsNotExist(statErr) {
		return diagnostic.WithResource(errors.New("cannot inspect saved managed service credential"), path, "operation=inspect; reason=credential_path_unavailable")
	}
	if err := saveManagedToken(path, credential); err != nil {
		return diagnostic.WithResource(errors.New("cannot save registered network credential"), path, "operation=write; reason=credential_store_failed")
	}
	return nil
}

func validateSavedManagedCredential(path, expected string) error {
	existing, err := secret.ReadProtectedText(path, maxCredentialFileBytes)
	if err != nil {
		return diagnostic.WithResource(errors.New("existing managed service credential is not readable safely"), path, "operation=read; reason=missing_or_unsafe_file")
	}
	if strings.TrimSpace(existing) != expected {
		return diagnostic.WithResource(errors.New("a different managed service credential is already stored for this network"), path, "operation=compare; reason=credential_mismatch")
	}
	return nil
}

func resolveOrAllocateJoinPort(opts joinOptions, layout paths.Layout, networkID string) (int, error) {
	if !opts.listenPortSet {
		return allocateListenPort(layout.ConfigDir, layout.StateDir, networkID)
	}
	if opts.listenPort < 1 || opts.listenPort > maxUDPPort {
		return 0, errors.New("--listen-port must be between 1 and 65535")
	}
	if err := ensureListenPortAvailable(layout.ConfigDir, layout.StateDir, networkID, opts.listenPort); err != nil {
		return 0, err
	}
	return opts.listenPort, nil
}

func persistJoinedNetworkState(layout paths.Layout, bundle serviceapi.JoinBundle, nodeID string, allowInsecureHTTP bool, initial config.Config) error {
	encoded, err := config.MarshalYAML(initial)
	if err != nil {
		return err
	}
	if err := config.Validate(initial, runtime.GOOS); err != nil {
		return err
	}
	configPath := filepath.Join(layout.ConfigDir, initial.Network.ID+".yaml")
	previousConfig, configExisted, err := readExistingConfigForRollback(configPath)
	if err != nil {
		return err
	}
	if err := writeConfigAndMarkOwned(configPath, encoded, previousConfig, configExisted, func() error {
		return markCLIConfigOwned(layout.StateDir, layout.ConfigDir, initial.Network.ID)
	}); err != nil {
		return err
	}
	if err := storeRegisteredCredential(filepath.Join(layout.StateDir, "managed", initial.Network.ID+".token"), bundle.EnrollmentToken); err != nil {
		return err
	}
	metadata := managedNetworkMetadata{
		Version: 1, APIURL: bundle.APIURL, NetworkID: initial.Network.ID, NodeID: nodeID,
		AllowInsecureHTTP: allowInsecureHTTP,
	}
	if previous, err := readManagedNetworkMetadata(layout.StateDir, initial.Network.ID); err == nil && previous.CLIManaged && previous.NodeID == nodeID && sameServiceEndpoint(previous.APIURL, bundle.APIURL) {
		metadata.CLIManaged = true
		metadata.CLIDeviceID = previous.CLIDeviceID
		metadata.CLICredentialID = previous.CLICredentialID
		metadata.CLIConfigOwned = true
		metadata.CLIKeyOwned = true
	}
	if metadata.CLIManaged && metadata.CLIKeyOwned {
		fingerprint, err := privateKeyFingerprint(filepath.Join(layout.ConfigDir, initial.Network.ID+".key"))
		if err != nil {
			return err
		}
		metadata.CLIKeyFingerprint = fingerprint
	}
	if metadata.CLIManaged && metadata.CLIConfigOwned {
		fingerprint, err := configFileFingerprint(configPath)
		if err != nil {
			return err
		}
		metadata.CLIConfigFingerprint = fingerprint
	}
	return saveManagedNetworkMetadata(layout.StateDir, metadata)
}

func writeConfigAndMarkOwned(path string, data, previous []byte, existed bool, markOwned func() error) error {
	if err := writeConfigFile(path, data); err != nil {
		return errors.New("cannot securely update managed network configuration")
	}
	if err := markOwned(); err != nil {
		return errors.Join(err, restoreConfigAfterJoinFailure(path, previous, existed))
	}
	return nil
}

func readExistingConfigForRollback(path string) ([]byte, bool, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, diagnostic.WithResource(errors.New("cannot inspect existing network configuration"), path, "operation=inspect; reason=config_path_unavailable")
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, false, diagnostic.WithResource(errors.New("existing network configuration is not a regular file"), path, "operation=inspect; reason=unsafe_config_file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false, diagnostic.WithResource(errors.New("cannot read existing network configuration"), path, "operation=read; reason=config_unavailable")
	}
	return data, true, nil
}

func restoreConfigAfterJoinFailure(path string, previous []byte, existed bool) error {
	if !existed {
		return removeManagedFile(path)
	}
	if err := writeConfigFile(path, previous); err != nil {
		return diagnostic.WithResource(errors.New("cannot restore prior network configuration"), path, "operation=rollback; reason=config_restore_failed")
	}
	return nil
}

func readJoinToken(token, tokenFile string, stdin io.Reader) (string, error) {
	if token != "" {
		token = strings.TrimSpace(token)
		if token == "" {
			return "", errEmptyJoinToken
		}
		return token, nil
	}
	reader := stdin
	if tokenFile != "-" {
		file, err := os.Open(tokenFile)
		if err != nil {
			return "", diagnostic.WithResource(errors.New("cannot open join token file; check that the file exists and is readable"), tokenFile, err.Error())
		}
		defer file.Close()
		reader = file
	}
	data, err := io.ReadAll(io.LimitReader(reader, maxCredentialFileBytes+1))
	if err != nil || len(data) > maxCredentialFileBytes {
		if tokenFile != "-" {
			return "", diagnostic.WithResource(errors.New("could not read join token file or token is too large"), tokenFile, "operation=read")
		}
		return "", errors.New("could not read join token from stdin or token is too large")
	}
	token = strings.TrimSpace(string(data))
	if token == "" {
		return "", errEmptyJoinToken
	}
	return token, nil
}

var errEmptyJoinToken = errors.New("join token is empty")

func joinSTUNFallbackMessage() string {
	return "STUN endpoint discovery failed; falling back to LAN candidates only (peers behind restrictive NATs may be unreachable, and STUN alone does not guarantee NAT traversal)"
}

func loadOrGenerateNetworkKey(keyPath string) ([32]byte, string, bool, error) {
	private, err := secret.Load(keyPath)
	created := false
	if err != nil {
		if _, statErr := os.Lstat(keyPath); statErr == nil {
			return [32]byte{}, "", false, err
		}
		private, err = secret.Generate()
		if err != nil {
			return [32]byte{}, "", false, err
		}
		if err := secret.WriteNew(keyPath, private); err != nil {
			return [32]byte{}, "", false, err
		}
		created = true
	}
	public, err := secret.Public(private)
	if err != nil {
		return [32]byte{}, "", false, err
	}
	return private, base64.StdEncoding.EncodeToString(public[:]), created, nil
}

func resolveNodeID(nodeID string) (string, error) {
	if nodeID != "" {
		return nodeID, nil
	}
	hostname, err := os.Hostname()
	if err != nil {
		return "", errors.New("cannot determine hostname for default node ID")
	}
	return defaultNodeID(hostname)
}

func localJoinDirectory(path string) error {
	info, err := os.Stat(path)
	if err != nil || !info.IsDir() {
		return errors.New("agent configuration path is not a directory")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return errors.New("agent configuration directory must not be accessible by group or other users")
	}
	return nil
}

func saveManagedToken(path, token string) error {
	if existing, err := secret.ReadProtectedText(path, maxCredentialFileBytes); err == nil {
		if strings.TrimSpace(existing) == token {
			return nil
		}
		return errors.New("a different managed service credential is already stored")
	} else if _, statErr := os.Lstat(path); statErr == nil {
		return errors.New("existing managed service credential is not readable safely")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return errors.New("cannot create protected managed state directory")
	}
	file, err := secret.CreateProtectedFile(path)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(file, token); err != nil {
		file.Close()
		_ = os.Remove(path)
		return errors.New("cannot save protected service credential")
	}
	if err := file.Sync(); err != nil {
		file.Close()
		_ = os.Remove(path)
		return errors.New("cannot save protected service credential")
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return errors.New("cannot save protected service credential")
	}
	return nil
}

func storeManagedToken(path, token string) error {
	existing, err := secret.ReadProtectedText(path, maxCredentialFileBytes)
	if err == nil {
		if strings.TrimSpace(existing) == token {
			return nil
		}
		return errors.New("a different managed service credential is already stored")
	}
	if _, statErr := os.Lstat(path); statErr == nil {
		return diagnostic.WithResource(errors.New("existing managed service credential is not readable safely"), path, "operation=read; reason=missing_or_unsafe_file")
	} else if !os.IsNotExist(statErr) {
		return diagnostic.WithResource(errors.New("cannot inspect saved managed service credential"), path, statErr.Error())
	}
	return saveManagedToken(path, token)
}
