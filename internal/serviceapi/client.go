// Package serviceapi implements the version 1 JSON API used by peerimeter-service.
package serviceapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
	"github.com/peerimeter/peerimeter-agent/internal/revocation"
)

const maxConfigSize = 1 << 20
const maxBundleSize = 8 << 10
const maxServiceAPIRetries = 5
const serviceAPIRetryBaseDelay = 250 * time.Millisecond

var ErrPublicEndpointConflict = errors.New("public endpoint is already registered by another node in this network")
var ErrEnrollmentTokenRejected = errors.New("Peerimeter Service rejected this device's credential; authorize the device again or get a fresh join token and run 'peerimeter-agent join'")
var ErrServiceAccessDenied = errors.New("Peerimeter Service denied this request; verify this device has access to the selected network")
var ErrSelfUnregistrationUnavailable = errors.New("service cannot verify this node's self-unregistration key; an administrator must remove the old node before rejoining")
var ErrRevocationKeyConflict = errors.New("the existing node registration has no self-unregistration key; an administrator must remove the old node before rejoining")
var ErrNodeRegistrationRouteUnavailable = errors.New("node registration route is unavailable")
var ErrNotFound = errors.New("service resource not found")

// JoinBundle is the decoded Base64URL JSON token returned by the service.
// enrollment_token is scoped to the bundle's network by the service.
type JoinBundle struct {
	Version         int    `json:"version"`
	APIURL          string `json:"api_url"`
	NetworkID       string `json:"network_id"`
	EnrollmentToken string `json:"enrollment_token"`
}

type PeerSet struct {
	Version int                        `json:"version"`
	Peers   map[string]json.RawMessage `json:"peers"`
}

type NetworkResource struct {
	Version         int    `json:"version"`
	ID              string `json:"id"`
	Name            string `json:"name"`
	CIDR            string `json:"cidr"`
	Kind            string `json:"kind,omitempty"`
	ParentNetworkID string `json:"parent_network_id,omitempty"`
}

type NodeIPv6Status struct {
	PrimaryInterface bool `json:"primary_interface"`
	Global           bool `json:"global"`
}

type NodeRegistration struct {
	Version                  int                `json:"version"`
	AgentCLIVersion          string             `json:"agent_cli_version,omitempty"`
	PublicKey                string             `json:"public_key"`
	RevocationKey            string             `json:"revocation_key,omitempty"`
	ListenPort               int                `json:"listen_port"`
	PrimaryInterface         string             `json:"primary_interface"`
	InterfaceName            string             `json:"interface_name,omitempty"`
	LocalAddresses           []string           `json:"local_addresses"`
	PublicEndpoint           string             `json:"public_endpoint,omitempty"`
	EndpointCandidate        *EndpointCandidate `json:"endpoint_candidate,omitempty"`
	OS                       string             `json:"os,omitempty"`
	Arch                     string             `json:"arch,omitempty"`
	AuthType                 string             `json:"auth_type,omitempty"`
	CLIDeviceID              string             `json:"cli_device_id,omitempty"`
	AgentUpdateSupported     bool               `json:"agent_update_supported"`
	WireGuardEngine          string             `json:"wireguard_engine,omitempty"`
	WireGuardBackend         string             `json:"wireguard_backend,omitempty"`
	STUNSocket               string             `json:"stun_socket,omitempty"`
	TermuxAppVersion         string             `json:"termux_app_version,omitempty"`
	MTU                      int                `json:"mtu,omitempty"`
	KeepAlive                *int               `json:"keepalive,omitempty"`
	IPv6                     *NodeIPv6Status    `json:"ipv6,omitempty"`
	HostsFileManaged         *bool              `json:"hosts_file_managed,omitempty"`
	MaintenancePublicKey     string             `json:"maintenance_public_key,omitempty"`
	MaintenanceInterfaceName string             `json:"maintenance_interface_name,omitempty"`
	MaintenanceEndpoint      string             `json:"maintenance_endpoint,omitempty"`
	MaintenanceListenPort    int                `json:"maintenance_listen_port,omitempty"`
	MaintenanceActive        *bool              `json:"maintenance_active,omitempty"`
}

type NodeConfig struct {
	Version   int    `json:"version"`
	Name      string `json:"name,omitempty"`
	Notes     string `json:"notes,omitempty"`
	MTU       int    `json:"mtu,omitempty"`
	KeepAlive *int   `json:"keepalive,omitempty"`
}

type RegisteredNode struct {
	NodeID            string             `json:"node_id"`
	TunnelAddress     string             `json:"tunnel_address"`
	EndpointCandidate *EndpointCandidate `json:"endpoint_candidate,omitempty"`
}

type CLICredentialRotation struct {
	Version      int      `json:"version"`
	CredentialID string   `json:"credential_id"`
	NetworkIDs   []string `json:"network_ids"`
}

// DecodeJoinToken validates and decodes an unpadded Base64URL join token.
func DecodeJoinToken(token string) (JoinBundle, error) {
	return DecodeJoinTokenWithInsecureHTTP(token, false)
}

// DecodeJoinTokenWithInsecureHTTP optionally permits plain HTTP API URLs for
// explicitly configured local or development services. HTTPS remains required
// unless allowInsecureHTTP is true.
func DecodeJoinTokenWithInsecureHTTP(token string, allowInsecureHTTP bool) (JoinBundle, error) {
	var bundle JoinBundle
	if len(token) == 0 || len(token) > maxBundleSize*2 {
		return bundle, errors.New("join token is empty or too large")
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(data) > maxBundleSize {
		return bundle, diagnostic.WithResource(errors.New("join token is invalid; copy a fresh token from the Peerimeter dashboard and try again"), "join token", "operation=decode; reason="+joinTokenDecodeReason(err, len(data) > maxBundleSize))
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&bundle); err != nil {
		return JoinBundle{}, diagnostic.WithResource(errors.New("join token is incomplete or invalid; copy a fresh token from the Peerimeter dashboard and try again"), "join token", "operation=decode; reason="+joinTokenJSONDecodeReason(err))
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return JoinBundle{}, diagnostic.WithResource(errors.New("join token must contain exactly one JSON object"), "join token", "operation=decode; reason="+joinTokenJSONDecodeReason(err))
	}
	if bundle.Version != 1 || !validAPIToken(bundle.EnrollmentToken) || !config.ValidIdentifier(bundle.NetworkID) {
		return JoinBundle{}, errors.New("join token has an unsupported version or missing API token or network ID")
	}
	u, err := url.Parse(bundle.APIURL)
	if err != nil {
		return JoinBundle{}, errors.New("join token api_url is invalid")
	}
	localHTTP := u.Scheme == "http" && isLoopbackHost(u.Hostname())
	allowedScheme := u.Scheme == "https" || localHTTP || (allowInsecureHTTP && u.Scheme == "http")
	if !allowedScheme || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(bundle.APIURL, "#") || u.Opaque != "" {
		return JoinBundle{}, errors.New("join token api_url must be an absolute HTTPS URL, or HTTP to localhost or a loopback IP (or HTTP with --allow-insecure-http), without credentials, query or fragment")
	}
	if port := u.Port(); port != "" {
		portNumber, err := strconv.Atoi(port)
		if err != nil || portNumber < 1 || portNumber > 65535 {
			return JoinBundle{}, errors.New("join token api_url is invalid")
		}
	}
	bundle.APIURL = strings.TrimRight(bundle.APIURL, "/")
	return bundle, nil
}

func joinTokenDecodeReason(err error, tooLarge bool) string {
	if tooLarge {
		return "decoded token exceeds the size limit"
	}
	if err != nil {
		return err.Error()
	}
	return "invalid encoding"
}

func joinTokenJSONDecodeReason(err error) string {
	if err == nil {
		return "additional JSON value"
	}
	var syntaxErr *json.SyntaxError
	if errors.As(err, &syntaxErr) {
		return fmt.Sprintf("invalid JSON at byte %d", syntaxErr.Offset)
	}
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &typeErr) {
		return fmt.Sprintf("invalid JSON value at byte %d", typeErr.Offset)
	}
	if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
		return "incomplete JSON"
	}
	return "invalid JSON structure"
}

func isLoopbackHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "localhost" {
		return true
	}
	address, err := netip.ParseAddr(host)
	return err == nil && address.IsLoopback()
}

func validAPIToken(token string) bool {
	if len(token) == 0 || len(token) > 4096 {
		return false
	}
	for i := 0; i < len(token); i++ {
		if token[i] < 0x21 || token[i] > 0x7e {
			return false
		}
	}
	return true
}

// Client calls the service with the shared API token from a validated bundle.
type Client struct {
	baseURL string
	token   string
	http    *http.Client
	debug   bool
}

func New(bundle JoinBundle) *Client {
	return NewWithDebug(bundle, false)
}

// NewWithDebug enables response details for failed HTTP requests.
func NewWithDebug(bundle JoinBundle, debug bool) *Client {
	return newClientWithDebug(bundle, newAPIHTTPClient(bundle.APIURL), debug)
}

func newHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func newAPIHTTPClient(apiURL string) *http.Client {
	client := newHTTPClient()
	u, err := url.Parse(apiURL)
	if err != nil || u.Scheme != "http" || !isLoopbackHost(u.Hostname()) {
		return client
	}
	client.Transport = &http.Transport{
		DialContext: dialLoopbackContext,
	}
	return client
}

func dialLoopbackContext(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	if !isLoopbackRemoteAddress(conn.RemoteAddr()) {
		_ = conn.Close()
		return nil, errors.New("localhost HTTP API resolved to a non-loopback address")
	}
	return conn, nil
}

func isLoopbackRemoteAddress(address net.Addr) bool {
	remote, ok := address.(*net.TCPAddr)
	return ok && remote.IP.IsLoopback()
}

func newClient(bundle JoinBundle, client *http.Client) *Client {
	return newClientWithDebug(bundle, client, false)
}

func newClientWithDebug(bundle JoinBundle, client *http.Client, debug bool) *Client {
	return &Client{baseURL: strings.TrimRight(bundle.APIURL, "/"), token: bundle.EnrollmentToken, http: client, debug: debug}
}

func (c *Client) GetNetwork(ctx context.Context, networkID string) (NetworkResource, error) {
	if !config.ValidIdentifier(networkID) {
		return NetworkResource{}, errors.New("network ID is invalid")
	}
	data, err := c.request(ctx, http.MethodGet, "/api/v1/networks/"+url.PathEscape(networkID), nil)
	if err != nil {
		return NetworkResource{}, err
	}
	var result NetworkResource
	if err := json.Unmarshal(data, &result); err != nil || result.ID != networkID || !validNetworkResource(result) {
		return NetworkResource{}, c.responseBodyError("service returned an invalid network", data)
	}
	return result, nil
}

func (c *Client) RotateCLICredential(ctx context.Context, networkID, rotationID, newCredential string) (CLICredentialRotation, error) {
	if _, err := hex.DecodeString(rotationID); !config.ValidIdentifier(networkID) || len(rotationID) != 24 || err != nil || !validCLICredentialToken(newCredential) {
		return CLICredentialRotation{}, errors.New("CLI credential rotation request is invalid")
	}
	body, err := json.Marshal(struct {
		Version       int    `json:"version"`
		RotationID    string `json:"rotation_id"`
		NewCredential string `json:"new_credential"`
	}{Version: 1, RotationID: rotationID, NewCredential: newCredential})
	if err != nil {
		return CLICredentialRotation{}, errors.New("could not encode CLI credential rotation request")
	}
	path := "/api/v1/networks/" + url.PathEscape(networkID) + "/cli/credentials/rotate"
	data, err := c.request(ctx, http.MethodPost, path, body)
	if err != nil {
		return CLICredentialRotation{}, err
	}
	var result CLICredentialRotation
	if err := json.Unmarshal(data, &result); err != nil || result.Version != 1 || !config.ValidIdentifier(result.CredentialID) || len(result.NetworkIDs) == 0 {
		return CLICredentialRotation{}, c.responseBodyError("service returned an invalid CLI credential rotation", data)
	}
	seen := make(map[string]bool, len(result.NetworkIDs))
	includesNetwork := false
	for _, id := range result.NetworkIDs {
		if !config.ValidIdentifier(id) || seen[id] {
			return CLICredentialRotation{}, c.responseBodyError("service returned an invalid CLI credential rotation", data)
		}
		seen[id] = true
		includesNetwork = includesNetwork || id == networkID
	}
	if !includesNetwork {
		return CLICredentialRotation{}, c.responseBodyError("service returned an invalid CLI credential rotation", data)
	}
	return result, nil
}

func validCLICredentialToken(token string) bool {
	const prefix = "pmcli_"
	if len(token) != len(prefix)+43 || !strings.HasPrefix(token, prefix) {
		return false
	}
	for _, char := range token[len(prefix):] {
		if !(char >= 'A' && char <= 'Z' || char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '_' || char == '-') {
			return false
		}
	}
	return true
}

func validNetworkResource(n NetworkResource) bool {
	prefix, err := netip.ParsePrefix(n.CIDR)
	validKind := n.Kind == "" || n.Kind == "mesh" || n.Kind == "maintenance"
	validParent := n.ParentNetworkID == "" || config.ValidIdentifier(n.ParentNetworkID)
	return n.Version == 1 && config.ValidIdentifier(n.ID) && strings.TrimSpace(n.Name) != "" && len(n.Name) <= 128 && validKind && validParent && err == nil && prefix.Addr().Is4() && prefix == prefix.Masked() && prefix.Bits() >= 8 && prefix.Bits() <= 30 && config.IsPrivateIPv4Prefix(prefix)
}

// PullPeers returns the other node documents registered for a network.
func (c *Client) PullPeers(ctx context.Context, networkID, nodeID string) (PeerSet, error) {
	if !config.ValidIdentifier(networkID) || !config.ValidIdentifier(nodeID) {
		return PeerSet{}, errors.New("network or node ID is invalid")
	}
	return c.pullPeerSet(ctx, "/api/v1/networks/"+url.PathEscape(networkID)+"/nodes/"+url.PathEscape(nodeID)+"/peers")
}

// PullPeersConditional reuses an ETag from a previous peer-list response when available.
func (c *Client) PullPeersConditional(ctx context.Context, networkID, nodeID, etag string) (PeerSet, string, bool, error) {
	if c.token == "" || c.http == nil {
		return PeerSet{}, "", false, errors.New("service API client is not configured")
	}
	if !config.ValidIdentifier(networkID) || !config.ValidIdentifier(nodeID) {
		return PeerSet{}, "", false, errors.New("network or node ID is invalid")
	}
	path := "/api/v1/networks/" + url.PathEscape(networkID) + "/nodes/" + url.PathEscape(nodeID) + "/peers"
	var headers http.Header
	if etag != "" {
		headers = http.Header{"If-None-Match": []string{etag}}
	}
	res, retries, err := c.doWithRetryHeaders(ctx, http.MethodGet, path, nil, headers)
	if err != nil {
		return PeerSet{}, "", false, c.requestFailure(err, http.MethodGet, path, retries)
	}
	defer res.Body.Close()
	responseETag := res.Header.Get("ETag")
	if res.StatusCode == http.StatusNotModified {
		return PeerSet{}, responseETag, true, nil
	}
	if res.StatusCode != http.StatusOK {
		return PeerSet{}, "", false, c.responseError(res, http.MethodGet, path, retries)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, maxConfigSize+1))
	if err != nil || len(data) > maxConfigSize || !validPeerSet(data) {
		return PeerSet{}, "", false, c.responseBodyError("service returned an invalid peer list", data)
	}
	var result PeerSet
	if err := json.Unmarshal(data, &result); err != nil || result.Version != 1 || result.Peers == nil {
		return PeerSet{}, "", false, c.responseBodyError("service returned an invalid peer list", data)
	}
	return result, responseETag, false, nil
}

// GetNodeConfig fetches per-node settings stored on the service, if any.
func (c *Client) GetNodeConfig(ctx context.Context, networkID, nodeID string) (NodeConfig, bool, error) {
	if !config.ValidIdentifier(networkID) || !config.ValidIdentifier(nodeID) {
		return NodeConfig{}, false, errors.New("network ID and node ID are invalid")
	}
	data, err := c.request(ctx, http.MethodGet, "/api/v1/networks/"+url.PathEscape(networkID)+"/nodes/"+url.PathEscape(nodeID)+"/config", nil)
	if errors.Is(err, ErrNotFound) {
		return NodeConfig{}, false, nil
	}
	if err != nil {
		return NodeConfig{}, false, err
	}
	var cfg NodeConfig
	if err := json.Unmarshal(data, &cfg); err != nil || cfg.Version != 1 {
		return NodeConfig{}, false, c.responseBodyError("service returned an invalid node configuration", data)
	}
	return cfg, true, nil
}

// PullNetworkPeers returns every registered node document, including the
// caller. It is used to retain this node's last known public endpoint when
// STUN cannot bind the WireGuard listen port during a sync.
func (c *Client) PullNetworkPeers(ctx context.Context, networkID string) (PeerSet, error) {
	if !config.ValidIdentifier(networkID) {
		return PeerSet{}, errors.New("network ID is invalid")
	}
	return c.pullPeerSet(ctx, "/api/v1/networks/"+url.PathEscape(networkID)+"/peers")
}

// GetNodeRegistration fetches only the caller's registered node document.
func (c *Client) GetNodeRegistration(ctx context.Context, networkID, nodeID string) (json.RawMessage, error) {
	if !config.ValidIdentifier(networkID) || !config.ValidIdentifier(nodeID) {
		return nil, errors.New("network or node ID is invalid")
	}
	path := "/api/v1/networks/" + url.PathEscape(networkID) + "/nodes/" + url.PathEscape(nodeID) + "/registration"
	if c.token == "" || c.http == nil {
		return nil, errors.New("service API client is not configured")
	}
	res, retries, err := c.doWithRetry(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, c.requestFailure(err, http.MethodGet, path, retries)
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotFound || res.StatusCode == http.StatusMethodNotAllowed {
		return nil, ErrNodeRegistrationRouteUnavailable
	}
	if res.StatusCode != http.StatusOK {
		return nil, c.responseError(res, http.MethodGet, path, retries)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, maxConfigSize+1))
	if err != nil || len(data) > maxConfigSize || !validConfig(data) {
		return nil, c.responseBodyError("service returned an invalid node registration", data)
	}
	return json.RawMessage(data), nil
}

func (c *Client) pullPeerSet(ctx context.Context, path string) (PeerSet, error) {
	data, err := c.request(ctx, http.MethodGet, path, nil)
	if err != nil {
		return PeerSet{}, err
	}
	if !validPeerSet(data) {
		return PeerSet{}, c.responseBodyError("service returned an invalid peer list", data)
	}
	var result PeerSet
	if err := json.Unmarshal(data, &result); err != nil || result.Version != 1 || result.Peers == nil {
		return PeerSet{}, c.responseBodyError("service returned an invalid peer list", data)
	}
	return result, nil
}

func (c *Client) RegisterNode(ctx context.Context, networkID, nodeID string, registration NodeRegistration) (RegisteredNode, error) {
	if !config.ValidIdentifier(networkID) || !config.ValidIdentifier(nodeID) || !validNodeRegistration(registration) {
		return RegisteredNode{}, errors.New("node registration is invalid")
	}
	body, err := json.Marshal(registration)
	if err != nil {
		return RegisteredNode{}, errors.New("could not encode node registration")
	}
	data, err := c.request(ctx, http.MethodPut, "/api/v1/networks/"+url.PathEscape(networkID)+"/nodes/"+url.PathEscape(nodeID)+"/registration", body)
	if err != nil {
		return RegisteredNode{}, err
	}
	var result RegisteredNode
	if err := json.Unmarshal(data, &result); err != nil || result.NodeID != nodeID {
		return RegisteredNode{}, c.responseBodyError("service returned an invalid registration", data)
	}
	address, err := netip.ParseAddr(result.TunnelAddress)
	if err != nil || !address.Is4() || !address.IsPrivate() {
		return RegisteredNode{}, c.responseBodyError("service returned an invalid tunnel address", data)
	}
	return result, nil
}

func (c *Client) UnregisterNode(ctx context.Context, networkID, nodeID string, privateKey ed25519.PrivateKey) error {
	if !config.ValidIdentifier(networkID) || !config.ValidIdentifier(nodeID) || len(privateKey) != ed25519.PrivateKeySize {
		return errors.New("self-unregistration request is invalid")
	}
	message, err := revocation.Message(networkID, nodeID)
	if err != nil {
		return err
	}
	body, err := json.Marshal(struct {
		Version   int    `json:"version"`
		Signature string `json:"signature"`
	}{Version: 1, Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, message))})
	if err != nil {
		return errors.New("could not encode self-unregistration proof")
	}
	path := "/api/v1/networks/" + url.PathEscape(networkID) + "/nodes/" + url.PathEscape(nodeID) + "/registration"
	_, err = c.request(ctx, http.MethodDelete, path, body)
	if err != nil {
		return fmt.Errorf("cannot unregister node from service: %w", err)
	}
	return nil
}

func validNodeRegistration(registration NodeRegistration) bool {
	key, err := base64.StdEncoding.Strict().DecodeString(registration.PublicKey)
	if registration.Version != 1 || err != nil || !validRegistrationPublicKey(registration.PublicKey, key) {
		return false
	}
	if registration.RevocationKey != "" {
		revocationPublicKey, decodeErr := base64.StdEncoding.Strict().DecodeString(registration.RevocationKey)
		if decodeErr != nil || len(revocationPublicKey) != ed25519.PublicKeySize || config.IsAllZeroKey(revocationPublicKey) || base64.StdEncoding.EncodeToString(revocationPublicKey) != registration.RevocationKey {
			return false
		}
	}
	if registration.ListenPort < 1 || registration.ListenPort > 65535 {
		return false
	}
	if !validOptionalRuntimeLabel(registration.Arch) {
		return false
	}
	if !validOptionalRuntimeLabel(registration.WireGuardEngine) || !validOptionalRuntimeLabel(registration.WireGuardBackend) || !validOptionalRuntimeLabel(registration.STUNSocket) || !validOptionalRuntimeVersion(registration.TermuxAppVersion) {
		return false
	}
	if !validAuthType(registration.AuthType) {
		return false
	}
	if registration.AuthType == "cli_credential" && !validCLIProofDeviceID(registration.CLIDeviceID) || registration.AuthType != "cli_credential" && registration.CLIDeviceID != "" {
		return false
	}
	if strings.TrimSpace(registration.PrimaryInterface) == "" || len(registration.PrimaryInterface) > 64 {
		return false
	}
	if len(registration.LocalAddresses) == 0 || len(registration.LocalAddresses) > 16 {
		return false
	}
	for _, raw := range registration.LocalAddresses {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || !validRegistrationPrefix(prefix) {
			return false
		}
	}
	if registration.PublicEndpoint != "" {
		endpoint, err := netip.ParseAddrPort(registration.PublicEndpoint)
		if err != nil || endpoint.Port() == 0 || !endpoint.Addr().IsGlobalUnicast() || endpoint.Addr().Zone() != "" || endpoint.Addr().Is4In6() {
			return false
		}
	}
	return true
}

func validOptionalRuntimeVersion(value string) bool {
	if len(value) > 64 || strings.TrimSpace(value) != value {
		return false
	}
	for _, char := range value {
		if char < 0x20 || char > 0x7e {
			return false
		}
	}
	return true
}

func validAuthType(value string) bool {
	return value == "" || value == "enrollment_token" || value == "cli_credential"
}

func validCLIProofDeviceID(value string) bool {
	if len(value) < 43 || len(value) > 128 {
		return false
	}
	for _, char := range value {
		if !(char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || strings.ContainsRune("._~-", char)) {
			return false
		}
	}
	return true
}

func validOptionalRuntimeLabel(value string) bool {
	if value == "" {
		return true
	}
	if len(value) > 64 || strings.TrimSpace(value) != value {
		return false
	}
	for _, char := range value {
		if !(char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '-' || char == '_') {
			return false
		}
	}
	return true
}

func validRegistrationPublicKey(raw string, key []byte) bool {
	return len(key) == 32 && !config.IsAllZeroKey(key) && base64.StdEncoding.EncodeToString(key) == raw
}

func validRegistrationPrefix(prefix netip.Prefix) bool {
	addr := prefix.Addr()
	return prefix.Bits() > 0 && addr.IsGlobalUnicast() && !addr.IsLinkLocalUnicast() && !addr.IsLoopback() && !addr.IsMulticast() && !addr.IsUnspecified() && !addr.Is4In6()
}

func (c *Client) request(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	if c.token == "" || c.http == nil {
		return nil, errors.New("service API client is not configured")
	}
	if len(body) > maxConfigSize {
		return nil, errors.New("configuration exceeds 1 MiB")
	}
	if body != nil && !validConfig(body) {
		return nil, errors.New("configuration must be a JSON object with version 1")
	}
	res, retries, err := c.doWithRetry(ctx, method, path, body)
	if err != nil {
		return nil, c.requestFailure(err, method, path, retries)
	}
	defer res.Body.Close()
	if method == http.MethodPut && res.StatusCode == http.StatusNoContent {
		return nil, nil
	}
	if method == http.MethodDelete && res.StatusCode == http.StatusNoContent {
		return nil, nil
	}
	if method == http.MethodPut && res.StatusCode == http.StatusOK {
		data, err := io.ReadAll(io.LimitReader(res.Body, maxConfigSize+1))
		if err != nil || len(data) > maxConfigSize || !validConfig(data) {
			return nil, c.responseBodyError("service returned an invalid registration", data)
		}
		return data, nil
	}
	if method == http.MethodGet && res.StatusCode == http.StatusOK {
		data, err := io.ReadAll(io.LimitReader(res.Body, maxConfigSize+1))
		if err != nil || len(data) > maxConfigSize || (!validConfig(data) && !validPeerSet(data)) {
			return nil, c.responseBodyError("service returned an invalid configuration", data)
		}
		return data, nil
	}
	if method == http.MethodPost && res.StatusCode == http.StatusOK {
		data, err := io.ReadAll(io.LimitReader(res.Body, maxConfigSize+1))
		if err != nil || len(data) > maxConfigSize || !validConfig(data) {
			return nil, c.responseBodyError("service returned an invalid CLI credential rotation", data)
		}
		return data, nil
	}
	return nil, c.responseError(res, method, path, retries)
}

func (c *Client) doWithRetry(ctx context.Context, method, path string, body []byte) (*http.Response, int, error) {
	return c.doWithRetryHeaders(ctx, method, path, body, nil)
}

func (c *Client) doWithRetryHeaders(ctx context.Context, method, path string, body []byte, headers http.Header) (*http.Response, int, error) {
	for retry := 0; ; retry++ {
		req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bytes.NewReader(body))
		if err != nil {
			return nil, retry, errors.New("could not create service API request")
		}
		req.Header.Set("Authorization", "Bearer "+c.token)
		for name, values := range headers {
			for _, value := range values {
				req.Header.Add(name, value)
			}
		}
		if syncID := syncIDFromContext(ctx); syncID != "" {
			req.Header.Set("X-Peerimeter-Sync-ID", syncID)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}

		response, err := c.http.Do(req)
		if err != nil {
			if retry >= maxServiceAPIRetries || !retryableTransportError(ctx, err) {
				return nil, retry, err
			}
			if err := waitForServiceAPIRetry(ctx, retry); err != nil {
				return nil, retry + 1, err
			}
			continue
		}
		if retry >= maxServiceAPIRetries || !retryableStatus(response.StatusCode) {
			return response, retry, nil
		}
		_ = response.Body.Close()
		if err := waitForServiceAPIRetry(ctx, retry); err != nil {
			return nil, retry + 1, err
		}
	}
}

func retryableTransportError(ctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return false
	}
	if errors.Is(err, io.EOF) {
		return true
	}
	var operationError *net.OpError
	if errors.As(err, &operationError) {
		return true
	}
	var networkError net.Error
	return errors.As(err, &networkError) && (networkError.Timeout() || networkError.Temporary())
}

func retryableStatus(status int) bool {
	return status == http.StatusRequestTimeout || status == http.StatusTooManyRequests ||
		status == http.StatusInternalServerError || status == http.StatusBadGateway ||
		status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout
}

func waitForServiceAPIRetry(ctx context.Context, retry int) error {
	delay := serviceAPIRetryBaseDelay * time.Duration(1<<retry)
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (c *Client) requestFailure(err error, method, path string, retries int) error {
	message := "could not reach Peerimeter Service; check the service URL and network, then try again"
	if errors.Is(err, context.Canceled) {
		message = "service API request was cancelled"
	} else if errors.Is(err, context.DeadlineExceeded) {
		message = "Peerimeter Service request timed out; check the service URL and network, then try again"
	}
	requestErr := errors.New(message)
	if !c.debug {
		return requestErr
	}
	detail := fmt.Sprintf("method=%s; failure=%s; retries=%d", method, serviceRequestFailureKind(err), retries)
	return diagnostic.WithResource(requestErr, c.sanitizedRequestURL(path), detail)
}

func (c *Client) responseError(response *http.Response, method, path string, retries int) error {
	message := fmt.Sprintf("service API returned HTTP %d", response.StatusCode)
	if retries > 0 {
		message += fmt.Sprintf(" after %d retries", retries)
	}
	if response.StatusCode == http.StatusNotFound {
		if !c.debug {
			return ErrNotFound
		}
		detail := fmt.Sprintf("method=%s; status=%d; retries=%d", method, response.StatusCode, retries)
		return diagnostic.WithResource(ErrNotFound, c.sanitizedRequestURL(path), detail)
	}
	if response.StatusCode == http.StatusUnauthorized {
		if !c.debug {
			return ErrEnrollmentTokenRejected
		}
		detail := fmt.Sprintf("method=%s; status=%d; retries=%d", method, response.StatusCode, retries)
		return diagnostic.WithResource(ErrEnrollmentTokenRejected, c.sanitizedRequestURL(path), detail)
	}
	if response.StatusCode == http.StatusForbidden {
		if !c.debug {
			return ErrServiceAccessDenied
		}
		detail := fmt.Sprintf("method=%s; status=%d; retries=%d", method, response.StatusCode, retries)
		return diagnostic.WithResource(ErrServiceAccessDenied, c.sanitizedRequestURL(path), detail)
	}
	if response.StatusCode == http.StatusConflict {
		data, err := io.ReadAll(io.LimitReader(response.Body, maxConfigSize+1))
		var problem struct {
			Code string `json:"code"`
		}
		if err == nil && len(data) <= maxConfigSize && json.Unmarshal(data, &problem) == nil && problem.Code == "public_endpoint_conflict" {
			if c.debug {
				return fmt.Errorf("%w: %s", ErrPublicEndpointConflict, c.responseBodyError(message, data))
			}
			return ErrPublicEndpointConflict
		}
		if err == nil && method == http.MethodDelete && json.Unmarshal(data, &problem) == nil && problem.Code == "self_unregistration_unavailable" {
			return ErrSelfUnregistrationUnavailable
		}
		if err == nil && method == http.MethodPut && json.Unmarshal(data, &problem) == nil && problem.Code == "revocation_key_conflict" {
			return ErrRevocationKeyConflict
		}
		response.Body = io.NopCloser(bytes.NewReader(data))
	}
	if response.StatusCode == http.StatusNotFound && method == http.MethodDelete {
		return ErrSelfUnregistrationUnavailable
	}
	if !c.debug {
		return errors.New(message)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxConfigSize+1))
	if err != nil {
		return fmt.Errorf("%s (cannot read response body: %w)", message, err)
	}
	return c.responseBodyError(message, data)
}

func (c *Client) sanitizedRequestURL(path string) string {
	base, err := url.Parse(c.baseURL)
	if err != nil {
		return ""
	}
	base.User = nil
	base.RawQuery = ""
	base.ForceQuery = false
	base.Fragment = ""
	base.RawFragment = ""
	base.RawPath = ""
	base.Path = strings.TrimRight(base.Path, "/") + path
	return base.String()
}

func serviceRequestFailureKind(err error) string {
	switch {
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, io.EOF):
		return "unexpected_eof"
	}
	var dnsError *net.DNSError
	if errors.As(err, &dnsError) {
		return "dns_error"
	}
	var networkError net.Error
	if errors.As(err, &networkError) && (networkError.Timeout() || networkError.Temporary()) {
		return "temporary_network_error"
	}
	var operationError *net.OpError
	if errors.As(err, &operationError) {
		return "network_operation_error"
	}
	return "transport_error"
}

func (c *Client) responseBodyError(message string, data []byte) error {
	if !c.debug {
		return errors.New(message)
	}
	if len(data) > maxConfigSize {
		return fmt.Errorf("%s (response body exceeds 1 MiB debug limit)", message)
	}
	body := strings.TrimSpace(string(data))
	if body == "" {
		return errors.New(message)
	}
	body = redactTokenFromJSON(body, c.token)
	return fmt.Errorf("%s: %s", message, body)
}

func redactTokenFromJSON(body, token string) string {
	if !json.Valid([]byte(body)) {
		return redactTokenFromText(body, token)
	}
	var value any
	decoder := json.NewDecoder(strings.NewReader(body))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil {
		return redactTokenFromText(body, token)
	}
	encoded, err := json.Marshal(redactJSONValue(value, token))
	if err == nil {
		return string(encoded)
	}
	return redactTokenFromText(body, token)
}

func redactJSONValue(value any, token string) any {
	switch value := value.(type) {
	case string:
		return strings.ReplaceAll(value, token, "[REDACTED]")
	case json.Number:
		if value.String() == token {
			return "[REDACTED]"
		}
		return value
	case []any:
		for index, item := range value {
			value[index] = redactJSONValue(item, token)
		}
		return value
	case map[string]any:
		redacted := make(map[string]any, len(value))
		for key, item := range value {
			redactedKey := strings.ReplaceAll(key, token, "[REDACTED]")
			redacted[redactedKey] = redactJSONValue(item, token)
		}
		return redacted
	default:
		return value
	}
}

func redactTokenFromText(value, token string) string {
	value = strings.ReplaceAll(value, token, "[REDACTED]")
	if token == "" {
		return value
	}
	encodedToken, err := json.Marshal(token)
	if err == nil && len(encodedToken) >= 2 {
		value = strings.ReplaceAll(value, string(encodedToken[1:len(encodedToken)-1]), "[REDACTED]")
	}
	return value
}

func validPeerSet(data []byte) bool {
	var value struct {
		Version int                        `json:"version"`
		Peers   map[string]json.RawMessage `json:"peers"`
	}
	if err := json.Unmarshal(data, &value); err != nil || value.Version != 1 || value.Peers == nil {
		return false
	}
	for id, document := range value.Peers {
		if !config.ValidIdentifier(id) || !validConfig(document) {
			return false
		}
	}
	return true
}

func validConfig(data []byte) bool {
	var value map[string]json.RawMessage
	if !json.Valid(data) || json.Unmarshal(data, &value) != nil || value == nil {
		return false
	}
	var version int
	return json.Unmarshal(value["version"], &version) == nil && version == 1
}
