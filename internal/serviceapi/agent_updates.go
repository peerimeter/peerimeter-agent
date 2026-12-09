package serviceapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/config"
)

const agentUpdateProofDomain = "peerimeter-agent-update-v1"

var stableAgentReleaseTag = regexp.MustCompile(`^v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$`)
var safeAgentUpdateError = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

type AgentUpdateJob struct {
	ID                         string     `json:"id"`
	Version                    int        `json:"version"`
	Attempt                    int        `json:"attempt"`
	NetworkID                  string     `json:"network_id"`
	NodeID                     string     `json:"node_id"`
	ReleaseTag                 string     `json:"release_tag"`
	OS                         string     `json:"os"`
	Arch                       string     `json:"arch"`
	ArtifactSHA256             string     `json:"artifact_sha256"`
	State                      string     `json:"state"`
	ProtectionMode             string     `json:"protection_mode,omitempty"`
	RetainMaintenanceOnSuccess bool       `json:"retain_maintenance_on_success,omitempty"`
	BastionNodeID              string     `json:"bastion_node_id,omitempty"`
	ExpiresAt                  time.Time  `json:"expires_at"`
	QueuedAt                   time.Time  `json:"queued_at"`
	ClaimedAt                  time.Time  `json:"claimed_at"`
	UpdatedAt                  time.Time  `json:"updated_at"`
	MaintenanceLastHandshake   *time.Time `json:"maintenance_last_handshake_at,omitempty"`
	MainLastHandshake          *time.Time `json:"main_last_handshake_at,omitempty"`
	ResultVersion              string     `json:"result_version,omitempty"`
	RequestedBy                string     `json:"requested_by,omitempty"`
}

type AgentUpdateReport struct {
	JobID                    string
	Attempt                  int
	ReleaseTag               string
	State                    string
	SafeError                string
	ResultVersion            string
	MaintenanceLastHandshake *time.Time
	MainLastHandshake        *time.Time
}

type agentUpdateProof struct {
	Version                  int        `json:"version"`
	Attempt                  int        `json:"attempt"`
	OccurredAt               time.Time  `json:"occurred_at"`
	Nonce                    string     `json:"nonce"`
	Signature                string     `json:"signature"`
	State                    string     `json:"state,omitempty"`
	SafeError                string     `json:"error,omitempty"`
	ResultVersion            string     `json:"result_version,omitempty"`
	MaintenanceLastHandshake *time.Time `json:"maintenance_last_handshake_at,omitempty"`
	MainLastHandshake        *time.Time `json:"main_last_handshake_at,omitempty"`
}

func (c *Client) ClaimAgentUpdate(ctx context.Context, networkID, nodeID, osName, arch string, privateKey ed25519.PrivateKey) (*AgentUpdateJob, error) {
	if !config.ValidIdentifier(networkID) || !config.ValidIdentifier(nodeID) || !validOptionalRuntimeLabel(osName) || !validOptionalRuntimeLabel(arch) || osName == "" || arch == "" || len(privateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("agent update claim parameters are invalid")
	}
	if !SupportsRemoteAgentUpdate(osName, arch) {
		return nil, errors.New("remote agent updates are unsupported on this platform")
	}
	proof, _, err := makeAgentUpdateProof("claim", http.MethodPost, networkID, nodeID, "", 0, "", "", "", nil, nil, privateKey)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(proof)
	if err != nil {
		return nil, errors.New("could not encode agent update claim proof")
	}
	path := agentUpdateBasePath(networkID, nodeID) + "/claim"
	data, err := c.requestProof(ctx, http.MethodPost, path, body)
	if err != nil {
		return nil, err
	}
	var response struct {
		Version int             `json:"version"`
		Job     *AgentUpdateJob `json:"job"`
	}
	if err := json.Unmarshal(data, &response); err != nil || response.Version != 1 {
		return nil, c.responseBodyError("service returned an invalid agent update claim", data)
	}
	if response.Job == nil {
		return nil, nil
	}
	if !validAgentUpdateJob(*response.Job, networkID, nodeID, osName, arch) {
		return nil, c.responseBodyError("service returned an invalid agent update job", data)
	}
	return response.Job, nil
}

func SupportsRemoteAgentUpdate(osName, arch string) bool {
	if arch != "amd64" && arch != "arm64" {
		return false
	}
	switch osName {
	case "linux", "darwin", "windows":
		return true
	default:
		return false
	}
}

func (c *Client) ReportAgentUpdate(ctx context.Context, networkID, nodeID string, report AgentUpdateReport, privateKey ed25519.PrivateKey) error {
	if !config.ValidIdentifier(networkID) || !config.ValidIdentifier(nodeID) || validateAgentUpdateReport(report) != nil || len(privateKey) != ed25519.PrivateKeySize {
		return errors.New("agent update status report is invalid")
	}
	proof, _, err := makeAgentUpdateProof("report", http.MethodPut, networkID, nodeID, report.JobID, report.Attempt, report.State, report.SafeError, report.ResultVersion, report.MaintenanceLastHandshake, report.MainLastHandshake, privateKey)
	if err != nil {
		return err
	}
	proof.State = report.State
	proof.SafeError = report.SafeError
	proof.ResultVersion = report.ResultVersion
	proof.MaintenanceLastHandshake = report.MaintenanceLastHandshake
	proof.MainLastHandshake = report.MainLastHandshake
	body, err := json.Marshal(proof)
	if err != nil {
		return errors.New("could not encode agent update status proof")
	}
	path := agentUpdateBasePath(networkID, nodeID) + "/" + url.PathEscape(report.JobID) + "/status"
	_, err = c.requestProof(ctx, http.MethodPut, path, body)
	return err
}

func validateAgentUpdateReport(report AgentUpdateReport) error {
	if !config.ValidIdentifier(report.JobID) || report.Attempt <= 0 || !stableAgentReleaseTag.MatchString(report.ReleaseTag) ||
		!validAgentUpdateState(report.State) || !validSafeAgentUpdateError(report.SafeError) {
		return errors.New("agent update status report is invalid")
	}
	if report.State == "succeeded" && report.ResultVersion != report.ReleaseTag || report.State != "succeeded" && report.ResultVersion != "" {
		return errors.New("agent update result version does not match its state")
	}
	return nil
}

func makeAgentUpdateProof(operation, method, networkID, nodeID, jobID string, attempt int, state, safeError, resultVersion string, maintHS, mainHS *time.Time, privateKey ed25519.PrivateKey) (agentUpdateProof, []byte, error) {
	var nonceBytes [16]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		return agentUpdateProof{}, nil, errors.New("could not generate agent update proof nonce")
	}
	occurredAt := time.Now().UTC()
	nonce := base64.RawURLEncoding.EncodeToString(nonceBytes[:])
	fields := []string{
		agentUpdateProofDomain, operation, method, networkID, nodeID, jobID, strconv.Itoa(attempt),
		state, safeError, resultVersion, occurredAt.Format(time.RFC3339Nano), nonce,
	}
	if maintHS != nil || mainHS != nil {
		maintTS, mainTS := "", ""
		if maintHS != nil {
			maintTS = maintHS.UTC().Format(time.RFC3339Nano)
		}
		if mainHS != nil {
			mainTS = mainHS.UTC().Format(time.RFC3339Nano)
		}
		fields = append(fields, maintTS, mainTS)
	}
	message := []byte(strings.Join(fields, "\n"))
	proof := agentUpdateProof{
		Version: 1, Attempt: attempt, OccurredAt: occurredAt, Nonce: nonce,
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, message)),
	}
	return proof, message, nil
}

func validAgentUpdateJob(job AgentUpdateJob, networkID, nodeID, osName, arch string) bool {
	return config.ValidIdentifier(job.ID) && job.Version == 1 && job.Attempt > 0 && job.NetworkID == networkID && job.NodeID == nodeID &&
		stableAgentReleaseTag.MatchString(job.ReleaseTag) && job.OS == osName && job.Arch == arch &&
		validSHA256Digest(job.ArtifactSHA256) && job.State == "downloading" && !job.ExpiresAt.IsZero() &&
		!job.QueuedAt.IsZero() && !job.ClaimedAt.IsZero() && !job.UpdatedAt.IsZero()
}

func validAgentUpdateState(state string) bool {
	switch state {
	case "maintenance_starting", "awaiting_maintenance_handshake", "awaiting_maintenance_ssh",
		"downloading", "verifying", "installing", "restarting",
		"awaiting_main_handshake", "awaiting_main_ssh", "maintenance_retained", "released",
		"succeeded", "failed", "rolled_back":
		return true
	default:
		return false
	}
}

// MaintenancePeerConfig describes a peer in the companion maintenance network.
type MaintenancePeerConfig struct {
	NodeID              string   `json:"node_id"`
	PublicKey           string   `json:"public_key"`
	TunnelAddress       string   `json:"tunnel_address"`
	AllowedIPs          []string `json:"allowed_ips"`
	Endpoint            string   `json:"endpoint,omitempty"`
	LocalAddresses      []string `json:"local_addresses,omitempty"`
	PersistentKeepalive int      `json:"persistent_keepalive"`
	Bastion             bool     `json:"bastion,omitempty"`
}

// MaintenanceConfig describes the node's companion maintenance network config.
type MaintenanceConfig struct {
	Version              int                     `json:"version"`
	NetworkID            string                  `json:"network_id"`
	MaintenanceNetworkID string                  `json:"maintenance_network_id"`
	CIDR                 string                  `json:"cidr"`
	NodeID               string                  `json:"node_id"`
	TunnelAddress        string                  `json:"tunnel_address"`
	ListenPort           int                     `json:"listen_port,omitempty"`
	Bastion              bool                    `json:"bastion,omitempty"`
	DesiredState         string                  `json:"desired_state,omitempty"`
	Peers                []MaintenancePeerConfig `json:"peers"`
}

// GetMaintenanceConfig fetches the service-provisioned maintenance config for nodeID.
func (c *Client) GetMaintenanceConfig(ctx context.Context, networkID, nodeID string) (MaintenanceConfig, error) {
	if !config.ValidIdentifier(networkID) || !config.ValidIdentifier(nodeID) {
		return MaintenanceConfig{}, errors.New("networkID and nodeID are required")
	}
	path := "/api/v1/networks/" + url.PathEscape(networkID) + "/nodes/" + url.PathEscape(nodeID) + "/maintenance-config"
	data, err := c.request(ctx, http.MethodGet, path, nil)
	if err != nil {
		return MaintenanceConfig{}, err
	}
	var cfg MaintenanceConfig
	if err := json.Unmarshal(data, &cfg); err != nil || cfg.Version != 1 || cfg.TunnelAddress == "" {
		return MaintenanceConfig{}, c.responseBodyError("service returned an invalid maintenance configuration", data)
	}
	return cfg, nil
}

func validSafeAgentUpdateError(value string) bool {
	return value == "" || safeAgentUpdateError.MatchString(value)
}

func validSHA256Digest(value string) bool {
	if !strings.HasPrefix(value, "sha256:") || len(value) != len("sha256:")+hex.EncodedLen(32) {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(value, "sha256:"))
	return err == nil
}

func agentUpdateBasePath(networkID, nodeID string) string {
	return "/api/v1/networks/" + url.PathEscape(networkID) + "/nodes/" + url.PathEscape(nodeID) + "/agent-updates"
}

func (c *Client) requestProof(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	if c.token == "" || c.http == nil {
		return nil, errors.New("service API client is not configured")
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("could not create signed agent update request")
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	response, err := c.http.Do(req)
	if err != nil {
		return nil, c.requestFailure(err, method, path, 0)
	}
	defer response.Body.Close()
	if method == http.MethodPut && (response.StatusCode == http.StatusNoContent || response.StatusCode == http.StatusOK) {
		return nil, nil
	}
	if method == http.MethodPost && response.StatusCode == http.StatusOK {
		data, err := io.ReadAll(io.LimitReader(response.Body, maxConfigSize+1))
		if err != nil || len(data) > maxConfigSize || !validConfig(data) {
			return nil, c.responseBodyError("service returned an invalid agent update claim", data)
		}
		return data, nil
	}
	return nil, c.responseError(response, method, path, 0)
}
