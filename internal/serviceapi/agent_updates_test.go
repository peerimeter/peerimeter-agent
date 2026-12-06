package serviceapi

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestClaimAndReportAgentUpdateUseNodeBoundProof(t *testing.T) {
	seed := sha256.Sum256([]byte("agent update proof test key"))
	privateKey := ed25519.NewKeyFromSeed(seed[:])
	publicKey := privateKey.Public().(ed25519.PublicKey)
	now := time.Now().UTC()
	job := AgentUpdateJob{
		ID: "job-1", Version: 1, Attempt: 1, NetworkID: "net-a", NodeID: "node-a", ReleaseTag: "v1.2.3",
		OS: "linux", Arch: "amd64", ArtifactSHA256: "sha256:" + strings.Repeat("a", 64), State: "downloading",
		ExpiresAt: now.Add(time.Hour), QueuedAt: now.Add(-time.Minute), ClaimedAt: now.Add(-time.Second), UpdatedAt: now,
	}
	reportStates := make(chan string, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer managed-token" {
			t.Errorf("Authorization header = %q", got)
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/networks/net-a/nodes/node-a/agent-updates/claim":
			var proof agentUpdateProof
			if err := json.NewDecoder(r.Body).Decode(&proof); err != nil {
				t.Errorf("decode claim proof: %v", err)
			} else {
				if err := assertAgentUpdateProof(proof, publicKey, "claim", http.MethodPost, "net-a", "node-a", "", 0, "", "", ""); err != nil {
					t.Errorf("invalid claim proof: %v", err)
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(struct {
				Version int            `json:"version"`
				Job     AgentUpdateJob `json:"job"`
			}{Version: 1, Job: job})
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/networks/net-a/nodes/node-a/agent-updates/job-1/status":
			var raw map[string]any
			if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
				t.Errorf("decode report proof: %v", err)
				reportStates <- "decode_error"
			} else {
				encoded, _ := json.Marshal(raw)
				var proof agentUpdateProof
				_ = json.Unmarshal(encoded, &proof)
				reportStates <- proof.State
				if proof.State == "failed" {
					if raw["error"] != "update_failed" || raw["safe_error"] != nil {
						t.Errorf("failure report JSON keys = %#v, want error and no safe_error", raw)
					}
					if err := assertAgentUpdateProof(proof, publicKey, "report", http.MethodPut, "net-a", "node-a", "job-1", 1, "failed", "update_failed", ""); err != nil {
						t.Errorf("invalid failed report proof: %v", err)
					}
				} else {
					if err := assertAgentUpdateProof(proof, publicKey, "report", http.MethodPut, "net-a", "node-a", "job-1", 1, "succeeded", "", "v1.2.3"); err != nil {
						t.Errorf("invalid success report proof: %v", err)
					}
				}
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client := newClient(JoinBundle{APIURL: server.URL, EnrollmentToken: "managed-token"}, server.Client())

	claimed, err := client.ClaimAgentUpdate(context.Background(), "net-a", "node-a", "linux", "amd64", privateKey)
	if err != nil {
		t.Fatal(err)
	}
	if claimed == nil || claimed.ID != job.ID || claimed.ArtifactSHA256 != job.ArtifactSHA256 || claimed.Attempt != job.Attempt {
		t.Fatalf("unexpected claimed job: %+v", claimed)
	}
	if err := client.ReportAgentUpdate(context.Background(), "net-a", "node-a", AgentUpdateReport{
		JobID: job.ID, Attempt: claimed.Attempt, ReleaseTag: job.ReleaseTag, State: "failed", SafeError: "update_failed",
	}, privateKey); err != nil {
		t.Fatal(err)
	}
	if err := client.ReportAgentUpdate(context.Background(), "net-a", "node-a", AgentUpdateReport{
		JobID: job.ID, Attempt: claimed.Attempt, ReleaseTag: job.ReleaseTag, State: "succeeded", ResultVersion: job.ReleaseTag,
	}, privateKey); err != nil {
		t.Fatal(err)
	}
	states := []string{<-reportStates, <-reportStates}
	if states[0] != "failed" || states[1] != "succeeded" {
		t.Fatalf("report states = %v, want [failed succeeded]", states)
	}
}

func assertAgentUpdateProof(proof agentUpdateProof, publicKey ed25519.PublicKey, operation, method, networkID, nodeID, jobID string, attempt int, state, safeError, resultVersion string) error {
	nonce, err := base64.RawURLEncoding.DecodeString(proof.Nonce)
	if err != nil || len(nonce) != 16 {
		return fmt.Errorf("nonce = %q, err=%v", proof.Nonce, err)
	}
	signature, err := base64.StdEncoding.Strict().DecodeString(proof.Signature)
	if err != nil {
		return fmt.Errorf("decode signature: %w", err)
	}
	message := strings.Join([]string{
		agentUpdateProofDomain, operation, method, networkID, nodeID, jobID, strconv.Itoa(attempt), state, safeError,
		resultVersion, proof.OccurredAt.UTC().Format(time.RFC3339Nano), proof.Nonce,
	}, "\n")
	if !ed25519.Verify(publicKey, []byte(message), signature) {
		return fmt.Errorf("signature did not cover canonical payload %q", message)
	}
	if proof.Version != 1 || proof.Attempt != attempt || proof.OccurredAt.Location() != time.UTC || time.Since(proof.OccurredAt) > 2*time.Minute {
		return fmt.Errorf("invalid signed timestamp/version: %+v", proof)
	}
	if proof.State != state || proof.SafeError != safeError || proof.ResultVersion != resultVersion {
		return fmt.Errorf("status fields = state %q error %q result_version %q", proof.State, proof.SafeError, proof.ResultVersion)
	}
	return nil
}

func TestClaimAgentUpdateReturnsNoWork(t *testing.T) {
	seed := sha256.Sum256([]byte("agent update no work key"))
	privateKey := ed25519.NewKeyFromSeed(seed[:])
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"version":1,"job":null}`)
	}))
	defer server.Close()
	client := newClient(JoinBundle{APIURL: server.URL, EnrollmentToken: "managed-token"}, server.Client())
	job, err := client.ClaimAgentUpdate(context.Background(), "net-a", "node-a", "linux", "amd64", privateKey)
	if err != nil || job != nil {
		t.Fatalf("claim with no work = %+v, %v", job, err)
	}
}

func TestAgentUpdateClientRejectsUnsupportedPlatformsAndInvalidJobs(t *testing.T) {
	for _, target := range []struct{ os, arch string }{{"android", "arm64"}, {"linux", "386"}, {"windows", "arm"}} {
		if SupportsRemoteAgentUpdate(target.os, target.arch) {
			t.Errorf("supported unsupported target %s/%s", target.os, target.arch)
		}
	}
	if !SupportsRemoteAgentUpdate("darwin", "arm64") || !SupportsRemoteAgentUpdate("windows", "amd64") {
		t.Fatal("rejected a supported desktop target")
	}
	if validSafeAgentUpdateError("raw service error") || validSafeAgentUpdateError("../../path") || validSafeAgentUpdateError("Upper") {
		t.Fatal("accepted unsafe update error text")
	}
	if err := validateAgentUpdateReport(AgentUpdateReport{JobID: "job-1", Attempt: 1, ReleaseTag: "v1.2.3", State: "succeeded", ResultVersion: "v1.2.2"}); err == nil {
		t.Fatal("accepted a success report for a different version")
	}
}
