package serviceapi

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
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
		ID: "job-1", Version: 1, NetworkID: "net-a", NodeID: "node-a", ReleaseTag: "v1.2.3",
		OS: "linux", Arch: "amd64", ArtifactSHA256: "sha256:" + strings.Repeat("a", 64), State: "downloading",
		ExpiresAt: now.Add(time.Hour), QueuedAt: now.Add(-time.Minute), ClaimedAt: now.Add(-time.Second), UpdatedAt: now,
	}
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
				assertAgentUpdateProof(t, proof, publicKey, "claim", http.MethodPost, "net-a", "node-a", "", "", "", "")
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(struct {
				Version int            `json:"version"`
				Job     AgentUpdateJob `json:"job"`
			}{Version: 1, Job: job})
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/networks/net-a/nodes/node-a/agent-updates/job-1/status":
			var proof agentUpdateProof
			if err := json.NewDecoder(r.Body).Decode(&proof); err != nil {
				t.Errorf("decode report proof: %v", err)
			} else {
				assertAgentUpdateProof(t, proof, publicKey, "report", http.MethodPut, "net-a", "node-a", "job-1", "succeeded", "", "v1.2.3")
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
	if claimed == nil || claimed.ID != job.ID || claimed.ArtifactSHA256 != job.ArtifactSHA256 {
		t.Fatalf("unexpected claimed job: %+v", claimed)
	}
	if err := client.ReportAgentUpdate(context.Background(), "net-a", "node-a", AgentUpdateReport{
		JobID: job.ID, ReleaseTag: job.ReleaseTag, State: "succeeded", ResultVersion: job.ReleaseTag,
	}, privateKey); err != nil {
		t.Fatal(err)
	}
}

func assertAgentUpdateProof(t *testing.T, proof agentUpdateProof, publicKey ed25519.PublicKey, operation, method, networkID, nodeID, jobID, state, safeError, resultVersion string) {
	t.Helper()
	nonce, err := base64.RawURLEncoding.DecodeString(proof.Nonce)
	if err != nil || len(nonce) != 16 {
		t.Fatalf("nonce = %q, err=%v", proof.Nonce, err)
	}
	signature, err := base64.StdEncoding.Strict().DecodeString(proof.Signature)
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}
	message := strings.Join([]string{
		agentUpdateProofDomain, operation, method, networkID, nodeID, jobID, state, safeError,
		resultVersion, proof.OccurredAt.UTC().Format(time.RFC3339Nano), proof.Nonce,
	}, "\n")
	if !ed25519.Verify(publicKey, []byte(message), signature) {
		t.Fatalf("signature did not cover canonical payload %q", message)
	}
	if proof.Version != 1 || proof.OccurredAt.Location() != time.UTC || time.Since(proof.OccurredAt) > 2*time.Minute {
		t.Fatalf("invalid signed timestamp/version: %+v", proof)
	}
	if proof.State != state || proof.SafeError != safeError || proof.ResultVersion != resultVersion {
		t.Fatalf("status fields = state %q safe_error %q result_version %q", proof.State, proof.SafeError, proof.ResultVersion)
	}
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
	if err := validateAgentUpdateReport(AgentUpdateReport{JobID: "job-1", ReleaseTag: "v1.2.3", State: "succeeded", ResultVersion: "v1.2.2"}); err == nil {
		t.Fatal("accepted a success report for a different version")
	}
}
