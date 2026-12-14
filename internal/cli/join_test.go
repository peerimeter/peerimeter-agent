package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/stunprobe"
)

func TestManagedPeerConfigDigestIgnoresPeerOrder(t *testing.T) {
	peers := []config.Peer{
		{Name: "node-b", PublicKey: "key-b", AllowedIPs: []string{"10.0.0.3/32"}, Endpoint: "192.0.2.3:51820"},
		{Name: "node-a", PublicKey: "key-a", AllowedIPs: []string{"10.0.0.2/32"}, Endpoint: "192.0.2.2:51820"},
	}
	reversed := []config.Peer{peers[1], peers[0]}
	if managedPeerConfigDigest(peers, []string{"192.0.2.1/24"}, 25) != managedPeerConfigDigest(reversed, []string{"192.0.2.1/24"}, 25) {
		t.Fatal("peer-list digest changed when peer order changed")
	}
	baseline := managedPeerConfigDigest(peers, []string{"192.0.2.1/24"}, 25)
	if managedPeerConfigDigest(peers, []string{"10.0.0.1/24"}, 25) == baseline || managedPeerConfigDigest(peers, []string{"192.0.2.1/24"}, 0) == baseline {
		t.Fatal("peer-list digest did not change when an endpoint-selection input changed")
	}
}

func TestCacheManagedPeerListRevisionDoesNotRestoreRemovedEnrollment(t *testing.T) {
	stateDir := t.TempDir()
	metadata := managedNetworkMetadata{Version: 1, APIURL: "https://api.example.test", NetworkID: "network-a", NodeID: "node-a", Unregistered: true}
	if err := saveManagedNetworkMetadata(stateDir, metadata); err != nil {
		t.Fatal(err)
	}
	expected := metadata
	expected.Unregistered = false
	if err := cacheManagedPeerListRevision(context.Background(), stateDir, expected, `"etag"`, "digest"); err != nil {
		t.Fatal(err)
	}
	current, err := readManagedNetworkMetadata(stateDir, metadata.NetworkID)
	if err != nil {
		t.Fatal(err)
	}
	if !current.Unregistered || current.PeerListETag != "" || current.PeerListConfigDigest != "" {
		t.Fatalf("cached sync metadata restored the enrollment after leave: %+v", current)
	}
}

func TestCacheManagedPeerListRevisionSkipsReplacedEnrollment(t *testing.T) {
	stateDir := t.TempDir()
	current := managedNetworkMetadata{Version: 1, APIURL: "https://api.example.test", NetworkID: "network-a", NodeID: "new-node"}
	if err := saveManagedNetworkMetadata(stateDir, current); err != nil {
		t.Fatal(err)
	}
	expected := current
	expected.NodeID = "old-node"
	if err := cacheManagedPeerListRevision(context.Background(), stateDir, expected, `"etag"`, "digest"); err != nil {
		t.Fatal(err)
	}
	actual, err := readManagedNetworkMetadata(stateDir, current.NetworkID)
	if err != nil {
		t.Fatal(err)
	}
	if actual.NodeID != current.NodeID || actual.PeerListETag != "" || actual.PeerListConfigDigest != "" {
		t.Fatalf("cached sync metadata changed the replacement enrollment: %+v", actual)
	}
}

func TestEligiblePeerEntriesExcludePeersWithoutUsableEndpoint(t *testing.T) {
	peers := map[string]json.RawMessage{
		"reachable":   json.RawMessage(`{"version":1,"node_id":"reachable","public_key":"key-a","tunnel_address":"10.90.0.2","listen_port":51820,"local_addresses":["192.168.1.20/24"]}`),
		"unreachable": json.RawMessage(`{"version":1,"node_id":"unreachable","public_key":"key-b","tunnel_address":"10.90.0.3","listen_port":51820,"local_addresses":["10.20.0.20/24"]}`),
	}

	entries, routes := eligiblePeerEntries([]string{"192.168.1.10/24"}, peers)
	if len(entries) != 1 || entries[0].id != "reachable" {
		t.Fatalf("eligible entries = %#v, want only reachable peer", entries)
	}
	if entries[0].endpoint != "192.168.1.20:51820" {
		t.Fatalf("endpoint = %q, want LAN endpoint", entries[0].endpoint)
	}
	if !reflect.DeepEqual(routes, []string{"10.90.0.2/32"}) {
		t.Fatalf("routes = %#v, want only configured peer route", routes)
	}
}

func TestWriteConfigAndMarkOwnedRollsBackOnMetadataFailure(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "network.yaml")
	previous := []byte("network: old\n")
	updated := []byte("network: new\n")
	if err := writeConfigFile(path, previous); err != nil {
		t.Fatal(err)
	}
	err := writeConfigAndMarkOwned(path, updated, previous, true, func() error { return errors.New("simulated metadata failure") })
	if err == nil {
		t.Fatal("metadata failure was ignored")
	}
	actual, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(actual, previous) {
		t.Fatalf("configuration after rollback = %q, %v", actual, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	err = writeConfigAndMarkOwned(path, updated, nil, false, func() error { return errors.New("simulated metadata failure") })
	if err == nil {
		t.Fatal("metadata failure for fresh config was ignored")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("fresh configuration remained after rollback: %v", err)
	}
}

func TestJoinDebugIncludesServiceErrorResponse(t *testing.T) {
	const responseBody = `{"error":"node ID is registered with another public key"}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(responseBody))
	}))
	defer server.Close()
	bundle, err := json.Marshal(struct {
		Version         int    `json:"version"`
		APIURL          string `json:"api_url"`
		NetworkID       string `json:"network_id"`
		EnrollmentToken string `json:"enrollment_token"`
	}{Version: 1, APIURL: server.URL, NetworkID: "network-a", EnrollmentToken: "join-secret"})
	if err != nil {
		t.Fatal(err)
	}
	token := base64.RawURLEncoding.EncodeToString(bundle)
	directories := []string{"--config-dir", filepath.Join(t.TempDir(), "config"), "--state-dir", filepath.Join(t.TempDir(), "state"), "--runtime-dir", filepath.Join(t.TempDir(), "runtime")}

	args := append([]string{"join", "--token", token}, directories...)
	code, _, stderr := invoke(t, args...)
	if code == 0 || !strings.Contains(stderr, "service API returned HTTP 409") || strings.Contains(stderr, "node ID is registered") {
		t.Fatalf("join without debug = %d, %q; want sanitized HTTP 409", code, stderr)
	}

	args = append(args, "--debug")
	code, _, stderr = invoke(t, args...)
	if code == 0 || !strings.Contains(stderr, responseBody) || strings.Contains(stderr, "join-secret") {
		t.Fatalf("join with debug = %d, %q; want response JSON without request token", code, stderr)
	}
}

func TestReadJoinTokenSources(t *testing.T) {
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte(" file-token \n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, token, tokenFile, stdin, want string
	}{
		{name: "stdin default", tokenFile: "-", stdin: " stdin-token \n", want: "stdin-token"},
		{name: "token file", tokenFile: file, stdin: "ignored", want: "file-token"},
		{name: "inline token", token: "inline-token", tokenFile: "-", stdin: "ignored", want: "inline-token"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := readJoinToken(test.token, test.tokenFile, bytes.NewBufferString(test.stdin))
			if err != nil || got != test.want {
				t.Fatalf("readJoinToken() = %q, %v; want %q", got, err, test.want)
			}
		})
	}
}

func TestJoinResultUsesConsoleOutputByDefault(t *testing.T) {
	var output bytes.Buffer
	if err := renderResponse(&output, []byte(`{"state":"registered","network_id":"mesh","node_id":"laptop","tunnel_address":"10.0.0.2","peer_count":3}`), false, 80); err != nil {
		t.Fatal(err)
	}
	if got, want := output.String(), "Joined network mesh as laptop (10.0.0.2); 3 peers configured.\n"; got != want {
		t.Fatalf("renderResponse() = %q; want %q", got, want)
	}
}

func TestBrowserEnrollmentRendersPerNetworkPeerCounts(t *testing.T) {
	var output bytes.Buffer
	raw := []byte(`{"state":"registered","networks":[{"network_id":"home-test","node_id":"zeroN6","tunnel_address":"10.0.0.2","peer_count":2},{"network_id":"home-test2","node_id":"zeroN6","tunnel_address":"10.0.0.3","peer_count":1}]}`)
	if err := renderResponse(&output, raw, false, 80); err != nil {
		t.Fatal(err)
	}
	got := output.String()
	for _, want := range []string{
		"Joined network home-test as zeroN6 (10.0.0.2); 2 peers configured.",
		"Joined network home-test2 as zeroN6 (10.0.0.3); 1 peer configured.",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("renderResponse() = %q; want it to contain %q", got, want)
		}
	}
	for _, unwanted := range []string{"Interface", "Listen port", "No peers configured"} {
		if strings.Contains(got, unwanted) {
			t.Errorf("renderResponse() = %q; must not contain %q", got, unwanted)
		}
	}
}

func TestBrowserEnrollmentRendersSkippedNetworkRecoveryAction(t *testing.T) {
	var output bytes.Buffer
	raw := []byte(`{"state":"registered","networks":[{"network_id":"api-network","node_id":"agent","tunnel_address":"10.0.0.2","peer_count":1}],"skipped_networks":["token-network"],"locally_active_without_sync":["old-network"],"pending_without_sync":["pending-network"],"action_required":"run leave --local-only before rejoining; reuse the existing node ID"}`)
	if err := renderResponse(&output, raw, false, 80); err != nil {
		t.Fatal(err)
	}
	got := output.String()
	for _, want := range []string{
		"Skipped approved networks; existing local credentials and configuration were preserved: token-network.",
		"Active networks omitted from the new credential scope; local enrollment remains without sync: old-network.",
		"Pending networks omitted from the new credential scope: pending-network.",
		"Action required: run leave --local-only before rejoining; reuse the existing node ID",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("renderResponse() = %q; want it to contain %q", got, want)
		}
	}
}

func TestDefaultNodeIDDropsLocalDomainSuffix(t *testing.T) {
	id, err := defaultNodeID("zero-m5-max.localdomain")
	if err != nil || id != "zero-m5-max" {
		t.Fatalf("defaultNodeID() = %q, %v; want zero-m5-max", id, err)
	}
	id, err = defaultNodeID("workstation")
	if err != nil || id != "workstation" {
		t.Fatalf("defaultNodeID() = %q, %v; want workstation", id, err)
	}
	if _, err := defaultNodeID(".localdomain"); err == nil {
		t.Fatal("empty hostname after suffix removal was accepted")
	}
}

func TestJoinInvalidTokenDoesNotLeakTokenOrFieldNamesInDebug(t *testing.T) {
	wire := `{"version":1,"api_url":"https://api.example","network_id":"mesh-a","enrollment_token":"SECRET-JOIN-TOKEN","ATTACKER_CONTROLLED_FIELD":true}`
	token := base64.RawURLEncoding.EncodeToString([]byte(wire))
	code, _, stderr := invoke(t, "join", "--debug", "--token", token, "--config-dir", filepath.Join(t.TempDir(), "config"), "--state-dir", filepath.Join(t.TempDir(), "state"), "--runtime-dir", filepath.Join(t.TempDir(), "runtime"))
	if code == 0 {
		t.Fatal("join with invalid token unexpectedly succeeded")
	}
	for _, secret := range []string{"SECRET-JOIN-TOKEN", "ATTACKER_CONTROLLED_FIELD", token} {
		if strings.Contains(stderr, secret) {
			t.Fatalf("join --debug leaked %q in stderr: %q", secret, stderr)
		}
	}
}

func TestSTUNFailureMessagesExplainLANFallbackAndNATLimit(t *testing.T) {
	msg := joinSTUNFallbackMessage()
	if !strings.Contains(msg, "LAN candidates") || !strings.Contains(msg, "does not guarantee NAT traversal") {
		t.Fatalf("joinSTUNFallbackMessage() = %q", msg)
	}
	previous := probeSTUN
	defer func() { probeSTUN = previous }()
	probeSTUN = func(_ context.Context, _ int, _ string) (stunprobe.Result, error) {
		return stunprobe.Result{}, errors.New("udp timeout")
	}
	code, _, stderr := invoke(t, "stun", "--json")
	if code == 0 || !strings.Contains(stderr, "does not guarantee NAT traversal") || !strings.Contains(stderr, "udp timeout") {
		t.Fatalf("stun failure = %d %q", code, stderr)
	}
	probeSTUN = func(_ context.Context, _ int, _ string) (stunprobe.Result, error) {
		return stunprobe.Result{}, context.Canceled
	}
	code, _, stderr = invoke(t, "stun", "--json")
	if code == 0 || strings.Contains(stderr, "check outbound UDP connectivity") {
		t.Fatalf("canceled stun should not report network advice: %d %q", code, stderr)
	}
}

func TestJoinRejectsExplicitWhitespaceTokenWithoutBrowserFallback(t *testing.T) {
	code, _, stderr := invoke(t, "join", "--token", " ", "--api-url", "https://api.example")
	if code == 0 || !strings.Contains(stderr, "explicit --token cannot be empty") {
		t.Fatalf("join with whitespace --token = %d %q", code, stderr)
	}
}
