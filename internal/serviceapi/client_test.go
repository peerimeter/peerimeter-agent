package serviceapi

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
)

func TestDecodeJoinToken(t *testing.T) {
	wire, _ := json.Marshal(JoinBundle{Version: 1, APIURL: "https://api.example/prefix/", NetworkID: "mesh-a", EnrollmentToken: "secret-key"})
	bundle, err := DecodeJoinToken(base64.RawURLEncoding.EncodeToString(wire))
	if err != nil {
		t.Fatal(err)
	}
	if bundle.APIURL != "https://api.example/prefix" || bundle.NetworkID != "mesh-a" || bundle.EnrollmentToken != "secret-key" {
		t.Fatalf("unexpected bundle: %+v", bundle)
	}
}

func TestDecodeJoinTokenAllowsLocalHTTPByDefault(t *testing.T) {
	for _, apiURL := range []string{"http://localhost:8080/api", "http://LOCALHOST.:8080/api", "http://127.0.0.1:8080/api", "http://[::1]:8080/api"} {
		wire, _ := json.Marshal(JoinBundle{Version: 1, APIURL: apiURL, NetworkID: "mesh-a", EnrollmentToken: "secret-key"})
		if _, err := DecodeJoinToken(base64.RawURLEncoding.EncodeToString(wire)); err != nil {
			t.Errorf("default join token decoding rejected loopback URL %q: %v", apiURL, err)
		}
	}
	for _, host := range []string{"service.localhost", "127.0.0.2.example", "api.example"} {
		if isLoopbackHost(host) {
			t.Errorf("treated non-loopback hostname %q as a local endpoint", host)
		}
	}
}

func TestDecodeJoinTokenAllowsRemoteHTTPOnlyWhenExplicitlyEnabled(t *testing.T) {
	wire, _ := json.Marshal(JoinBundle{Version: 1, APIURL: "http://api.example/prefix/", NetworkID: "mesh-a", EnrollmentToken: "secret-key"})
	token := base64.RawURLEncoding.EncodeToString(wire)
	if _, err := DecodeJoinToken(token); err == nil {
		t.Fatal("default join token decoding accepted remote HTTP")
	}
	bundle, err := DecodeJoinTokenWithInsecureHTTP(token, true)
	if err != nil {
		t.Fatal(err)
	}
	if bundle.APIURL != "http://api.example/prefix" {
		t.Fatalf("unexpected HTTP API URL: %q", bundle.APIURL)
	}
}

func TestLocalHTTPClientBypassesProxyAndUsesLoopback(t *testing.T) {
	var proxyCalled atomic.Bool
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxyCalled.Store(true)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxy.Close()

	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer test-secret" {
			t.Errorf("Authorization = %q", got)
		}
		_, _ = io.WriteString(w, `{"version":1,"id":"mesh-a","name":"mesh","cidr":"10.90.0.0/24"}`)
	}))
	defer api.Close()
	parsed, err := url.Parse(api.URL)
	if err != nil {
		t.Fatal(err)
	}

	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("http_proxy", proxy.URL)
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")
	client := New(JoinBundle{APIURL: "http://localhost:" + parsed.Port(), EnrollmentToken: "test-secret"})
	if _, err := client.GetNetwork(context.Background(), "mesh-a"); err != nil {
		t.Fatal(err)
	}
	if proxyCalled.Load() {
		t.Fatal("localhost API request was sent through the configured proxy")
	}
}

func TestLocalHTTPClientRejectsNonLoopbackResolvedAddress(t *testing.T) {
	for _, test := range []struct {
		address net.Addr
		want    bool
	}{
		{address: &net.TCPAddr{IP: net.ParseIP("127.0.0.1")}, want: true},
		{address: &net.TCPAddr{IP: net.ParseIP("::1")}, want: true},
		{address: &net.TCPAddr{IP: net.ParseIP("192.0.2.10")}, want: false},
		{address: &net.UDPAddr{IP: net.ParseIP("127.0.0.1")}, want: false},
	} {
		if got := isLoopbackRemoteAddress(test.address); got != test.want {
			t.Errorf("isLoopbackRemoteAddress(%v) = %v; want %v", test.address, got, test.want)
		}
	}
}

func TestDecodeJoinTokenRejectsInvalidBundles(t *testing.T) {
	for _, wire := range []string{
		`{"version":2,"api_url":"https://api.example","network_id":"mesh-a","enrollment_token":"SECRET-TOKEN-MATERIAL"}`,
		`{"version":1,"api_url":"http://api.example","network_id":"mesh-a","enrollment_token":"SECRET-TOKEN-MATERIAL"}`,
		`{"version":1,"api_url":"https://user:pass@api.example","network_id":"mesh-a","enrollment_token":"SECRET-TOKEN-MATERIAL"}`,
		`{"version":1,"api_url":"https://api.example?key=secret","network_id":"mesh-a","enrollment_token":"SECRET-TOKEN-MATERIAL"}`,
		`{"version":1,"api_url":"https://api.example?","network_id":"mesh-a","enrollment_token":"SECRET-TOKEN-MATERIAL"}`,
		`{"version":1,"api_url":"https://api.example/#","network_id":"mesh-a","enrollment_token":"SECRET-TOKEN-MATERIAL"}`,
		`{"version":1,"api_url":"https://api.example:99999","network_id":"mesh-a","enrollment_token":"SECRET-TOKEN-MATERIAL"}`,
		`{"version":1,"api_url":"https://api.example","network_id":"mesh-a","enrollment_token":""}`,
		`{"version":1,"api_url":"https://api.example","network_id":"mesh-a","enrollment_token":"bad SECRET-TOKEN-MATERIAL"}`,
		`{"version":1,"api_url":"https://api.example","network_id":"mesh-a","enrollment_token":"SECRET-TOKEN-MATERIAL","ATTACKER_FIELD_NAME":true}`,
		`{"version":1,"api_url":"https://api.example","network_id":"mesh-a","enrollment_token":"SECRET-TOKEN-MATERIAL"} {}`,
	} {
		token := base64.RawURLEncoding.EncodeToString([]byte(wire))
		if _, err := DecodeJoinToken(token); err == nil {
			t.Errorf("accepted invalid bundle %s", wire)
		} else {
			if !strings.HasPrefix(err.Error(), "join token ") {
				t.Errorf("DecodeJoinToken(%s) error = %q; want standardized 'join token ' prefix", wire, err)
			}
			if strings.Contains(err.Error(), "SECRET-TOKEN-MATERIAL") || strings.Contains(err.Error(), "ATTACKER_FIELD_NAME") || strings.Contains(err.Error(), token) {
				t.Errorf("DecodeJoinToken(%s) leaked sensitive or attacker-controlled text: %q", wire, err)
			}
		}
	}
	if _, err := DecodeJoinToken("not a SECRET-TOKEN-MATERIAL"); err == nil || strings.Contains(err.Error(), "SECRET-TOKEN-MATERIAL") {
		t.Fatalf("malformed base64url error = %v; should fail without echoing token", err)
	}
}

func TestDecodeJoinTokenRetainsSafeDecodeDiagnostics(t *testing.T) {
	for _, test := range []struct {
		name   string
		token  string
		want   string
		secret string
	}{
		{name: "base64", token: "not a token", want: "operation=decode; reason=illegal base64 data"},
		{name: "json", token: base64.RawURLEncoding.EncodeToString([]byte(`{"credential-value":true}`)), want: "operation=decode; reason=invalid JSON structure", secret: "credential-value"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := DecodeJoinToken(test.token)
			if err == nil || strings.Contains(err.Error(), test.token) {
				t.Fatalf("decode error leaked token or was nil: %v", err)
			}
			resource, detail, ok := diagnostic.Resource(err)
			if !ok || resource != "join token" || !strings.HasPrefix(detail, test.want) {
				t.Fatalf("decode diagnostic = %q, %q, %v; want reason prefix %q", resource, detail, ok, test.want)
			}
			if test.secret != "" && (strings.Contains(err.Error(), test.secret) || strings.Contains(detail, test.secret)) {
				t.Fatalf("decode output leaked an unknown field name: error=%v detail=%q", err, detail)
			}
		})
	}
}

func TestPullPeersUsesEnrollmentAuthorization(t *testing.T) {
	var calls int
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if got := r.Header.Get("Authorization"); got != "Bearer test-secret" {
			t.Errorf("Authorization = %q", got)
		}
		if r.URL.Path != "/api/v1/networks/net-a/nodes/node-a/peers" || r.Method != http.MethodGet {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		_, _ = io.WriteString(w, `{"version":1,"peers":{"node-b":{"version":1,"public_key":"def"}}}`)
	}))
	defer server.Close()
	client := newClient(JoinBundle{APIURL: server.URL, EnrollmentToken: "test-secret"}, server.Client())
	peers, err := client.PullPeers(context.Background(), "net-a", "node-a")
	if err != nil || peers.Peers["node-b"] == nil || calls != 1 {
		t.Fatalf("peer response=%+v calls=%d err=%v", peers, calls, err)
	}
}

func TestPullPeersConditionalUsesETagAndAcceptsNotModified(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			if got := r.Header.Get("If-None-Match"); got != "" {
				t.Errorf("initial If-None-Match = %q, want empty", got)
			}
			w.Header().Set("ETag", `"peer-list-1"`)
			_, _ = io.WriteString(w, `{"version":1,"peers":{}}`)
			return
		}
		if got := r.Header.Get("If-None-Match"); got != `"peer-list-1"` {
			t.Errorf("If-None-Match = %q", got)
		}
		w.Header().Set("ETag", `"peer-list-1"`)
		w.WriteHeader(http.StatusNotModified)
	}))
	defer server.Close()
	client := newClient(JoinBundle{APIURL: server.URL, EnrollmentToken: "test-secret"}, server.Client())
	peers, etag, notModified, err := client.PullPeersConditional(context.Background(), "net-a", "node-a", "")
	if err != nil || notModified || etag != `"peer-list-1"` || peers.Peers == nil {
		t.Fatalf("initial pull peers=%+v etag=%q notModified=%t err=%v", peers, etag, notModified, err)
	}
	peers, nextETag, notModified, err := client.PullPeersConditional(context.Background(), "net-a", "node-a", etag)
	if err != nil || !notModified || nextETag != etag || peers.Peers != nil || calls != 2 {
		t.Fatalf("conditional pull peers=%+v etag=%q notModified=%t calls=%d err=%v", peers, nextETag, notModified, calls, err)
	}
}

func TestGetNodeRegistrationFetchesOnlyRequestedNode(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/networks/net-a/nodes/node-a/registration" {
			t.Errorf("registration request = %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer test-secret" {
			t.Errorf("Authorization = %q", got)
		}
		_, _ = io.WriteString(w, `{"version":1,"node_id":"node-a","public_key":"key-a"}`)
	}))
	defer server.Close()
	client := newClient(JoinBundle{APIURL: server.URL, EnrollmentToken: "test-secret"}, server.Client())
	registration, err := client.GetNodeRegistration(context.Background(), "net-a", "node-a")
	if err != nil || !strings.Contains(string(registration), `"node_id":"node-a"`) {
		t.Fatalf("node registration = %s, err=%v", registration, err)
	}
}

func TestGetNodeRegistrationReportsUnavailableLegacyRoute(t *testing.T) {
	for _, status := range []int{http.StatusNotFound, http.StatusMethodNotAllowed} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(status)
			}))
			defer server.Close()
			client := newClient(JoinBundle{APIURL: server.URL, EnrollmentToken: "test-secret"}, server.Client())
			if _, err := client.GetNodeRegistration(context.Background(), "net-a", "node-a"); !errors.Is(err, ErrNodeRegistrationRouteUnavailable) {
				t.Fatalf("registration route error = %v", err)
			}
		})
	}
}

func TestRotateCLICredentialValidatesScopeAndDoesNotNeedDashboardAuth(t *testing.T) {
	newToken := "pmcli_" + strings.Repeat("b", 43)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/networks/net-a/cli/credentials/rotate" {
			t.Errorf("rotation request = %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer pmcli_"+strings.Repeat("a", 43) {
			t.Errorf("Authorization header = %q", got)
		}
		var body struct {
			Version       int    `json:"version"`
			RotationID    string `json:"rotation_id"`
			NewCredential string `json:"new_credential"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Version != 1 || len(body.RotationID) != 24 || body.NewCredential != newToken {
			t.Errorf("rotation body = %#v, err=%v", body, err)
		}
		_, _ = io.WriteString(w, `{"version":1,"credential_id":"credential-a","network_ids":["net-a","net-b"]}`)
	}))
	defer server.Close()
	client := newClient(JoinBundle{APIURL: server.URL, EnrollmentToken: "pmcli_" + strings.Repeat("a", 43)}, server.Client())
	result, err := client.RotateCLICredential(context.Background(), "net-a", strings.Repeat("c", 24), newToken)
	if err != nil || result.CredentialID != "credential-a" || len(result.NetworkIDs) != 2 {
		t.Fatalf("rotation result = %#v, err=%v", result, err)
	}
}

func TestGetNetworkValidatesNetworkCIDRResource(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/networks/net-a" {
			t.Errorf("path = %s", r.URL.Path)
		}
		_, _ = io.WriteString(w, `{"version":1,"id":"net-a","name":"mesh","cidr":"10.90.0.0/24"}`)
	}))
	defer server.Close()
	client := newClient(JoinBundle{APIURL: server.URL, EnrollmentToken: "key"}, server.Client())
	got, err := client.GetNetwork(context.Background(), "net-a")
	if err != nil || got.CIDR != "10.90.0.0/24" {
		t.Fatalf("network=%+v err=%v", got, err)
	}

	for _, cidr := range []string{"10.90.0.1/24", "8.8.8.0/24", "192.168.0.0/15", "10.90.0.0/31", "bad"} {
		if validNetworkResource(NetworkResource{Version: 1, ID: "net-a", Name: "mesh", CIDR: cidr}) {
			t.Errorf("accepted invalid service network CIDR %q", cidr)
		}
	}
	mismatch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"version":1,"id":"other-network","name":"mesh","cidr":"10.90.0.0/24"}`)
	}))
	defer mismatch.Close()
	wrongClient := newClient(JoinBundle{APIURL: mismatch.URL, EnrollmentToken: "key"}, mismatch.Client())
	if _, err := wrongClient.GetNetwork(context.Background(), "net-a"); err == nil {
		t.Fatal("accepted a network resource with a different ID")
	}
}

func TestRegisterNodeReturnsAllocatedTunnelAddress(t *testing.T) {
	deviceID := strings.Repeat("d", 43)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut || r.URL.Path != "/api/v1/networks/net-a/nodes/node-a/registration" {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		var registration NodeRegistration
		if err := json.NewDecoder(r.Body).Decode(&registration); err != nil {
			t.Errorf("decode registration: %v", err)
		} else if registration.Arch != "arm64" || registration.AuthType != "cli_credential" || registration.CLIDeviceID != deviceID || !registration.AgentUpdateSupported || registration.WireGuardEngine != "userspace" || registration.WireGuardBackend != "linux-wireguard-go" || registration.STUNSocket != "shared-wireguard-socket" || registration.TermuxAppVersion != "0.118.0" {
			t.Errorf("update registration identity was not sent: %+v", registration)
		}
		_, _ = io.WriteString(w, `{"version":1,"node_id":"node-a","tunnel_address":"10.90.0.2","public_key":"AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}`)
	}))
	defer server.Close()
	client := newClient(JoinBundle{APIURL: server.URL, EnrollmentToken: "key"}, server.Client())
	public := make([]byte, 32)
	public[0] = 1
	result, err := client.RegisterNode(context.Background(), "net-a", "node-a", NodeRegistration{Version: 1, PublicKey: base64.StdEncoding.EncodeToString(public), ListenPort: 51820, PrimaryInterface: "eth0", LocalAddresses: []string{"192.168.1.12/24"}, Arch: "arm64", AuthType: "cli_credential", CLIDeviceID: deviceID, AgentUpdateSupported: true, WireGuardEngine: "userspace", WireGuardBackend: "linux-wireguard-go", STUNSocket: "shared-wireguard-socket", TermuxAppVersion: "0.118.0"})
	if err != nil || result.TunnelAddress != "10.90.0.2" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}

func TestValidOptionalRuntimeMetadata(t *testing.T) {
	for _, value := range []string{"", "kernel", "linux-wireguard-go", "shared-wireguard-socket", "riscv64"} {
		if !validOptionalRuntimeLabel(value) {
			t.Errorf("rejected valid runtime label %q", value)
		}
	}
	for _, value := range []string{"Kernel", "raw env", "label/secret", strings.Repeat("a", 65)} {
		if validOptionalRuntimeLabel(value) {
			t.Errorf("accepted invalid runtime label %q", value)
		}
	}
	if validOptionalRuntimeLabel("UPPERCASE") {
		t.Fatal("accepted an invalid architecture/runtime label")
	}
	for _, value := range []string{"", "0.118.0", "0.118.0-beta+fdroid"} {
		if !validOptionalRuntimeVersion(value) {
			t.Errorf("rejected valid runtime version %q", value)
		}
	}
	for _, value := range []string{" version", "bad\nvalue", strings.Repeat("a", 65)} {
		if validOptionalRuntimeVersion(value) {
			t.Errorf("accepted invalid runtime version %q", value)
		}
	}
	invalidAuth := NodeRegistration{AuthType: "shell"}
	if validAuthType(invalidAuth.AuthType) {
		t.Fatal("accepted an invalid auth type")
	}
}

func TestPullPeersRejectsMalformedPeerDocuments(t *testing.T) {
	for _, body := range []string{
		`{"version":1,"peers":null}`,
		`{"version":1,"peers":{"../bad":{"version":1}}}`,
		`{"version":1,"peers":{"node-b":null}}`,
		`{"version":1,"peers":{"node-b":{"version":2}}}`,
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, body)
		}))
		client := newClient(JoinBundle{APIURL: server.URL, EnrollmentToken: "key"}, server.Client())
		if _, err := client.PullPeers(context.Background(), "net-a", "node-a"); err == nil {
			t.Errorf("accepted malformed peer set %s", body)
		}
		debugClient := newClientWithDebug(JoinBundle{APIURL: server.URL, EnrollmentToken: "key"}, server.Client(), true)
		if _, err := debugClient.PullPeers(context.Background(), "net-a", "node-a"); err == nil || !strings.Contains(err.Error(), "service returned an invalid peer list") || !strings.Contains(err.Error(), "peers") {
			t.Errorf("debug error for malformed peer set = %v", err)
		}
		server.Close()
	}
}

func TestResponseAndRequestErrorsDoNotLeakToken(t *testing.T) {
	secret := "do-not-print-this-token"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, secret, http.StatusUnauthorized)
	}))
	defer server.Close()
	client := newClient(JoinBundle{APIURL: server.URL, EnrollmentToken: secret}, server.Client())
	_, err := client.PullPeers(context.Background(), "net-a", "node-a")
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("unsafe API error: %v", err)
	}
}

func TestHTTPErrorResponseDetailsRequireDebug(t *testing.T) {
	const token = "private&enrollment-token"
	responseData, err := json.Marshal(map[string]string{
		"error":         "node ID is registered with another public key",
		"authorization": token,
	})
	if err != nil {
		t.Fatal(err)
	}
	responseBody := string(responseData)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, responseBody)
	}))
	defer server.Close()

	for _, test := range []struct {
		name     string
		debug    bool
		wantBody string
	}{
		{name: "normal", wantBody: "service API returned HTTP 409"},
		{name: "debug", debug: true, wantBody: `{"authorization":"[REDACTED]","error":"node ID is registered with another public key"}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := newClientWithDebug(JoinBundle{APIURL: server.URL, EnrollmentToken: token}, server.Client(), test.debug)
			_, err := client.PullPeers(context.Background(), "net-a", "node-a")
			if err == nil || !strings.Contains(err.Error(), test.wantBody) {
				t.Fatalf("error = %v, want %q", err, test.wantBody)
			}
			if strings.Contains(err.Error(), token) {
				t.Fatalf("error leaked the enrollment token: %v", err)
			}
			encodedToken, _ := json.Marshal(token)
			if escapedToken := string(encodedToken[1 : len(encodedToken)-1]); strings.Contains(err.Error(), escapedToken) {
				t.Fatalf("error leaked the escaped enrollment token: %v", err)
			}
			if !test.debug && strings.Contains(err.Error(), "node ID is registered") {
				t.Fatalf("normal error exposed response details: %v", err)
			}
		})
	}
}

func TestPublicEndpointConflictHasTypedError(t *testing.T) {
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, `{"error":"public endpoint is already registered in this network","code":"public_endpoint_conflict"}`)
	}))
	defer server.Close()

	client := newClient(JoinBundle{APIURL: server.URL, EnrollmentToken: "token"}, server.Client())
	_, err := client.PullPeers(context.Background(), "net-a", "node-a")
	if !errors.Is(err, ErrPublicEndpointConflict) {
		t.Fatalf("conflict error = %v, want %v", err, ErrPublicEndpointConflict)
	}
	if !strings.Contains(err.Error(), "public endpoint is already registered by another node in this network") {
		t.Fatalf("conflict error is not actionable: %v", err)
	}
	if got := attempts.Load(); got != 1 {
		t.Fatalf("endpoint conflict attempts = %d, want 1 (handled by port retry)", got)
	}
}

func TestRequestRetriesTransientServiceFailures(t *testing.T) {
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if attempts.Add(1) < 3 {
			http.Error(w, `{"error":"temporarily unavailable"}`, http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"version":1,"peers":{}}`)
	}))
	defer server.Close()

	client := newClient(JoinBundle{APIURL: server.URL, EnrollmentToken: "token"}, server.Client())
	if _, err := client.PullPeers(context.Background(), "net-a", "node-a"); err != nil {
		t.Fatalf("PullPeers() after transient failures: %v", err)
	}
	if got := attempts.Load(); got != 3 {
		t.Fatalf("request attempts = %d, want 3", got)
	}
}

func TestRequestRetriesConnectionFailures(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"version":1,"peers":{}}`)
	}))
	defer server.Close()

	var attempts atomic.Int32
	transport := &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		if attempts.Add(1) < 3 {
			return nil, &net.OpError{Op: "dial", Net: network, Addr: &net.TCPAddr{}, Err: errors.New("connection refused")}
		}
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}}
	client := newClient(JoinBundle{APIURL: server.URL, EnrollmentToken: "token"}, &http.Client{Transport: transport})
	if _, err := client.PullPeers(context.Background(), "net-a", "node-a"); err != nil {
		t.Fatalf("PullPeers() after connection failures: %v", err)
	}
	if got := attempts.Load(); got != 3 {
		t.Fatalf("connection attempts = %d, want 3", got)
	}
}

func TestRetryableTransportErrorHandlesEOFButNotCancellation(t *testing.T) {
	wrappedEOF := fmt.Errorf("connection closed before response headers: %w", io.EOF)
	if !retryableTransportError(context.Background(), wrappedEOF) {
		t.Fatal("wrapped EOF should be retried")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if retryableTransportError(ctx, wrappedEOF) {
		t.Fatal("request cancellation should not be retried")
	}
}

func TestDebugTransportErrorRedactsTokenFromMalformedStatusLine(t *testing.T) {
	const token = "private-enrollment-token"
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverErr := make(chan error, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer connection.Close()
		reader := bufio.NewReader(connection)
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				serverErr <- err
				return
			}
			if line == "\r\n" {
				break
			}
		}
		_, err = fmt.Fprintf(connection, "HTTP/1.1 %s invalid\r\nContent-Length: 0\r\n\r\n", token)
		serverErr <- err
	}()

	bundle := JoinBundle{APIURL: "http://" + listener.Addr().String(), EnrollmentToken: token}
	client := newClientWithDebug(bundle, newAPIHTTPClient(bundle.APIURL), true)
	_, requestErr := client.GetNetwork(context.Background(), "net-a")
	if requestErr == nil || strings.Contains(requestErr.Error(), token) || !strings.Contains(requestErr.Error(), "could not reach Peerimeter Service") {
		t.Fatalf("debug transport error = %v; want safe actionable transport error", requestErr)
	}
	resource, detail, ok := diagnostic.Resource(requestErr)
	if !ok || !strings.Contains(resource, "/api/v1/networks/net-a") || !strings.Contains(detail, "method=GET") || !strings.Contains(detail, "failure=") {
		t.Fatalf("debug transport diagnostics = %q, %q, %v", resource, detail, ok)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("write malformed status line: %v", err)
	}
}

func TestUnauthorizedResponseClassifiesRejectedEnrollmentToken(t *testing.T) {
	const token = "private-enrollment-token"
	const responseBody = `{"error":"rejected private-enrollment-token"}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, responseBody)
	}))
	defer server.Close()

	for _, debug := range []bool{false, true} {
		client := newClientWithDebug(JoinBundle{APIURL: server.URL, EnrollmentToken: token}, server.Client(), debug)
		_, err := client.GetNetwork(context.Background(), "mesh-a")
		if !errors.Is(err, ErrEnrollmentTokenRejected) {
			t.Fatalf("debug=%v error = %v, want ErrEnrollmentTokenRejected", debug, err)
		}
		if strings.Contains(err.Error(), token) || strings.Contains(err.Error(), responseBody) || strings.Contains(err.Error(), "rejected private") {
			t.Fatalf("debug=%v unauthorized response leaked body or token: %v", debug, err)
		}
		if !strings.Contains(err.Error(), "get a fresh join token") {
			t.Fatalf("debug=%v unauthorized error is not actionable: %v", debug, err)
		}
		resource, detail, hasDetails := diagnostic.Resource(err)
		if debug {
			if !hasDetails || resource != server.URL+"/api/v1/networks/mesh-a" || detail != "method=GET; status=401; retries=0" {
				t.Fatalf("debug unauthorized diagnostics = %q, %q, %v", resource, detail, hasDetails)
			}
		} else if hasDetails {
			t.Fatalf("non-debug unauthorized error unexpectedly includes diagnostics: %q, %q", resource, detail)
		}
	}
}

func TestForbiddenResponseExplainsNetworkAccessWithoutLeakingBody(t *testing.T) {
	const responseBody = `{"error":"private-internal-node-data"}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, responseBody)
	}))
	defer server.Close()

	for _, debug := range []bool{false, true} {
		client := newClientWithDebug(JoinBundle{APIURL: server.URL, EnrollmentToken: "private-token"}, server.Client(), debug)
		_, err := client.GetNetwork(context.Background(), "mesh-a")
		if !errors.Is(err, ErrServiceAccessDenied) {
			t.Fatalf("debug=%v error = %v, want ErrServiceAccessDenied", debug, err)
		}
		if strings.Contains(err.Error(), responseBody) || strings.Contains(err.Error(), "private-internal-node-data") {
			t.Fatalf("debug=%v error leaked service response body: %v", debug, err)
		}
		if !strings.Contains(err.Error(), "verify this device has access") {
			t.Fatalf("debug=%v error is not actionable: %v", debug, err)
		}
		resource, detail, hasDetails := diagnostic.Resource(err)
		if debug {
			if !hasDetails || resource != server.URL+"/api/v1/networks/mesh-a" || detail != "method=GET; status=403; retries=0" {
				t.Fatalf("debug access-denied diagnostics = %q, %q, %v", resource, detail, hasDetails)
			}
		} else if hasDetails {
			t.Fatalf("non-debug access-denied error unexpectedly includes diagnostics: %q, %q", resource, detail)
		}
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (transport roundTripperFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

func TestTransportFailureUsesSanitizedDebugURL(t *testing.T) {
	const token = "TOKEN-SECRET"
	const urlUser = "URL-USER"
	const urlPassword = "URL-PASSWORD"
	const urlQuery = "URL-QUERY-SECRET"
	apiURL := "https://" + urlUser + ":" + urlPassword + "@service.example/prefix?token=" + urlQuery + "#fragment"
	client := newClientWithDebug(
		JoinBundle{APIURL: apiURL, EnrollmentToken: token},
		&http.Client{Transport: roundTripperFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("synthetic transport failure containing " + token)
		})},
		true,
	)
	_, err := client.GetNetwork(context.Background(), "mesh-a")
	if err == nil || !strings.Contains(err.Error(), "could not reach Peerimeter Service") {
		t.Fatalf("transport error = %v; want actionable connection error", err)
	}
	for _, secret := range []string{token, urlUser, urlPassword, urlQuery, "fragment"} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("transport error leaked %q: %v", secret, err)
		}
	}
	resource, detail, ok := diagnostic.Resource(err)
	if !ok || resource != "https://service.example/prefix/api/v1/networks/mesh-a" {
		t.Fatalf("transport resource = %q, %v", resource, ok)
	}
	if detail != "method=GET; failure=transport_error; retries=0" {
		t.Fatalf("transport details = %q", detail)
	}
}

func TestHTTPErrorResponseDetailsRedactNumericToken(t *testing.T) {
	const token = "1234567890123456"
	responseBody := fmt.Sprintf(`{"token":%s}`, token)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, responseBody)
	}))
	defer server.Close()

	client := newClientWithDebug(JoinBundle{APIURL: server.URL, EnrollmentToken: token}, server.Client(), true)
	_, err := client.PullPeers(context.Background(), "net-a", "node-a")
	if err == nil || strings.Contains(err.Error(), token) || !strings.Contains(err.Error(), `"token":"[REDACTED]"`) {
		t.Fatalf("debug error = %v; want numeric token redacted in valid JSON", err)
	}
}

func TestAPIClientDoesNotFollowRedirectsWithBearerToken(t *testing.T) {
	var redirectedCalls int
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirectedCalls++
		_, _ = io.WriteString(w, `{"version":1}`)
	}))
	defer redirectTarget.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", redirectTarget.URL)
		w.WriteHeader(http.StatusFound)
	}))
	defer server.Close()
	client := newClient(JoinBundle{APIURL: server.URL, EnrollmentToken: "secret-key"}, newHTTPClient())
	if _, err := client.PullPeers(context.Background(), "net-a", "node-a"); err == nil {
		t.Fatal("accepted redirect as a config response")
	}
	if redirectedCalls != 0 {
		t.Fatal("followed redirect to another server")
	}
}
