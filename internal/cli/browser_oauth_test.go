package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
	"github.com/peerimeter/peerimeter-agent/internal/discovery"
	"github.com/peerimeter/peerimeter-agent/internal/paths"
	"github.com/peerimeter/peerimeter-agent/internal/secret"
	"github.com/peerimeter/peerimeter-agent/internal/serviceapi"
)

func TestPromptAPIURLReadsOneLine(t *testing.T) {
	var output strings.Builder
	got, err := promptAPIURL(strings.NewReader(" https://api.example.test/base \nignored"), &output, nil, false)
	if err != nil {
		t.Fatalf("promptAPIURL() error = %v", err)
	}
	if got.apiURL != "https://api.example.test/base" {
		t.Fatalf("promptAPIURL() = %q", got.apiURL)
	}
	if !strings.Contains(output.String(), "Peerimeter API URL:") {
		t.Fatalf("prompt was not shown: %q", output.String())
	}
}

func TestPromptAPIURLRejectsEmptyInput(t *testing.T) {
	_, err := promptAPIURL(strings.NewReader("\n"), io.Discard, nil, false)
	if err == nil || !strings.Contains(err.Error(), "--api-url") {
		t.Fatalf("promptAPIURL() error = %v, want actionable guidance", err)
	}
}

func TestPromptAPIURLRejectsTooLongInput(t *testing.T) {
	_, err := promptAPIURL(strings.NewReader(strings.Repeat("a", maxAPIURLLength+1)), io.Discard, nil, false)
	if err == nil || !strings.Contains(err.Error(), "too long") {
		t.Fatalf("promptAPIURL() error = %v, want URL length error", err)
	}
}

func TestSelectJoinTokenInputPrecedence(t *testing.T) {
	tests := []struct {
		name          string
		token         string
		tokenFile     string
		tokenFileSet  bool
		terminal      bool
		wantTokenFile string
	}{
		{name: "explicit token skips default stdin", token: "bundle", tokenFile: "-", wantTokenFile: ""},
		{name: "explicit token file wins", tokenFile: "token.txt", tokenFileSet: true, terminal: true, wantTokenFile: "token.txt"},
		{name: "terminal input selects browser flow", terminal: true},
		{name: "piped stdin selects token flow", wantTokenFile: "-"},
		{name: "noninteractive defaults to stdin", wantTokenFile: "-"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			gotFile := selectJoinTokenInput(test.token, test.tokenFile, test.tokenFileSet, test.terminal)
			if gotFile != test.wantTokenFile {
				t.Fatalf("selectJoinTokenInput() = %q, want %q", gotFile, test.wantTokenFile)
			}
		})
	}
}

func TestRunJoinDoesNotFallBackFromExplicitEmptyTokenFile(t *testing.T) {
	root := t.TempDir()
	filePath := filepath.Join(root, "empty-token")
	if err := os.WriteFile(filePath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	app := &application{out: io.Discard, promptOut: io.Discard, in: strings.NewReader("")}
	err := runJoin(context.Background(), app, joinOptions{tokenFile: filePath, tokenFileSet: true, apiURL: "https://api.example.test"})
	if err == nil || !strings.Contains(err.Error(), "empty") || strings.Contains(err.Error(), "browser authorization") {
		t.Fatalf("runJoin() error = %v, want explicit empty token-file failure", err)
	}
	err = runJoin(context.Background(), app, joinOptions{tokenFile: "", tokenFileSet: true, apiURL: "https://api.example.test"})
	if err == nil || !strings.Contains(err.Error(), "--token-file requires") {
		t.Fatalf("runJoin() error for empty path = %v, want invalid path", err)
	}
}

func TestJoinRejectsExplicitEmptyTokenFlag(t *testing.T) {
	app := &application{out: io.Discard, promptOut: io.Discard, in: strings.NewReader("")}
	cmd := newJoinCommand(app)
	if err := cmd.Flags().Set("token", ""); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Flags().Set("api-url", "https://api.example.test"); err != nil {
		t.Fatal(err)
	}
	err := cmd.RunE(cmd, nil)
	if err == nil || !strings.Contains(err.Error(), "explicit --token cannot be empty") {
		t.Fatalf("empty token flag error = %v", err)
	}
}

func TestBrowserJoinRejectsInvalidListenPortBeforeAuthorization(t *testing.T) {
	root := t.TempDir()
	app := &application{out: io.Discard, promptOut: io.Discard, in: strings.NewReader("")}
	err := runBrowserJoin(context.Background(), app, joinOptions{apiURL: "https://api.example.test", listenPort: 0, listenPortSet: true, dirs: paths.Options{ConfigDir: filepath.Join(root, "config"), StateDir: filepath.Join(root, "state")}})
	if err == nil || !strings.Contains(err.Error(), "--listen-port") {
		t.Fatalf("invalid port error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "state")); !os.IsNotExist(err) {
		t.Fatalf("browser authorization state was created before port validation: %v", err)
	}
}

func TestBrowserJoinRejectsInvalidNodeIDBeforeAuthorization(t *testing.T) {
	root := t.TempDir()
	app := &application{out: io.Discard, promptOut: io.Discard, in: strings.NewReader("")}
	err := runBrowserJoin(context.Background(), app, joinOptions{apiURL: "https://api.example.test", nodeID: "bad/id", dirs: paths.Options{ConfigDir: filepath.Join(root, "config"), StateDir: filepath.Join(root, "state")}})
	if err == nil || !strings.Contains(err.Error(), "node ID") {
		t.Fatalf("invalid node ID error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "state")); !os.IsNotExist(err) {
		t.Fatalf("browser authorization state was created before node ID validation: %v", err)
	}
}

func TestAttemptBrowserRegistrationsContinuesAfterFailure(t *testing.T) {
	bundles := []serviceapi.JoinBundle{{NetworkID: "network-a"}, {NetworkID: "network-b"}, {NetworkID: "network-c"}}
	var attempted []string
	joined, registered, failures := attemptBrowserRegistrations(bundles, func(_ int, bundle serviceapi.JoinBundle) ([]byte, error) {
		attempted = append(attempted, bundle.NetworkID)
		if bundle.NetworkID == "network-b" {
			return nil, errors.New("registration failed")
		}
		return []byte(`{"state":"registered","network_id":"` + bundle.NetworkID + `"}`), nil
	})
	if !reflect.DeepEqual(attempted, []string{"network-a", "network-b", "network-c"}) {
		t.Fatalf("registration attempts = %v", attempted)
	}
	if len(joined) != 2 || !reflect.DeepEqual(registered, []string{"network-a", "network-c"}) || len(failures) != 1 || !strings.Contains(failures[0].Error(), "network-b") {
		t.Fatalf("registration results = %v, %v, %v", joined, registered, failures)
	}
}

func TestAttemptBrowserRegistrationsStopsAfterContextCancellation(t *testing.T) {
	bundles := []serviceapi.JoinBundle{{NetworkID: "network-a"}, {NetworkID: "network-b"}}
	var attempted []string
	_, _, failures := attemptBrowserRegistrations(bundles, func(_ int, bundle serviceapi.JoinBundle) ([]byte, error) {
		attempted = append(attempted, bundle.NetworkID)
		return nil, context.Canceled
	})
	if !reflect.DeepEqual(attempted, []string{"network-a"}) {
		t.Fatalf("registration attempts after cancellation = %v", attempted)
	}
	if len(failures) != 1 || !errors.Is(failures[0], context.Canceled) {
		t.Fatalf("registration failures = %v, want the cancellation error", failures)
	}
}

func TestBrowserListenPortMovesToFirstNetworkThatPassesPreflight(t *testing.T) {
	options := []joinOptions{{listenPort: 52001}, {listenPort: 52001}, {listenPort: 52001}}
	bundles := []serviceapi.JoinBundle{{NetworkID: "network-a"}, {NetworkID: "network-b"}, {NetworkID: "network-c"}}
	var attempted []bool
	selected, registered, err := preflightBrowserRegistrationTargets(options, bundles, true, func(candidate joinOptions, bundle serviceapi.JoinBundle) error {
		attempted = append(attempted, candidate.listenPortSet)
		if bundle.NetworkID == "network-a" {
			return errors.New("network A ownership conflict")
		}
		return nil
	})
	if err == nil || len(attempted) != 3 || !attempted[0] || !attempted[1] || attempted[2] {
		t.Fatalf("listen-port preflight attempts = %v, error %v", attempted, err)
	}
	if len(registered) != 2 || registered[0].NetworkID != "network-b" || registered[1].NetworkID != "network-c" || len(selected) != 2 || !selected[0].listenPortSet || selected[1].listenPortSet {
		t.Fatalf("registration targets/options = %#v / %#v", registered, selected)
	}
}

func TestValidateServiceAPIURLUsesJoinBundleRules(t *testing.T) {
	tests := []struct {
		name      string
		value     string
		allowHTTP bool
		wantError bool
		wantURL   string
	}{
		{name: "HTTPS", value: "https://api.example.test/base", wantURL: "https://api.example.test/base"},
		{name: "missing scheme defaults to HTTPS", value: "api.example.test/base", wantURL: "https://api.example.test/base"},
		{name: "missing scheme with port defaults to HTTPS", value: "api.example.test:8443", wantURL: "https://api.example.test:8443"},
		{name: "loopback HTTP", value: "http://127.0.0.1:8080", allowHTTP: false, wantURL: "http://127.0.0.1:8080"},
		{name: "explicit HTTP opt in", value: "http://api.example.test", allowHTTP: true, wantURL: "http://api.example.test"},
		{name: "remote HTTP requires opt in", value: "http://api.example.test", wantError: true},
		{name: "userinfo rejected", value: "https://user:pass@api.example.test", wantError: true},
		{name: "query rejected", value: "https://api.example.test/?token=secret", wantError: true},
		{name: "fragment rejected", value: "https://api.example.test/#unsafe", wantError: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := validateServiceAPIURL(test.value, test.allowHTTP)
			if (err != nil) != test.wantError {
				t.Fatalf("validateServiceAPIURL() error = %v, wantError %t", err, test.wantError)
			}
			if err == nil && got != test.wantURL {
				t.Fatalf("validateServiceAPIURL() = %q, want %q", got, test.wantURL)
			}
		})
	}
}

func TestDefaultCLICredentialNameUsesSelectedNodeID(t *testing.T) {
	if got := defaultCLICredentialName("zeroN6"); got != "zeroN6" {
		t.Fatalf("defaultCLICredentialName() = %q, want selected node ID", got)
	}
	if got := defaultCLICredentialName(" "); got != "Peerimeter CLI" {
		t.Fatalf("defaultCLICredentialName() for empty node ID = %q", got)
	}
}

func TestBrowserEnrollmentExplainsSavedJoinTokenConflict(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	if err := saveManagedNetworkMetadata(stateDir, managedNetworkMetadata{Version: 1, APIURL: "https://api.example.test", NetworkID: "home-test", NodeID: "old-node"}); err != nil {
		t.Fatal(err)
	}
	if err := saveManagedToken(filepath.Join(stateDir, "managed", "home-test.token"), "existing-join-token"); err != nil {
		t.Fatal(err)
	}

	err := preflightCLIServiceIdentity(stateDir, "home-test", "https://api.example.test")
	if err == nil {
		t.Fatal("preflightCLIServiceIdentity() accepted a saved join token")
	}
	for _, expected := range []string{"home-test", "join token", "leave home-test --local-only", "reuse its existing node ID"} {
		if !strings.Contains(err.Error(), expected) {
			t.Errorf("preflight error %q does not contain %q", err, expected)
		}
	}
	if strings.Contains(err.Error(), "existing-join-token") {
		t.Fatal("preflight error leaked the saved join token")
	}
}

func TestLoopbackCallbackRequiresValidStateAndPath(t *testing.T) {
	callbackServer, callbackURL, err := startLoopbackCallback("expected-state")
	if err != nil {
		t.Fatal(err)
	}
	defer callbackServer.Close()

	callbackURI, err := url.Parse(callbackURL)
	if err != nil {
		t.Fatal(err)
	}
	query := callbackURI.Query()
	query.Set("state", "expected-state")
	query.Set("code", "one-time-code")
	callbackURI.RawQuery = query.Encode()
	if status := getCallbackStatus(t, callbackURI.String()); status != http.StatusOK {
		t.Fatalf("callback status = %d, want %d", status, http.StatusOK)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	result, err := awaitLoopbackCallback(ctx, callbackServer, "expected-state")
	if err != nil {
		t.Fatal(err)
	}
	if result.code != "one-time-code" {
		t.Fatalf("callback code = %q", result.code)
	}
	if status := getCallbackStatus(t, callbackURI.String()); status != http.StatusConflict {
		t.Fatalf("duplicate callback status = %d, want %d", status, http.StatusConflict)
	}
}

func TestParseManualBrowserCallback(t *testing.T) {
	const expected = "http://127.0.0.1:43210/oauth/callback/path-token"
	tests := []struct {
		name    string
		input   string
		wantErr string
	}{
		{name: "valid", input: expected + "?code=one-time-code&state=expected-state"},
		{name: "wrong address", input: "http://127.0.0.1:43211/oauth/callback/path-token?code=c&state=expected-state", wantErr: "does not match"},
		{name: "wrong state", input: expected + "?code=c&state=other", wantErr: "state did not match"},
		{name: "duplicate code", input: expected + "?code=a&code=b&state=expected-state", wantErr: "one authorization code"},
		{name: "denied", input: expected + "?error=access_denied&state=expected-state", wantErr: "denied"},
		{name: "malformed query", input: expected + "?code=%ZZ&state=expected-state", wantErr: "invalid"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := parseManualBrowserCallback(test.input, expected, "expected-state")
			if test.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantErr) {
					t.Fatalf("parseManualBrowserCallback() error = %v, want %q", err, test.wantErr)
				}
				return
			}
			if err != nil || got.code != "one-time-code" || got.state != "expected-state" {
				t.Fatalf("parseManualBrowserCallback() = %#v, %v", got, err)
			}
		})
	}
}

func TestAwaitBrowserCallbackOrManualAcceptsPastedCallback(t *testing.T) {
	const callbackURL = "http://127.0.0.1:43210/oauth/callback/path-token"
	server := &loopbackCallbackServer{result: make(chan loopbackCallback, 1)}
	var output strings.Builder
	got, err := awaitBrowserCallbackOrManual(context.Background(), server,
		strings.NewReader(callbackURL+"?code=one-time-code&state=expected-state\n"), &output, callbackURL, "expected-state")
	if err != nil || got.code != "one-time-code" {
		t.Fatalf("awaitBrowserCallbackOrManual() = %#v, %v", got, err)
	}
	if !strings.Contains(output.String(), "paste its full URL") {
		t.Fatalf("callback prompt = %q", output.String())
	}
}

func TestAwaitBrowserCallbackOrManualRetriesInvalidInput(t *testing.T) {
	const callbackURL = "http://127.0.0.1:43210/oauth/callback/path-token"
	server := &loopbackCallbackServer{result: make(chan loopbackCallback, 1)}
	input := strings.NewReader("not a callback URL\n" + callbackURL + "?code=one-time-code&state=expected-state\n")
	var output strings.Builder
	got, err := awaitBrowserCallbackOrManual(context.Background(), server, input, &output, callbackURL, "expected-state")
	if err != nil || got.code != "one-time-code" {
		t.Fatalf("awaitBrowserCallbackOrManual() = %#v, %v", got, err)
	}
	if !strings.Contains(output.String(), "Callback URL not accepted") {
		t.Fatalf("invalid callback was not explained: %q", output.String())
	}
}

func TestAwaitBrowserCallbackOrManualAcceptsLoopbackWhileWaitingForInput(t *testing.T) {
	reader, writer := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	server := &loopbackCallbackServer{result: make(chan loopbackCallback, 1)}
	server.result <- loopbackCallback{code: "one-time-code", state: "expected-state"}
	got, err := awaitBrowserCallbackOrManual(context.Background(), server, reader, io.Discard,
		"http://127.0.0.1:43210/oauth/callback/path-token", "expected-state")
	if err != nil || got.code != "one-time-code" {
		t.Fatalf("awaitBrowserCallbackOrManual() = %#v, %v", got, err)
	}
}

func TestAwaitBrowserCallbackOrManualHonorsDeadline(t *testing.T) {
	reader, writer := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	server := &loopbackCallbackServer{result: make(chan loopbackCallback, 1)}
	_, err := awaitBrowserCallbackOrManual(ctx, server, reader, io.Discard,
		"http://127.0.0.1:43210/oauth/callback/path-token", "expected-state")
	if err == nil || !strings.Contains(err.Error(), "canceled") {
		t.Fatalf("awaitBrowserCallbackOrManual() error = %v, want cancellation", err)
	}
}

func TestLoopbackCallbackRejectsWrongStateBeforeExchange(t *testing.T) {
	callbackServer, callbackURL, err := startLoopbackCallback("expected-state")
	if err != nil {
		t.Fatal(err)
	}
	defer callbackServer.Close()

	callbackURI, err := url.Parse(callbackURL)
	if err != nil {
		t.Fatal(err)
	}
	query := callbackURI.Query()
	query.Set("state", "attacker-state")
	query.Set("code", "attacker-code")
	callbackURI.RawQuery = query.Encode()
	if status := getCallbackStatus(t, callbackURI.String()); status != http.StatusBadRequest {
		t.Fatalf("wrong-state callback status = %d, want %d", status, http.StatusBadRequest)
	}
	callbackURI.RawQuery = "state=expected-state&code=valid-code&code=%ZZ"
	if status := getCallbackStatus(t, callbackURI.String()); status != http.StatusBadRequest {
		t.Fatalf("malformed callback query status = %d, want %d", status, http.StatusBadRequest)
	}
	query.Set("state", "expected-state")
	query.Set("code", "valid-code")
	callbackURI.RawQuery = query.Encode()
	if status := getCallbackStatus(t, callbackURI.String()); status != http.StatusOK {
		t.Fatalf("valid callback after mismatch status = %d, want %d", status, http.StatusOK)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	result, err := awaitLoopbackCallback(ctx, callbackServer, "expected-state")
	if err != nil || result.code != "valid-code" {
		t.Fatalf("valid callback after mismatched state = %#v, %v", result, err)
	}
}

func TestSameServiceEndpointNormalizesHostAndPreservesBasePath(t *testing.T) {
	if !sameServiceEndpoint("https://API.example.test/prefix/", "https://api.example.test/prefix") {
		t.Fatal("equivalent service host spelling was rejected")
	}
	if !sameServiceEndpoint("https://api.example.test./prefix", "https://api.example.test/prefix/") {
		t.Fatal("trailing-dot service host spelling was rejected")
	}
	if sameServiceEndpoint("https://api.example.test/prefix", "https://api.example.test/other") {
		t.Fatal("different service base paths were treated as equivalent")
	}
}

func TestValidateCredentialNetworksRejectsCaseInsensitivePathCollision(t *testing.T) {
	if err := validateCredentialNetworks([]string{"office", "Office"}); err == nil {
		t.Fatal("case-insensitive network ID collision was accepted")
	}
}

func TestPendingCLIMetadataMakesFreshMultiNetworkRetryIdentifiable(t *testing.T) {
	stateDir := t.TempDir()
	options := []joinOptions{{nodeID: "agent-a"}, {nodeID: "agent-a"}}
	bundles := []serviceapi.JoinBundle{
		{APIURL: "https://API.example.test/prefix", NetworkID: "network-a"},
		{APIURL: "https://api.example.test/prefix/", NetworkID: "network-b"},
	}
	ids := []string{"network-a", "network-b"}
	if err := savePendingCLINetworkMetadata(stateDir, ids, options, bundles, "device-id", "credential-id"); err != nil {
		t.Fatalf("savePendingCLINetworkMetadata() error = %v", err)
	}
	if err := storeManagedCLICredential(stateDir, ids, "pmcli_pending"); err != nil {
		t.Fatalf("storeManagedCLICredential() error = %v", err)
	}
	for index, networkID := range ids {
		metadata, err := readManagedNetworkMetadata(stateDir, networkID)
		if err != nil {
			t.Fatalf("read pending metadata for %s: %v", networkID, err)
		}
		if !metadata.CLIManaged || !metadata.CLIPending || metadata.CLIDeviceID != "device-id" || metadata.CLICredentialID != "credential-id" {
			t.Fatalf("pending metadata for %s = %#v", networkID, metadata)
		}
		if err := preflightCLIServiceIdentity(stateDir, networkID, bundles[index].APIURL); err != nil {
			t.Fatalf("retry identity preflight for %s: %v", networkID, err)
		}
	}
	if err := saveManagedNetworkMetadata(stateDir, managedNetworkMetadata{Version: 1, APIURL: bundles[0].APIURL, NetworkID: ids[0], NodeID: "agent-a", CLIManaged: true, CLIDeviceID: "device-id", CLICredentialID: "credential-id", CLIConfigOwned: true, CLIConfigFingerprint: strings.Repeat("b", 64), CLIKeyOwned: true}); err != nil {
		t.Fatalf("save completed network metadata: %v", err)
	}
	completed, err := readManagedNetworkMetadata(stateDir, ids[0])
	if err != nil {
		t.Fatal(err)
	}
	if !completed.CLIManaged || completed.CLIPending || completed.CLICredentialID != "credential-id" || !completed.CLIConfigOwned || completed.CLIConfigFingerprint != strings.Repeat("b", 64) || !completed.CLIKeyOwned {
		t.Fatalf("completed metadata lost CLI context or stayed pending: %#v", completed)
	}
}

func TestManagedMetadataDoesNotCarryCLIIdentifiersAcrossNodeIdentityChange(t *testing.T) {
	stateDir := t.TempDir()
	if err := saveManagedNetworkMetadata(stateDir, managedNetworkMetadata{Version: 1, APIURL: "https://api.example.test", NetworkID: "network-a", NodeID: "old-node", CLIManaged: true, CLIDeviceID: "old-device", CLICredentialID: "old-credential"}); err != nil {
		t.Fatal(err)
	}
	if err := saveManagedNetworkMetadata(stateDir, managedNetworkMetadata{Version: 1, APIURL: "https://api.example.test", NetworkID: "network-a", NodeID: "new-node"}); err != nil {
		t.Fatal(err)
	}
	metadata, err := readManagedNetworkMetadata(stateDir, "network-a")
	if err != nil {
		t.Fatal(err)
	}
	if metadata.CLIManaged || metadata.CLIDeviceID != "" || metadata.CLICredentialID != "" {
		t.Fatalf("old CLI identity was carried onto new node metadata: %#v", metadata)
	}
}

func TestPendingEnrollmentRejectsUnownedConfigAndKeyOnRetry(t *testing.T) {
	for _, fileName := range []string{"network-a.yaml", "network-a.key"} {
		t.Run(fileName, func(t *testing.T) {
			root := t.TempDir()
			layout := paths.Layout{ConfigDir: filepath.Join(root, "config"), StateDir: filepath.Join(root, "state"), RuntimeDir: filepath.Join(root, "runtime")}
			if err := os.MkdirAll(layout.ConfigDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := saveManagedNetworkMetadata(layout.StateDir, managedNetworkMetadata{Version: 1, APIURL: "https://api.example.test", NetworkID: "network-a", NodeID: "agent-a", CLIManaged: true, CLIDeviceID: "device-a", CLICredentialID: "credential-a", CLIPending: true}); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(layout.ConfigDir, fileName), []byte("offline file"), 0o600); err != nil {
				t.Fatal(err)
			}
			bundle := serviceapi.JoinBundle{APIURL: "https://api.example.test", NetworkID: "network-a"}
			canPersist, err := preflightCLIEnrollmentOwnership(layout, joinOptions{nodeID: "agent-a"}, bundle)
			if canPersist || err == nil || !strings.Contains(err.Error(), "does not own") {
				t.Fatalf("ownership preflight = (%t, %v), want unowned-file rejection", canPersist, err)
			}
		})
	}
}

func TestBrowserPreflightAttachesUnusableKeyPath(t *testing.T) {
	root := t.TempDir()
	layout := paths.Layout{ConfigDir: filepath.Join(root, "config"), StateDir: filepath.Join(root, "state"), RuntimeDir: filepath.Join(root, "runtime")}
	if err := os.MkdirAll(layout.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := saveManagedNetworkMetadata(layout.StateDir, managedNetworkMetadata{Version: 1, APIURL: "https://api.example.test", NetworkID: "network-a", NodeID: "agent-a"}); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(layout.ConfigDir, "network-a.key")
	if err := os.WriteFile(keyPath, []byte("not a wireguard key"), 0o600); err != nil {
		t.Fatal(err)
	}
	canPersist, err := preflightCLIEnrollmentOwnership(layout, joinOptions{nodeID: "agent-a"}, serviceapi.JoinBundle{APIURL: "https://api.example.test", NetworkID: "network-a"})
	if !canPersist || err == nil {
		t.Fatalf("preflight result = (%t, %v), want managed key failure", canPersist, err)
	}
	resource, detail, ok := diagnostic.Resource(err)
	if !ok || resource != keyPath || detail != "operation=read; reason=key_unavailable" {
		t.Fatalf("key diagnostic = %q, %q, %t", resource, detail, ok)
	}
}

func TestCredentialWriteFailureRestoresPriorManagedMetadata(t *testing.T) {
	stateDir := t.TempDir()
	ids := []string{"network-a", "network-b"}
	options := []joinOptions{{nodeID: "agent-a"}, {nodeID: "agent-b"}}
	bundles := []serviceapi.JoinBundle{{APIURL: "https://api.example.test", NetworkID: ids[0]}, {APIURL: "https://api.example.test", NetworkID: ids[1]}}
	for index, networkID := range ids {
		if err := saveManagedNetworkMetadata(stateDir, managedNetworkMetadata{Version: 1, APIURL: bundles[index].APIURL, NetworkID: networkID, NodeID: options[index].nodeID, CLIManaged: true, CLIDeviceID: "device-old", CLICredentialID: "credential-old"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := saveManagedToken(filepath.Join(stateDir, "managed", ids[0]+".token"), "pmcli_old"); err != nil {
		t.Fatal(err)
	}
	if err := saveManagedToken(filepath.Join(stateDir, "managed", ids[1]+".token"), "join_unrelated"); err != nil {
		t.Fatal(err)
	}
	snapshots, err := snapshotCLINetworkMetadata(stateDir, ids)
	if err != nil {
		t.Fatal(err)
	}
	if err := savePendingCLINetworkMetadata(stateDir, ids, options, bundles, "device-new", "credential-new"); err != nil {
		t.Fatal(err)
	}
	if err := storeManagedCLICredential(stateDir, ids, "pmcli_new"); err == nil {
		t.Fatal("storeManagedCLICredential() unexpectedly accepted unrelated credential")
	}
	if err := reconcileCLIMetadataAfterCredentialFailure(snapshots, "pmcli_new"); err != nil {
		t.Fatalf("reconcileCLIMetadataAfterCredentialFailure() error = %v", err)
	}
	for _, networkID := range ids {
		metadata, err := readManagedNetworkMetadata(stateDir, networkID)
		if err != nil {
			t.Fatal(err)
		}
		if metadata.CLICredentialID != "credential-old" || metadata.CLIDeviceID != "device-old" {
			t.Fatalf("metadata for %s does not match old credential: %#v", networkID, metadata)
		}
	}
	storedA, err := secret.ReadProtectedText(filepath.Join(stateDir, "managed", ids[0]+".token"), maxCredentialFileBytes)
	if err != nil || strings.TrimSpace(storedA) != "pmcli_old" {
		t.Fatalf("token A changed during failed transaction: %q, %v", storedA, err)
	}
}

func TestCredentialPartialWriteKeepsRotatedTokenAndMatchingMetadata(t *testing.T) {
	stateDir := t.TempDir()
	ids := []string{"network-a", "network-b"}
	options := []joinOptions{{nodeID: "agent-a"}, {nodeID: "agent-b"}}
	bundles := []serviceapi.JoinBundle{{APIURL: "https://api.example.test", NetworkID: ids[0]}, {APIURL: "https://api.example.test", NetworkID: ids[1]}}
	for index, id := range ids {
		if err := saveManagedNetworkMetadata(stateDir, managedNetworkMetadata{Version: 1, APIURL: bundles[index].APIURL, NetworkID: id, NodeID: options[index].nodeID, CLIManaged: true, CLIDeviceID: "device-old", CLICredentialID: "credential-old"}); err != nil {
			t.Fatal(err)
		}
		if err := saveManagedToken(filepath.Join(stateDir, "managed", id+".token"), "pmcli_old"); err != nil {
			t.Fatal(err)
		}
	}
	snapshots, err := snapshotCLINetworkMetadata(stateDir, ids)
	if err != nil {
		t.Fatal(err)
	}
	if err := savePendingCLINetworkMetadata(stateDir, ids, options, bundles, "device-new", "credential-new"); err != nil {
		t.Fatal(err)
	}
	writes := 0
	err = storeManagedCLICredentialWithWriter(stateDir, ids, "pmcli_new", func(update managedCredentialFile, value string) error {
		writes++
		if writes == 2 {
			return errors.New("simulated second credential write failure")
		}
		return secret.ReplaceProtectedText(update.path, value)
	})
	if err == nil || !strings.Contains(err.Error(), "network-a") || !strings.Contains(err.Error(), "network-b") {
		t.Fatalf("partial write error = %v", err)
	}
	if err := reconcileCLIMetadataAfterCredentialFailure(snapshots, "pmcli_new"); err != nil {
		t.Fatal(err)
	}
	for index, id := range ids {
		metadata, err := readManagedNetworkMetadata(stateDir, id)
		if err != nil {
			t.Fatal(err)
		}
		token, err := secret.ReadProtectedText(filepath.Join(stateDir, "managed", id+".token"), maxCredentialFileBytes)
		if err != nil {
			t.Fatal(err)
		}
		if index == 0 {
			if strings.TrimSpace(token) != "pmcli_new" || metadata.CLICredentialID != "credential-new" {
				t.Fatalf("network A token/metadata mismatch: %q, %#v", token, metadata)
			}
		} else if strings.TrimSpace(token) != "pmcli_old" || metadata.CLICredentialID != "credential-old" {
			t.Fatalf("network B changed despite failed write: %q, %#v", token, metadata)
		}
	}
}

func TestLoopbackCallbackHandlesDenial(t *testing.T) {
	callbackServer, callbackURL, err := startLoopbackCallback("expected-state")
	if err != nil {
		t.Fatal(err)
	}
	defer callbackServer.Close()

	callbackURI, err := url.Parse(callbackURL)
	if err != nil {
		t.Fatal(err)
	}
	query := callbackURI.Query()
	query.Set("state", "expected-state")
	query.Set("error", "access_denied")
	callbackURI.RawQuery = query.Encode()
	_ = getCallbackStatus(t, callbackURI.String())

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := awaitLoopbackCallback(ctx, callbackServer, "expected-state"); err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("awaitLoopbackCallback() error = %v, want denial", err)
	}
}

func getCallbackStatus(t *testing.T, callbackURL string) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, callbackURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 2 * time.Second}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	return response.StatusCode
}

func TestAwaitLoopbackCallbackReportsListenerFailureBeforeStateValidation(t *testing.T) {
	server := &loopbackCallbackServer{result: make(chan loopbackCallback, 1)}
	server.result <- loopbackCallback{err: errors.New("listener stopped")}
	_, err := awaitLoopbackCallback(context.Background(), server, "expected-state")
	if err == nil || !strings.Contains(err.Error(), "listener failed") || strings.Contains(err.Error(), "state") {
		t.Fatalf("awaitLoopbackCallback() error = %v, want listener failure", err)
	}
}

func TestValidateAuthorizationURLRequiresHTTPS(t *testing.T) {
	if !validAuthorizationURL("https://dashboard.example.test/cli?request_id=id") {
		t.Fatal("valid HTTPS dashboard URL rejected")
	}
	if validAuthorizationURL("http://dashboard.example.test/cli") {
		t.Fatal("remote HTTP dashboard URL accepted")
	}
	if !validAuthorizationURL("http://localhost:5173/cli") {
		t.Fatal("loopback HTTP dashboard URL rejected without opt in")
	}
	if validAuthorizationURL("http://dashboard.example.test/cli") {
		t.Fatal("remote HTTP dashboard URL accepted")
	}
}

func TestLoopbackAuthorizationHTTPNeedsNoInsecureOptIn(t *testing.T) {
	if !validAuthorizationURL("http://localhost.:5173/cli") {
		t.Fatal("trailing-dot loopback HTTP authorization URL rejected without opt-in")
	}
}

func TestPrintAuthorizationURLAlwaysIncludesManualFallback(t *testing.T) {
	for _, browserErr := range []error{nil, errors.New("browser command exited")} {
		var output strings.Builder
		if err := printAuthorizationURL(&output, "https://dashboard.example.test/cli?request_id=id", browserErr); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(output.String(), "https://dashboard.example.test/cli?request_id=id") {
			t.Fatalf("authorization URL was not printed: %q", output.String())
		}
	}
}

func TestValidateSavedManagedCredentialAttachesMismatchResource(t *testing.T) {
	path := filepath.Join(t.TempDir(), "network-a.token")
	if err := saveManagedToken(path, "pmcli_old"); err != nil {
		t.Fatal(err)
	}
	err := validateSavedManagedCredential(path, "pmcli_new")
	if err == nil {
		t.Fatal("different credential was accepted")
	}
	resource, detail, ok := diagnostic.Resource(err)
	if !ok || resource != path || detail != "operation=compare; reason=credential_mismatch" {
		t.Fatalf("mismatch diagnostic = %q, %q, %t", resource, detail, ok)
	}
}

func TestOrdinaryJoinTokenCanBeReplacedAfterRegistration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "network.token")
	if err := saveManagedToken(path, "ordinary-old-token"); err != nil {
		t.Fatal(err)
	}
	if err := validateSavedCredentialForJoin(path, "ordinary-old-token", "ordinary-new-token", false); err != nil {
		t.Fatalf("ordinary same-network token replacement was rejected before registration: %v", err)
	}
	if err := storeRegisteredCredential(path, "ordinary-new-token"); err != nil {
		t.Fatalf("storeRegisteredCredential() error = %v", err)
	}
	stored, err := secret.ReadProtectedText(path, maxCredentialFileBytes)
	if err != nil || strings.TrimSpace(stored) != "ordinary-new-token" {
		t.Fatalf("registered ordinary token = %q, %v", stored, err)
	}
	if err := validateSavedCredentialForJoin(path, "pmcli_old", "pmcli_new", false); err == nil {
		t.Fatal("CLI-managed credential replacement bypassed its mismatch guard")
	}
}

func TestJoinCredentialMismatchDoesNotResetUnregisteredEnrollment(t *testing.T) {
	root := t.TempDir()
	dirs := paths.Options{ConfigDir: filepath.Join(root, "config"), StateDir: filepath.Join(root, "state"), RuntimeDir: filepath.Join(root, "runtime")}
	if err := os.MkdirAll(dirs.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := saveManagedNetworkMetadata(dirs.StateDir, managedNetworkMetadata{Version: 1, APIURL: "https://api.example.test", NetworkID: "network-a", NodeID: "old-node", Unregistered: true}); err != nil {
		t.Fatal(err)
	}
	managedDir := filepath.Join(dirs.StateDir, "managed")
	tokenPath := filepath.Join(managedDir, "network-a.token")
	if err := saveManagedToken(tokenPath, "pmcli_old"); err != nil {
		t.Fatal(err)
	}
	revocationPath := filepath.Join(managedDir, "network-a.revoke")
	if err := os.WriteFile(revocationPath, []byte("old-revocation-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	metadataPath := filepath.Join(managedDir, "network-a.yaml")
	metadataBefore, err := os.ReadFile(metadataPath)
	if err != nil {
		t.Fatal(err)
	}
	app := &application{out: io.Discard, promptOut: io.Discard, in: strings.NewReader("")}
	bundle := serviceapi.JoinBundle{Version: 1, APIURL: "https://api.example.test", NetworkID: "network-a", EnrollmentToken: "pmcli_new"}
	err = runJoinBundleWithLock(context.Background(), app, joinOptions{nodeID: "new-node", dirs: dirs}, bundle, nil)
	if err == nil || !strings.Contains(err.Error(), "different managed service credential") {
		t.Fatalf("runJoinBundleWithLock() error = %v, want saved credential mismatch", err)
	}
	metadataAfter, err := os.ReadFile(metadataPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(metadataBefore, metadataAfter) {
		t.Fatal("unregistered metadata changed despite token mismatch")
	}
	keyAfter, err := os.ReadFile(revocationPath)
	if err != nil || string(keyAfter) != "old-revocation-key" {
		t.Fatalf("revocation key changed despite token mismatch: %q, %v", keyAfter, err)
	}
}

func TestFullLocalPreflightRejectsDifferentSavedNode(t *testing.T) {
	root := t.TempDir()
	dirs := paths.Options{
		ConfigDir:  filepath.Join(root, "config"),
		StateDir:   filepath.Join(root, "state"),
		RuntimeDir: filepath.Join(root, "runtime"),
	}
	if err := os.MkdirAll(dirs.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := saveManagedNetworkMetadata(dirs.StateDir, managedNetworkMetadata{
		Version: 1, APIURL: "https://api.example.test", NetworkID: "network-a", NodeID: "old-node",
	}); err != nil {
		t.Fatal(err)
	}
	bundle := serviceapi.JoinBundle{Version: 1, APIURL: "https://api.example.test", NetworkID: "network-a", EnrollmentToken: "pmcli_rotated"}
	err := preflightCLINetworkJoin(context.Background(), false, joinOptions{nodeID: "new-node", dirs: dirs}, bundle)
	if err == nil || !strings.Contains(err.Error(), "node ID") {
		t.Fatalf("preflight error = %v, want saved node identity rejection", err)
	}
	if _, err := os.Lstat(filepath.Join(dirs.StateDir, "managed", "network-a.token")); !os.IsNotExist(err) {
		t.Fatalf("credential file was written before identity preflight (err=%v)", err)
	}
}

func TestBrowserJoinPreservesRotatedCredentialForExistingNodeMismatch(t *testing.T) {
	root := t.TempDir()
	layout := paths.Layout{ConfigDir: filepath.Join(root, "config"), StateDir: filepath.Join(root, "state"), RuntimeDir: filepath.Join(root, "runtime")}
	if err := os.MkdirAll(layout.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := saveManagedNetworkMetadata(layout.StateDir, managedNetworkMetadata{Version: 1, APIURL: "https://api.example.test", NetworkID: "network-a", NodeID: "old-node"}); err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(layout.StateDir, "managed", "network-a.token")
	if err := saveManagedToken(tokenPath, "pmcli_old"); err != nil {
		t.Fatal(err)
	}
	bundle := serviceapi.JoinBundle{APIURL: "https://api.example.test", NetworkID: "network-a"}
	if err := preflightCLIServiceIdentity(layout.StateDir, bundle.NetworkID, bundle.APIURL); err != nil {
		t.Fatal(err)
	}
	canPersist, err := preflightCLIEnrollmentOwnership(layout, joinOptions{nodeID: "new-node"}, bundle)
	if !canPersist || err == nil || !strings.Contains(err.Error(), "different node ID") {
		t.Fatalf("ownership preflight = (%t, %v), want managed blocker", canPersist, err)
	}
	if err := storeManagedCLICredential(layout.StateDir, []string{bundle.NetworkID}, "pmcli_rotated"); err != nil {
		t.Fatal(err)
	}
	stored, err := secret.ReadProtectedText(tokenPath, maxCredentialFileBytes)
	if err != nil || strings.TrimSpace(stored) != "pmcli_rotated" {
		t.Fatalf("rotated same-service credential = %q, %v", stored, err)
	}
	metadata, err := readManagedNetworkMetadata(layout.StateDir, bundle.NetworkID)
	if err != nil || metadata.NodeID != "old-node" {
		t.Fatalf("existing enrollment metadata changed during rejected rejoin: %#v, %v", metadata, err)
	}
}

func TestBrowserJoinPreflightPreservesCredentialForDifferentService(t *testing.T) {
	root := t.TempDir()
	dirs := paths.Options{
		ConfigDir:  filepath.Join(root, "config"),
		StateDir:   filepath.Join(root, "state"),
		RuntimeDir: filepath.Join(root, "runtime"),
	}
	if err := os.MkdirAll(dirs.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := saveManagedNetworkMetadata(dirs.StateDir, managedNetworkMetadata{
		Version: 1, APIURL: "https://service-a.example.test", NetworkID: "shared-network", NodeID: "agent-a",
	}); err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(dirs.StateDir, "managed", "shared-network.token")
	if err := saveManagedToken(tokenPath, "pmcli_service_a"); err != nil {
		t.Fatal(err)
	}
	bundle := serviceapi.JoinBundle{Version: 1, APIURL: "https://service-b.example.test", NetworkID: "shared-network", EnrollmentToken: "pmcli_service_b"}
	err := preflightCLINetworkJoin(context.Background(), false, joinOptions{nodeID: "agent-a", dirs: dirs}, bundle)
	if err == nil || !strings.Contains(err.Error(), "different service") || !strings.Contains(err.Error(), "leave --local-only") {
		t.Fatalf("preflight error = %v, want actionable service mismatch", err)
	}
	stored, err := secret.ReadProtectedText(tokenPath, maxCredentialFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(stored) != "pmcli_service_a" {
		t.Fatalf("service A credential was replaced by %q", stored)
	}
}

func TestBrowserJoinStaticCollisionUpdatesOnlyExistingManagedCredential(t *testing.T) {
	root := t.TempDir()
	layout := paths.Layout{ConfigDir: filepath.Join(root, "config"), StateDir: filepath.Join(root, "state"), RuntimeDir: filepath.Join(root, "runtime")}
	if err := os.MkdirAll(layout.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := saveManagedNetworkMetadata(layout.StateDir, managedNetworkMetadata{Version: 1, APIURL: "https://api.example.test", NetworkID: "network-a", NodeID: "agent-a", CLIManaged: true}); err != nil {
		t.Fatal(err)
	}
	tokenA := filepath.Join(layout.StateDir, "managed", "network-a.token")
	if err := saveManagedToken(tokenA, "pmcli_old"); err != nil {
		t.Fatal(err)
	}
	configB := filepath.Join(layout.ConfigDir, "offline-b.yaml")
	keyB := filepath.Join(layout.ConfigDir, "offline-b.key")
	key, err := secret.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if err := secret.WriteNew(keyB, key); err != nil {
		t.Fatal(err)
	}
	staticConfig := config.Config{Version: 1, Mode: "static", Network: config.Network{ID: "offline-b", Name: "Offline B", CIDR: "10.91.0.0/24"}, Interface: config.Interface{PrivateKeyFile: keyB, Address: []string{"10.91.0.2/32"}, ListenPort: 51820}}
	configBytes, err := config.MarshalYAML(staticConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeConfigFile(configB, configBytes); err != nil {
		t.Fatal(err)
	}
	beforeConfigB, err := os.ReadFile(configB)
	if err != nil {
		t.Fatal(err)
	}
	beforeKeyB, err := os.ReadFile(keyB)
	if err != nil {
		t.Fatal(err)
	}

	bundles := []serviceapi.JoinBundle{
		{APIURL: "https://api.example.test", NetworkID: "network-a"},
		{APIURL: "https://api.example.test", NetworkID: "offline-b"},
	}
	options := []joinOptions{{nodeID: "agent-a"}, {nodeID: "agent-b"}}
	var ownedIDs []string
	var ownedOptions []joinOptions
	var ownedBundles []serviceapi.JoinBundle
	var blocker error
	for index, bundle := range bundles {
		if err := preflightCLIServiceIdentity(layout.StateDir, bundle.NetworkID, bundle.APIURL); err != nil {
			t.Fatalf("service identity preflight %s: %v", bundle.NetworkID, err)
		}
		canPersist, err := preflightCLIEnrollmentOwnership(layout, options[index], bundle)
		if canPersist {
			ownedIDs = append(ownedIDs, bundle.NetworkID)
			ownedOptions = append(ownedOptions, options[index])
			ownedBundles = append(ownedBundles, bundle)
		}
		if err != nil && blocker == nil {
			blocker = err
		}
	}
	if blocker == nil || !strings.Contains(blocker.Error(), "offline network configuration") {
		t.Fatalf("static collision = %v, want ownership rejection", blocker)
	}
	if err := savePendingCLINetworkMetadata(layout.StateDir, ownedIDs, ownedOptions, ownedBundles, "device-id", "credential-id"); err != nil {
		t.Fatal(err)
	}
	if err := storeManagedCLICredential(layout.StateDir, ownedIDs, "pmcli_rotated"); err != nil {
		t.Fatal(err)
	}
	storedA, err := secret.ReadProtectedText(tokenA, maxCredentialFileBytes)
	if err != nil || strings.TrimSpace(storedA) != "pmcli_rotated" {
		t.Fatalf("existing same-service credential = %q, %v", storedA, err)
	}
	afterConfigB, err := os.ReadFile(configB)
	if err != nil {
		t.Fatal(err)
	}
	afterKeyB, err := os.ReadFile(keyB)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeConfigB, afterConfigB) || !bytes.Equal(beforeKeyB, afterKeyB) {
		t.Fatal("foreign offline configuration or key changed during collision handling")
	}
	for _, path := range []string{filepath.Join(layout.StateDir, "managed", "offline-b.token"), filepath.Join(layout.StateDir, "managed", "offline-b.yaml")} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("static collision created managed ownership file %s (err=%v)", path, err)
		}
	}
}

func TestPendingCLIRetryRejectsModifiedOwnedConfiguration(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	stateDir := filepath.Join(root, "state")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(configDir, "network-a.yaml")
	if err := writeConfigFile(configPath, []byte("network: original\n")); err != nil {
		t.Fatal(err)
	}
	fingerprint, err := configFileFingerprint(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := saveManagedNetworkMetadata(stateDir, managedNetworkMetadata{Version: 1, APIURL: "https://api.example.test", NetworkID: "network-a", NodeID: "agent-a", CLIManaged: true, CLIPending: true, CLIConfigOwned: true, CLIConfigFingerprint: fingerprint}); err != nil {
		t.Fatal(err)
	}
	if err := writeConfigFile(configPath, []byte("network: user-edited\n")); err != nil {
		t.Fatal(err)
	}
	err = validatePendingFileOwnership(configDir, "network-a", managedNetworkMetadata{CLIPending: true, CLIConfigOwned: true, CLIConfigFingerprint: fingerprint})
	if err == nil || !strings.Contains(err.Error(), "configuration changed") {
		t.Fatalf("modified pending config validation = %v", err)
	}
}

func TestLegacyBrowserMetadataRefreshesCredentialWithoutReplacingUnverifiedConfig(t *testing.T) {
	root := t.TempDir()
	layout := paths.Layout{ConfigDir: filepath.Join(root, "config"), StateDir: filepath.Join(root, "state"), RuntimeDir: filepath.Join(root, "runtime")}
	if err := os.MkdirAll(layout.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(layout.ConfigDir, "network-a.yaml")
	if err := writeConfigFile(configPath, []byte("user-managed: keep\n")); err != nil {
		t.Fatal(err)
	}
	beforeConfig, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	metadata := managedNetworkMetadata{Version: 1, APIURL: "https://api.example.test", NetworkID: "network-a", NodeID: "agent-a", CLIManaged: true, CLIDeviceID: "device-a", CLICredentialID: "credential-old", CLIConfigOwned: true}
	if err := saveManagedNetworkMetadata(layout.StateDir, metadata); err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(layout.StateDir, "managed", "network-a.token")
	if err := saveManagedToken(tokenPath, "pmcli_old"); err != nil {
		t.Fatal(err)
	}
	bundle := serviceapi.JoinBundle{APIURL: metadata.APIURL, NetworkID: metadata.NetworkID, EnrollmentToken: "pmcli_new"}
	ids, options, bundles, blocker := selectSafeCLINetworks(layout, []joinOptions{{nodeID: "agent-a"}}, []serviceapi.JoinBundle{bundle}, metadata.CLIDeviceID)
	if blocker == nil || len(ids) != 1 || ids[0] != metadata.NetworkID {
		t.Fatalf("legacy safe selection = %v, %v; want credential-only recovery", ids, blocker)
	}
	if err := savePendingCLINetworkMetadata(layout.StateDir, ids, options, bundles, metadata.CLIDeviceID, "credential-new"); err != nil {
		t.Fatal(err)
	}
	if err := storeManagedCLICredential(layout.StateDir, ids, bundle.EnrollmentToken); err != nil {
		t.Fatal(err)
	}
	stored, err := secret.ReadProtectedText(tokenPath, maxCredentialFileBytes)
	if err != nil || strings.TrimSpace(stored) != "pmcli_new" {
		t.Fatalf("legacy reauthorization credential = %q, %v", stored, err)
	}
	if err := preflightCLINetworkJoin(context.Background(), false, joinOptions{nodeID: "agent-a", dirs: paths.Options{ConfigDir: layout.ConfigDir, StateDir: layout.StateDir, RuntimeDir: layout.RuntimeDir}}, bundle); err == nil || !strings.Contains(err.Error(), "configuration identity") {
		t.Fatalf("unverified legacy config was not blocked from replacement: %v", err)
	}
	afterConfig, err := os.ReadFile(configPath)
	if err != nil || !bytes.Equal(beforeConfig, afterConfig) {
		t.Fatalf("unverified legacy configuration changed: %q, %v", afterConfig, err)
	}
}

func TestBrowserJoinRotatesSameServiceNetworkAndPreservesForeignNetwork(t *testing.T) {
	root := t.TempDir()
	layout := paths.Layout{ConfigDir: filepath.Join(root, "config"), StateDir: filepath.Join(root, "state"), RuntimeDir: filepath.Join(root, "runtime")}
	if err := os.MkdirAll(layout.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	managedDir := filepath.Join(layout.StateDir, "managed")
	for _, metadata := range []managedNetworkMetadata{
		{Version: 1, APIURL: "https://api.example.test", NetworkID: "network-a", NodeID: "agent-a", CLIManaged: true},
		{Version: 1, APIURL: "https://foreign.example.test", NetworkID: "network-b", NodeID: "agent-b", CLIManaged: true},
	} {
		if err := saveManagedNetworkMetadata(layout.StateDir, metadata); err != nil {
			t.Fatal(err)
		}
	}
	tokenA := filepath.Join(managedDir, "network-a.token")
	tokenB := filepath.Join(managedDir, "network-b.token")
	if err := saveManagedToken(tokenA, "pmcli_old"); err != nil {
		t.Fatal(err)
	}
	if err := saveManagedToken(tokenB, "pmcli_foreign"); err != nil {
		t.Fatal(err)
	}
	metadataB := filepath.Join(managedDir, "network-b.yaml")
	beforeTokenB, err := os.ReadFile(tokenB)
	if err != nil {
		t.Fatal(err)
	}
	beforeMetadataB, err := os.ReadFile(metadataB)
	if err != nil {
		t.Fatal(err)
	}
	bundles := []serviceapi.JoinBundle{
		{Version: 1, APIURL: "https://api.example.test", NetworkID: "network-a", EnrollmentToken: "pmcli_rotated"},
		{Version: 1, APIURL: "https://api.example.test", NetworkID: "network-b", EnrollmentToken: "pmcli_rotated"},
	}
	options := []joinOptions{{nodeID: "agent-a"}, {nodeID: "agent-b"}}
	ids, safeOptions, safeBundles, blocker := selectSafeCLINetworks(layout, options, bundles, "device-id")
	if blocker == nil || len(ids) != 1 || ids[0] != "network-a" {
		t.Fatalf("safe selection = %v, error %v", ids, blocker)
	}
	if err := savePendingCLINetworkMetadata(layout.StateDir, ids, safeOptions, safeBundles, "device-id", "credential-id"); err != nil {
		t.Fatal(err)
	}
	if err := storeManagedCLICredential(layout.StateDir, ids, "pmcli_rotated"); err != nil {
		t.Fatal(err)
	}
	rotated, err := secret.ReadProtectedText(tokenA, maxCredentialFileBytes)
	if err != nil || strings.TrimSpace(rotated) != "pmcli_rotated" {
		t.Fatalf("network A credential = %q, %v", rotated, err)
	}
	if _, err := managedServiceClient(serviceConfigOptions{networkID: "network-a"}, layout); err != nil {
		t.Fatalf("rotated credential cannot be used for sync: %v", err)
	}
	afterTokenB, err := os.ReadFile(tokenB)
	if err != nil {
		t.Fatal(err)
	}
	afterMetadataB, err := os.ReadFile(metadataB)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeTokenB, afterTokenB) || !bytes.Equal(beforeMetadataB, afterMetadataB) {
		t.Fatal("foreign network files changed during partial credential rotation")
	}
}

func TestBrowserJoinDoesNotAdoptDifferentCLIDeviceMetadata(t *testing.T) {
	root := t.TempDir()
	layout := paths.Layout{ConfigDir: filepath.Join(root, "config"), StateDir: filepath.Join(root, "state"), RuntimeDir: filepath.Join(root, "runtime")}
	if err := saveManagedNetworkMetadata(layout.StateDir, managedNetworkMetadata{Version: 1, APIURL: "https://api.example.test", NetworkID: "network-a", NodeID: "agent-a", CLIManaged: true, CLIDeviceID: "previous-device"}); err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(layout.StateDir, "managed", "network-a.token")
	if err := saveManagedToken(tokenPath, "pmcli_old"); err != nil {
		t.Fatal(err)
	}
	bundle := serviceapi.JoinBundle{Version: 1, APIURL: "https://api.example.test", NetworkID: "network-a", EnrollmentToken: "pmcli_new"}
	ids, _, _, err := selectSafeCLINetworks(layout, []joinOptions{{nodeID: "agent-a"}}, []serviceapi.JoinBundle{bundle}, "current-device")
	if err == nil || len(ids) != 0 || !strings.Contains(err.Error(), "different CLI installation") {
		t.Fatalf("device adoption preflight = %v, %v", ids, err)
	}
	stored, readErr := secret.ReadProtectedText(tokenPath, maxCredentialFileBytes)
	if readErr != nil || strings.TrimSpace(stored) != "pmcli_old" {
		t.Fatalf("foreign device credential changed: %q, %v", stored, readErr)
	}
}

func TestNarrowReauthorizationInvalidatesOmittedSameServiceTokenOnly(t *testing.T) {
	stateDir := t.TempDir()
	for _, metadata := range []managedNetworkMetadata{
		{Version: 1, APIURL: "https://api.example.test", NetworkID: "network-a", NodeID: "agent-a", CLIManaged: true, CLIDeviceID: "device-a", CLICredentialID: "credential-a"},
		{Version: 1, APIURL: "https://api.example.test", NetworkID: "network-b", NodeID: "agent-b", CLIManaged: true, CLIDeviceID: "device-a", CLICredentialID: "credential-a"},
		{Version: 1, APIURL: "https://foreign.example.test", NetworkID: "network-c", NodeID: "agent-c", CLIManaged: true, CLIDeviceID: "device-a", CLICredentialID: "credential-a"},
	} {
		if err := saveManagedNetworkMetadata(stateDir, metadata); err != nil {
			t.Fatal(err)
		}
	}
	for networkID, token := range map[string]string{"network-a": "pmcli_old", "network-b": "pmcli_old", "network-c": "pmcli_foreign"} {
		if err := saveManagedToken(filepath.Join(stateDir, "managed", networkID+".token"), token); err != nil {
			t.Fatal(err)
		}
	}
	metadataBPath := filepath.Join(stateDir, "managed", "network-b.yaml")
	metadataCPath := filepath.Join(stateDir, "managed", "network-c.yaml")
	tokenCPath := filepath.Join(stateDir, "managed", "network-c.token")
	beforeB, err := os.ReadFile(metadataBPath)
	if err != nil {
		t.Fatal(err)
	}
	beforeC, err := os.ReadFile(metadataCPath)
	if err != nil {
		t.Fatal(err)
	}
	beforeTokenC, err := os.ReadFile(tokenCPath)
	if err != nil {
		t.Fatal(err)
	}
	previous, err := sameServiceManagedCLINetworks(stateDir, "https://api.example.test", "device-a")
	if err != nil || len(previous) != 2 || previous[0] != "network-a" || previous[1] != "network-b" {
		t.Fatalf("same-service networks = %v, %v", previous, err)
	}
	omitted, err := invalidateOmittedCLICredentials(stateDir, "https://api.example.test", "device-a", previous, []string{"network-a"})
	if err != nil || len(omitted.active) != 1 || omitted.active[0] != "network-b" {
		t.Fatalf("omitted networks = %v, %v", omitted, err)
	}
	if _, err := os.Lstat(filepath.Join(stateDir, "managed", "network-b.token")); !os.IsNotExist(err) {
		t.Fatalf("omitted network token remains: %v", err)
	}
	afterB, err := os.ReadFile(metadataBPath)
	if err != nil {
		t.Fatal(err)
	}
	afterC, err := os.ReadFile(metadataCPath)
	if err != nil {
		t.Fatal(err)
	}
	afterTokenC, err := os.ReadFile(tokenCPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeB, afterB) || !bytes.Equal(beforeC, afterC) || !bytes.Equal(beforeTokenC, afterTokenC) {
		t.Fatal("narrow scope reconciliation changed metadata or foreign-service credential")
	}
	previousAgain, err := sameServiceManagedCLINetworks(stateDir, "https://api.example.test", "device-a")
	if err != nil {
		t.Fatal(err)
	}
	omittedAgain, err := invalidateOmittedCLICredentials(stateDir, "https://api.example.test", "device-a", previousAgain, []string{"network-a"})
	if err != nil || len(omittedAgain.active) != 1 || omittedAgain.active[0] != "network-b" {
		t.Fatalf("second omitted-network report = %v, %v", omittedAgain, err)
	}
}

func TestOmittedScopeUsesExactNetworkIDSpelling(t *testing.T) {
	stateDir := t.TempDir()
	if err := saveManagedNetworkMetadata(stateDir, managedNetworkMetadata{Version: 1, APIURL: "https://api.example.test", NetworkID: "Office", NodeID: "agent-a", CLIManaged: true, CLIDeviceID: "device-a"}); err != nil {
		t.Fatal(err)
	}
	if err := saveManagedToken(filepath.Join(stateDir, "managed", "Office.token"), "pmcli_old"); err != nil {
		t.Fatal(err)
	}
	previous, err := sameServiceManagedCLINetworks(stateDir, "https://api.example.test", "device-a")
	if err != nil {
		t.Fatal(err)
	}
	omitted, err := invalidateOmittedCLICredentials(stateDir, "https://api.example.test", "device-a", previous, []string{"office"})
	if err != nil || len(omitted.active) != 1 || omitted.active[0] != "Office" {
		t.Fatalf("case-sensitive scope omission = %v, %v", omitted, err)
	}
	if _, err := os.Lstat(filepath.Join(stateDir, "managed", "Office.token")); !os.IsNotExist(err) {
		t.Fatalf("case-distinct old token remains: %v", err)
	}
}

func TestOmittedPendingNetworkIsReportedSeparately(t *testing.T) {
	stateDir := t.TempDir()
	if err := saveManagedNetworkMetadata(stateDir, managedNetworkMetadata{Version: 1, APIURL: "https://api.example.test", NetworkID: "network-pending", NodeID: "agent-a", CLIManaged: true, CLIDeviceID: "device-a", CLIPending: true}); err != nil {
		t.Fatal(err)
	}
	if err := saveManagedToken(filepath.Join(stateDir, "managed", "network-pending.token"), "pmcli_old"); err != nil {
		t.Fatal(err)
	}
	previous, err := sameServiceManagedCLINetworks(stateDir, "https://api.example.test", "device-a")
	if err != nil {
		t.Fatal(err)
	}
	omitted, err := invalidateOmittedCLICredentials(stateDir, "https://api.example.test", "device-a", previous, nil)
	if err != nil || len(omitted.pending) != 1 || omitted.pending[0] != "network-pending" || len(omitted.active) != 0 {
		t.Fatalf("pending omission = %#v, %v", omitted, err)
	}
}

func TestOmittedCredentialCleanupContinuesAfterUnreadableNetwork(t *testing.T) {
	stateDir := t.TempDir()
	for _, id := range []string{"network-b", "network-c"} {
		if err := saveManagedNetworkMetadata(stateDir, managedNetworkMetadata{Version: 1, APIURL: "https://api.example.test", NetworkID: id, NodeID: "agent-a", CLIManaged: true, CLIDeviceID: "device-a"}); err != nil {
			t.Fatal(err)
		}
	}
	managedDir := filepath.Join(stateDir, "managed")
	if err := os.Mkdir(filepath.Join(managedDir, "network-b.token"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := saveManagedToken(filepath.Join(managedDir, "network-c.token"), "pmcli_old"); err != nil {
		t.Fatal(err)
	}
	omitted, err := invalidateOmittedCLICredentials(stateDir, "https://api.example.test", "device-a", []string{"network-b", "network-c"}, []string{"network-a"})
	if err == nil || len(omitted.active) != 2 {
		t.Fatalf("cleanup outcome = %#v, %v", omitted, err)
	}
	if _, err := os.Lstat(filepath.Join(managedDir, "network-c.token")); !os.IsNotExist(err) {
		t.Fatalf("later omitted credential was not cleaned: %v", err)
	}
}

func TestBrowserScopeSnapshotDetectsConcurrentChanges(t *testing.T) {
	if !sameNetworkList([]string{"network-a", "network-b"}, []string{"network-a", "network-b"}) {
		t.Fatal("unchanged managed network scope was treated as changed")
	}
	if sameNetworkList([]string{"network-a"}, []string{"network-a", "network-b"}) {
		t.Fatal("newly managed network was not detected before credential exchange")
	}
	stateDir := t.TempDir()
	metadata := managedNetworkMetadata{Version: 1, APIURL: "https://api.example.test", NetworkID: "network-a", NodeID: "agent-a", CLIManaged: true, CLIDeviceID: "device-a", CLICredentialID: "credential-a"}
	if err := saveManagedNetworkMetadata(stateDir, metadata); err != nil {
		t.Fatal(err)
	}
	if err := saveManagedToken(filepath.Join(stateDir, "managed", "network-a.token"), "pmcli_old"); err != nil {
		t.Fatal(err)
	}
	before, err := snapshotServiceManagedCLINetworkScope(stateDir, metadata.APIURL, metadata.CLIDeviceID)
	if err != nil {
		t.Fatal(err)
	}
	if err := secret.ReplaceProtectedText(filepath.Join(stateDir, "managed", "network-a.token"), "pmcli_new"); err != nil {
		t.Fatal(err)
	}
	after, err := snapshotServiceManagedCLINetworkScope(stateDir, metadata.APIURL, metadata.CLIDeviceID)
	if err != nil {
		t.Fatal(err)
	}
	if reflect.DeepEqual(before, after) {
		t.Fatal("credential rotation without network membership change was not detected")
	}
}

func TestBrowserJoinPreflightRequiresMetadataToReplacePartialCLICredential(t *testing.T) {
	root := t.TempDir()
	dirs := paths.Options{
		ConfigDir:  filepath.Join(root, "config"),
		StateDir:   filepath.Join(root, "state"),
		RuntimeDir: filepath.Join(root, "runtime"),
	}
	if err := os.MkdirAll(dirs.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	managedDir := filepath.Join(dirs.StateDir, "managed")
	if err := os.MkdirAll(managedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(managedDir, "network-partial.token")
	if err := saveManagedToken(tokenPath, "pmcli_old"); err != nil {
		t.Fatal(err)
	}
	bundle := serviceapi.JoinBundle{Version: 1, APIURL: "https://api.example.test", NetworkID: "network-partial", EnrollmentToken: "pmcli_new"}
	err := preflightCLINetworkJoin(context.Background(), false, joinOptions{nodeID: "agent-a", dirs: dirs}, bundle)
	if err == nil || !strings.Contains(err.Error(), "no service metadata") || !strings.Contains(err.Error(), "leave --local-only") {
		t.Fatalf("preflight error = %v, want partial enrollment guidance", err)
	}
	stored, err := secret.ReadProtectedText(tokenPath, maxCredentialFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(stored) != "pmcli_old" {
		t.Fatalf("partial enrollment credential changed to %q", stored)
	}
}

func TestNoPersistableNetworksExplainsRotatedCredentialBoundary(t *testing.T) {
	err := noPersistableCLINetworksError(errors.New("foreign service collision"))
	for _, expected := range []string{"exchange succeeded", "returned credential was not stored", "previous credential may now be invalid", "rerun browser authorization"} {
		if !strings.Contains(err.Error(), expected) {
			t.Fatalf("error %q is missing %q", err, expected)
		}
	}
}

func TestSharedJoinRejectsReplacementPendingCLIKey(t *testing.T) {
	root := t.TempDir()
	dirs := paths.Options{ConfigDir: filepath.Join(root, "config"), StateDir: filepath.Join(root, "state"), RuntimeDir: filepath.Join(root, "runtime")}
	if err := os.MkdirAll(dirs.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	const networkID = "network-pending-key"
	originalKey, err := secret.Generate()
	if err != nil {
		t.Fatal(err)
	}
	replacementKey, err := secret.Generate()
	if err != nil {
		t.Fatal(err)
	}
	originalPath := filepath.Join(root, "original.key")
	if err := secret.WriteNew(originalPath, originalKey); err != nil {
		t.Fatal(err)
	}
	fingerprint, err := privateKeyFingerprint(originalPath)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dirs.ConfigDir, networkID+".key")
	if err := secret.WriteNew(keyPath, replacementKey); err != nil {
		t.Fatal(err)
	}
	if err := saveManagedNetworkMetadata(dirs.StateDir, managedNetworkMetadata{Version: 1, APIURL: "https://api.example.test", NetworkID: networkID, NodeID: "agent-a", CLIManaged: true, CLIPending: true, CLIKeyOwned: true, CLIKeyFingerprint: fingerprint}); err != nil {
		t.Fatal(err)
	}
	if err := saveManagedToken(filepath.Join(dirs.StateDir, "managed", networkID+".token"), "pmcli_same"); err != nil {
		t.Fatal(err)
	}
	app := &application{out: io.Discard, promptOut: io.Discard, in: strings.NewReader("")}
	err = runJoinBundleWithLock(context.Background(), app, joinOptions{nodeID: "agent-a", dirs: dirs}, serviceapi.JoinBundle{Version: 1, APIURL: "https://api.example.test", NetworkID: networkID, EnrollmentToken: "pmcli_same"}, nil)
	if err == nil || !strings.Contains(err.Error(), "private key changed") {
		t.Fatalf("join error = %v, want pending key identity rejection", err)
	}
}

func TestBrowserPreflightDefersStaleRevocationKeyForUnregisteredEnrollment(t *testing.T) {
	lookup := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lookup <- r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"version":1,"id":"network-a","name":"A","cidr":"10.80.0.0/24"}`)
	}))
	defer server.Close()
	root := t.TempDir()
	dirs := paths.Options{ConfigDir: filepath.Join(root, "config"), StateDir: filepath.Join(root, "state"), RuntimeDir: filepath.Join(root, "runtime")}
	if err := saveManagedNetworkMetadata(dirs.StateDir, managedNetworkMetadata{Version: 1, APIURL: server.URL, NetworkID: "network-a", NodeID: "old-agent", CLIManaged: true, Unregistered: true}); err != nil {
		t.Fatal(err)
	}
	if err := saveManagedToken(filepath.Join(dirs.StateDir, "managed", "network-a.token"), "pmcli_same"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirs.StateDir, "managed", "network-a.revoke"), []byte("stale unreadable key"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := preflightCLINetworkJoinWithUnderlay(context.Background(), false, joinOptions{nodeID: "new-agent", dirs: dirs}, serviceapi.JoinBundle{Version: 1, APIURL: server.URL, NetworkID: "network-a", EnrollmentToken: "pmcli_same"}, func(context.Context) (discovery.Underlay, error) {
		return discovery.Underlay{Name: "test", Addresses: []string{"192.0.2.1"}}, nil
	})
	if err != nil {
		t.Fatalf("preflight failed despite successful network lookup and synthetic underlay: %v", err)
	}
	select {
	case path := <-lookup:
		if path != "/api/v1/networks/network-a" {
			t.Fatalf("network lookup path = %q", path)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("network lookup did not happen; preflight exited early: %v", err)
	}
}

func TestPostJSONAttachesSanitizedTransportDiagnostic(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	apiURL := server.URL
	server.Close()

	const bodySecret = "authorization-code-private"
	_, err := postJSON(context.Background(), apiURL, "/api/v1/cli/token", []byte(`{"code":"`+bodySecret+`"}`), false)
	if err == nil || err.Error() != "service authorization request failed" {
		t.Fatalf("postJSON() error = %v, want underlying transport failure", err)
	}
	if strings.Contains(err.Error(), bodySecret) {
		t.Fatalf("transport error leaked request body: %v", err)
	}
	resource, detail, ok := diagnostic.Resource(err)
	if !ok || resource != apiURL+"/api/v1/cli/token" || detail != "operation=post; reason=transport_failure" {
		t.Fatalf("transport diagnostic = %q, %q, %t", resource, detail, ok)
	}
}

func TestPostJSONAttachesHTTPStatusDiagnosticWithoutResponseBody(t *testing.T) {
	const bodySecret = "response-body-secret"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, bodySecret)
	}))
	defer server.Close()
	_, err := postJSON(context.Background(), server.URL, "/api/v1/cli/token", []byte(`{"code":"request-secret"}`), false)
	if err == nil || !strings.Contains(err.Error(), "HTTP 401") || strings.Contains(err.Error(), bodySecret) || strings.Contains(err.Error(), "request-secret") {
		t.Fatalf("postJSON() error = %v, want concise HTTP status without secrets", err)
	}
	resource, detail, ok := diagnostic.Resource(err)
	if !ok || resource != server.URL+"/api/v1/cli/token" || detail != "method=POST; status=401" {
		t.Fatalf("HTTP diagnostic = %q, %q, %t", resource, detail, ok)
	}
}

func TestBrowserJoinFailureReportsRemoteRegistrationProgress(t *testing.T) {
	registered := describeBrowserJoinFailure("network-b", []string{"network-a"}, &joinRemoteRegistrationError{state: "registered", err: errors.New("peer refresh failed")})
	if registered == nil || !strings.Contains(registered.Error(), "network-b has a remote peer registration") || !strings.Contains(registered.Error(), "network-a") {
		t.Fatalf("registered failure message = %v", registered)
	}
	unknown := describeBrowserJoinFailure("network-c", nil, &joinRemoteRegistrationError{state: "unknown", err: errors.New("connection dropped")})
	if unknown == nil || !strings.Contains(unknown.Error(), "outcome is unknown") {
		t.Fatalf("unknown failure message = %v", unknown)
	}
	partial := describeBrowserJoinFailure("network-b", []string{"network-a"}, errors.New("registration failed"))
	if !strings.Contains(partial.Error(), "rerun browser authorization") || strings.Contains(partial.Error(), "--token-file") {
		t.Fatalf("partial retry message = %v, want browser reauthorization guidance", partial)
	}
}

func TestBrowserJoinFailureReportsOmittedScope(t *testing.T) {
	err := summarizeBrowserJoinFailures([]string{"network-a"}, omittedCLINetworks{active: []string{"network-b"}, pending: []string{"network-c"}}, errors.New("network D failed"))
	for _, expected := range []string{"network-a", "network-b", "network-c", "network D failed"} {
		if !strings.Contains(err.Error(), expected) {
			t.Fatalf("partial enrollment error %q omitted %q", err, expected)
		}
	}
}

func TestCreateCLIAuthorizationSendsDeviceAndPKCEParameters(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request map[string]string
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decode authorization request: %v", err)
		}
		for key, want := range map[string]string{
			"callback_uri":   "http://127.0.0.1:12345/oauth/callback/path",
			"state":          "state-value",
			"code_challenge": "challenge-value",
			"device_name":    "test-device",
			"device_id":      "device-id-value",
		} {
			if request[key] != want {
				t.Errorf("authorization field %s = %q, want %q", key, request[key], want)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"request_id":"request-id","authorization_url":"https://dashboard.example.test/cli?request_id=request-id"}`)
	}))
	defer server.Close()

	response, err := createCLIAuthorization(context.Background(), server.URL, "http://127.0.0.1:12345/oauth/callback/path", "state-value", "challenge-value", "test-device", "device-id-value", false)
	if err != nil {
		t.Fatal(err)
	}
	if response.RequestID != "request-id" {
		t.Fatalf("request ID = %q", response.RequestID)
	}
}

func TestCLIInstallationIDIs32ByteBase64URL(t *testing.T) {
	value, err := randomURLToken(32)
	if err != nil {
		t.Fatal(err)
	}
	if !validCLIInstallationID(value) {
		t.Fatalf("generated device ID %q was rejected", value)
	}
	if validCLIInstallationID("short") {
		t.Fatal("short device ID was accepted")
	}
}

func TestLoadOrCreateCLIInstallationIDPersistsProtectedValue(t *testing.T) {
	root := t.TempDir()
	options := paths.Options{
		ConfigDir:  filepath.Join(root, "config"),
		StateDir:   filepath.Join(root, "state"),
		RuntimeDir: filepath.Join(root, "runtime"),
	}
	first, err := loadOrCreateCLIInstallationID(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	second, err := loadOrCreateCLIInstallationID(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	if first != second || !validCLIInstallationID(first) {
		t.Fatalf("device IDs = %q and %q", first, second)
	}
	path := filepath.Join(options.StateDir, "managed", "cli-device-id")
	stored, err := secret.ReadProtectedText(path, maxCredentialFileBytes)
	if err != nil || strings.TrimSpace(stored) != first {
		t.Fatalf("protected device ID = %q, %v", stored, err)
	}
}

func TestStoreManagedCLICredentialUpdatesOnlyCLICredentials(t *testing.T) {
	stateDir := t.TempDir()
	managedDir := filepath.Join(stateDir, "managed")
	if err := os.MkdirAll(managedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	firstPath := filepath.Join(managedDir, "network-a.token")
	secondPath := filepath.Join(managedDir, "network-b.token")
	if err := saveManagedToken(firstPath, "pmcli_old"); err != nil {
		t.Fatal(err)
	}
	if err := saveManagedToken(secondPath, "pmcli_old"); err != nil {
		t.Fatal(err)
	}
	if err := storeManagedCLICredential(stateDir, []string{"network-a", "network-b"}, "pmcli_new"); err != nil {
		t.Fatalf("storeManagedCLICredential() error = %v", err)
	}
	for _, path := range []string{firstPath, secondPath} {
		value, err := secret.ReadProtectedText(path, maxCredentialFileBytes)
		if err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(value) != "pmcli_new" {
			t.Fatalf("credential at %s = %q", path, value)
		}
	}
}

func TestStoreManagedCLICredentialPreservesJoinTokenAndPreflightsAllPaths(t *testing.T) {
	stateDir := t.TempDir()
	managedDir := filepath.Join(stateDir, "managed")
	if err := os.MkdirAll(managedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	firstPath := filepath.Join(managedDir, "network-a.token")
	if err := saveManagedToken(firstPath, "join-bundle-token"); err != nil {
		t.Fatal(err)
	}
	if err := storeManagedCLICredential(stateDir, []string{"network-a", "network-b"}, "pmcli_new"); err == nil {
		t.Fatal("unrelated join token was replaced")
	}
	value, err := secret.ReadProtectedText(firstPath, maxCredentialFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(value) != "join-bundle-token" {
		t.Fatalf("unrelated token changed to %q", value)
	}
}

func TestStoreManagedCLICredentialDoesNotPartiallyUpdateWhenPathIsUnsafe(t *testing.T) {
	stateDir := t.TempDir()
	managedDir := filepath.Join(stateDir, "managed")
	if err := os.MkdirAll(managedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	firstPath := filepath.Join(managedDir, "network-a.token")
	if err := saveManagedToken(firstPath, "pmcli_old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(managedDir, "network-b.token"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := storeManagedCLICredential(stateDir, []string{"network-a", "network-b"}, "pmcli_new"); err == nil {
		t.Fatal("unsafe target path was accepted")
	}
	value, err := secret.ReadProtectedText(firstPath, maxCredentialFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(value) != "pmcli_old" {
		t.Fatalf("preflight failure partially replaced credential with %q", value)
	}
}
