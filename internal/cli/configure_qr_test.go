package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
)

func TestParseJoinAuthMode(t *testing.T) {
	cases := []struct {
		input   string
		want    string
		wantErr bool
	}{
		{"", "", false},
		{"browser", cliAuthModeBrowser, false},
		{"BROWSER", cliAuthModeBrowser, false},
		{"qr", cliAuthModeQRCode, false},
		{"qr_code", cliAuthModeQRCode, false},
		{"qr-code", cliAuthModeQRCode, false},
		{"invalid", "", true},
	}
	for _, tc := range cases {
		got, err := parseJoinAuthMode(tc.input)
		if (err != nil) != tc.wantErr {
			t.Errorf("parseJoinAuthMode(%q) err = %v, wantErr %v", tc.input, err, tc.wantErr)
			continue
		}
		if got != tc.want {
			t.Errorf("parseJoinAuthMode(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
}

func TestNormalizeQRCodeInput(t *testing.T) {
	cases := []struct {
		raw  string
		want string
		ok   bool
	}{
		{"12345678", "12345678", true},
		{"1234 5678", "12345678", true},
		{"1234-5678", "12345678", true},
		{" 0012 - 3456 \n", "00123456", true},
		{"1234567", "", false},
		{"123456789", "", false},
		{"1234abcd", "", false},
		{"", "", false},
	}
	for _, tc := range cases {
		got, ok := normalizeQRCodeInput(tc.raw)
		if ok != tc.ok || got != tc.want {
			t.Errorf("normalizeQRCodeInput(%q) = (%q, %v), want (%q, %v)", tc.raw, got, ok, tc.want, tc.ok)
		}
	}
}

func TestRenderQRCodeTerminal(t *testing.T) {
	rendered, err := renderQRCodeTerminal("https://dashboard.example.com/?cli_request=test")
	if err != nil {
		t.Fatalf("renderQRCodeTerminal failed: %v", err)
	}
	if !strings.ContainsAny(rendered, "█▀▄") {
		t.Fatalf("expected Unicode block characters in QR output, got %q", rendered)
	}
	lines := strings.Split(strings.TrimSuffix(rendered, "\n"), "\n")
	if len(lines) < 10 {
		t.Fatalf("expected at least 10 QR lines, got %d", len(lines))
	}
}

func TestReadQRCodeInputRetriesOnInvalidCode(t *testing.T) {
	input := strings.NewReader("abc\n1234 5678\n")
	var output bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	code, err := readQRCodeInput(ctx, input, &output)
	if err != nil {
		t.Fatalf("readQRCodeInput failed: %v", err)
	}
	if code != "12345678" {
		t.Fatalf("got code %q, want %q", code, "12345678")
	}
	if !strings.Contains(output.String(), "Invalid code") {
		t.Fatalf("expected retry message in output, got %q", output.String())
	}
}

func TestSelectChoiceModel(t *testing.T) {
	choices := []selectChoice{
		{id: "first", title: "First", description: "First option"},
		{id: "second", title: "Second", description: "Second option"},
	}
	model := newSelectChoiceModel("Pick one", choices, false)
	next, _ := model.Update(tea.KeyPressMsg{Code: tea.KeyDown})
	next, _ = next.(selectChoiceModel).Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	finished := next.(selectChoiceModel)
	if !finished.done || finished.cancelled || finished.selected != "second" {
		t.Fatalf("unexpected model state: done=%v cancelled=%v selected=%q", finished.done, finished.cancelled, finished.selected)
	}
	cancelModel := newSelectChoiceModel("Pick one", choices, false)
	cancelled, _ := cancelModel.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	if !cancelled.(selectChoiceModel).cancelled {
		t.Fatal("expected escape to cancel selection")
	}
}

func TestConfigureCommandValidation(t *testing.T) {
	var out, errOut bytes.Buffer
	app := &application{out: &out, promptOut: &errOut, in: strings.NewReader("")}
	root := newRootCommand(app)
	root.SetArgs([]string{"configure", "--install-service", "--skip-service"})
	if err := root.Execute(); err == nil || !strings.Contains(err.Error(), "cannot be used together") {
		t.Fatalf("expected mutually exclusive flag error, got %v", err)
	}

	root = newRootCommand(&application{out: &out, promptOut: &errOut, in: strings.NewReader("")})
	root.SetArgs([]string{"configure", "--skip-service", "--auth-mode", "bogus"})
	if err := root.Execute(); err == nil || !strings.Contains(err.Error(), "--auth-mode") {
		t.Fatalf("expected invalid auth-mode error, got %v", err)
	}

	root = newRootCommand(&application{out: &out, promptOut: &errOut, in: strings.NewReader("")})
	root.SetArgs([]string{"configure", "--install-service", "--token", "   "})
	if err := root.Execute(); err == nil || !strings.Contains(err.Error(), "cannot be empty") {
		t.Fatalf("expected whitespace token error, got %v", err)
	}

	root = newRootCommand(&application{out: &out, promptOut: &errOut, in: strings.NewReader("")})
	root.SetArgs([]string{"configure", "--install-service", "--token-file", ""})
	if err := root.Execute(); err == nil || !strings.Contains(err.Error(), "--token-file") {
		t.Fatalf("expected empty token-file error, got %v", err)
	}
}

func TestQRAuthorizationHTTPHelpers(t *testing.T) {
	var seenCreate map[string]string
	var seenExchange map[string]string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/cli/authorization":
			body, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(body, &seenCreate)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"request_id":        "req-123",
				"authorization_url": "https://dashboard.example.com/?cli_request=req-123",
			})
		case "/api/v1/cli/token":
			body, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(body, &seenExchange)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"credential_id": "cred-1",
				"credential":    "pmcli_test_credential",
				"network_ids":   []string{"net-1"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	start, err := createCLIQRAuthorization(context.Background(), server.URL, "state-val", "challenge-val", "my-node", "dev-id", true)
	if err != nil {
		t.Fatalf("createCLIQRAuthorization failed: %v", err)
	}
	if start.RequestID != "req-123" || seenCreate["auth_mode"] != cliAuthModeQRCode {
		t.Fatalf("unexpected start/payload: %#v / %#v", start, seenCreate)
	}
	cred, err := exchangeCLIQRCode(context.Background(), server.URL, "req-123", "12345678", "verifier-val", true)
	if err != nil {
		t.Fatalf("exchangeCLIQRCode failed: %v", err)
	}
	if cred.CredentialID != "cred-1" || seenExchange["request_id"] != "req-123" || seenExchange["redirect_uri"] != cliQRCodeCallbackURI || seenExchange["code"] != "12345678" {
		t.Fatalf("unexpected cred/payload: %#v / %#v", cred, seenExchange)
	}
}

func TestWrapNetworkErrorOmitsEmptyNetworkID(t *testing.T) {
	base := context.Canceled
	if got := wrapNetworkError("", base); got != base {
		t.Fatalf("wrapNetworkError empty id = %v, want %v", got, base)
	}
	if got := wrapNetworkError("   ", base); got != base {
		t.Fatalf("wrapNetworkError blank id = %v, want %v", got, base)
	}
	if got := wrapNetworkError("mesh-1", base).Error(); !strings.Contains(got, `network "mesh-1"`) {
		t.Fatalf("wrapNetworkError named id = %q, want network \"mesh-1\" prefix", got)
	}
}

func TestParseConfigureEngineAndEnv(t *testing.T) {
	cases := []struct {
		raw     string
		goos    string
		want    string
		wantErr bool
	}{
		{"", "linux", "", false},
		{"auto", "linux", "", false},
		{"kernel", "linux", "kernel", false},
		{"kernel", "windows", "kernel", false},
		{"kernel", "darwin", "", true},
		{"userspace", "darwin", "userspace", false},
		{"USERSPACE", "linux", "userspace", false},
		{"bogus", "linux", "", true},
	}
	for _, tc := range cases {
		got, err := parseConfigureEngine(tc.raw, tc.goos)
		if (err != nil) != tc.wantErr {
			t.Errorf("parseConfigureEngine(%q, %q) err = %v, wantErr %v", tc.raw, tc.goos, err, tc.wantErr)
			continue
		}
		if got != tc.want {
			t.Errorf("parseConfigureEngine(%q, %q) = %q, want %q", tc.raw, tc.goos, got, tc.want)
		}
	}
	if env := serviceEnvForEngine(""); len(env) != 0 {
		t.Fatalf("serviceEnvForEngine(\"\") = %v, want empty", env)
	}
	if env := serviceEnvForEngine("userspace"); len(env) != 1 || env[0] != "PEERIMETER_WG_ENGINE=userspace" {
		t.Fatalf("serviceEnvForEngine(userspace) = %v", env)
	}
	if env := serviceEnvForEngine("kernel"); len(env) != 1 || env[0] != "PEERIMETER_WG_ENGINE=kernel" {
		t.Fatalf("serviceEnvForEngine(kernel) = %v", env)
	}
	if len(configureEngineChoices("darwin")) != 2 {
		t.Fatalf("expected 2 engine choices on darwin (no kernel), got %d", len(configureEngineChoices("darwin")))
	}
	if len(configureEngineChoices("linux")) != 3 {
		t.Fatalf("expected 3 engine choices on linux, got %d", len(configureEngineChoices("linux")))
	}
	var out, errOut bytes.Buffer
	root := newRootCommand(&application{out: &out, promptOut: &errOut, in: strings.NewReader("")})
	root.SetArgs([]string{"configure", "--skip-service", "--engine", "userspace"})
	if err := root.Execute(); err == nil || !strings.Contains(err.Error(), "cannot be used with --skip-service") {
		t.Fatalf("expected --engine + --skip-service rejection, got %v", err)
	}
}
