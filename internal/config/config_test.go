package config

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"

	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixture() Config {
	key := make([]byte, 32)
	key[0] = 1
	return Config{Version: 1, Mode: "static", Network: Network{ID: "network-home", Name: "Home Network"}, Interface: Interface{PrivateKeyFile: "keys/local.key", Address: []string{"10.80.0.1/32", "fd80::1/128"}, ListenPort: 51820}, Peers: []Peer{{PublicKey: base64.StdEncoding.EncodeToString(key), AllowedIPs: []string{"10.80.0.2/32", "fd80::2/128"}, Endpoint: "127.0.0.1:51821", PersistentKeepaliveSeconds: 25}}}
}

func TestSharedValidators(t *testing.T) {
	for _, test := range []struct {
		value string
		want  bool
	}{
		{"network-1", true}, {".", false}, {"..", false}, {"bad/id", false}, {strings.Repeat("a", 129), false},
	} {
		if got := ValidIdentifier(test.value); got != test.want {
			t.Errorf("ValidIdentifier(%q) = %t, want %t", test.value, got, test.want)
		}
	}
	if !IsAllZeroKey(make([]byte, 32)) || IsAllZeroKey([]byte{1}) {
		t.Fatal("IsAllZeroKey did not distinguish zero and nonzero keys")
	}
	if !IsPrivateIPv4Prefix(netip.MustParsePrefix("10.0.0.0/8")) || IsPrivateIPv4Prefix(netip.MustParsePrefix("8.8.8.0/24")) {
		t.Fatal("IsPrivateIPv4Prefix returned an unexpected result")
	}
}
func TestValidate(t *testing.T) {
	for _, os := range []string{"linux", "darwin", "windows", "android"} {
		if err := Validate(fixture(), os); err != nil {
			t.Fatalf("%s: %v", os, err)
		}
	}
	cases := []struct {
		name   string
		change func(*Config)
	}{
		{"version", func(c *Config) { c.Version = 2 }},
		{"mode", func(c *Config) { c.Mode = "managed" }},
		{"id", func(c *Config) { c.Network.ID = "bad/id" }},
		{"empty name", func(c *Config) { c.Network.Name = " \t" }},
		{"network CIDR noncanonical", func(c *Config) { c.Network.CIDR = "10.90.0.1/24" }},
		{"network CIDR public", func(c *Config) { c.Network.CIDR = "8.8.8.0/24" }},
		{"network CIDR broad", func(c *Config) { c.Network.CIDR = "10.0.0.0/7" }},
		{"network CIDR crosses private boundary", func(c *Config) { c.Network.CIDR = "192.168.0.0/15" }},
		{"network CIDR too small", func(c *Config) { c.Network.CIDR = "10.90.0.0/31" }},
		{"network CIDR IPv6", func(c *Config) { c.Network.CIDR = "fd00::/64" }},
		{"key reference", func(c *Config) { c.Interface.PrivateKeyFile = "" }},
		{"port", func(c *Config) { c.Interface.ListenPort = 65536 }},
		{"address", func(c *Config) { c.Interface.Address = []string{"not-a-cidr"} }},
		{"address overlap", func(c *Config) { c.Interface.Address = []string{"10.80.0.1/24", "10.80.0.2/32"} }},
		{"address default route", func(c *Config) { c.Interface.Address = []string{"10.80.0.1/0"} }},
		{"address multicast", func(c *Config) { c.Interface.Address = []string{"224.0.0.1/32"} }},
		{"mapped IPv6", func(c *Config) { c.Interface.Address = []string{"::ffff:10.80.0.1/128"} }},
		{"bad key", func(c *Config) { c.Peers[0].PublicKey = "secret-invalid-key" }},
		{"zero key", func(c *Config) { c.Peers[0].PublicKey = base64.StdEncoding.EncodeToString(make([]byte, 32)) }},
		{"duplicate key", func(c *Config) { c.Peers = append(c.Peers, c.Peers[0]) }},
		{"hostname endpoint", func(c *Config) { c.Peers[0].Endpoint = "do-not-resolve.example:51820" }},
		{"zero endpoint port", func(c *Config) { c.Peers[0].Endpoint = "192.0.2.1:0" }},
		{"unspecified endpoint", func(c *Config) { c.Peers[0].Endpoint = "0.0.0.0:1" }},
		{"broadcast endpoint", func(c *Config) { c.Peers[0].Endpoint = "255.255.255.255:1" }},
		{"endpoint in local tunnel prefix", func(c *Config) {
			c.Interface.Address = []string{"10.80.0.1/24"}
			c.Peers[0].Endpoint = "10.80.0.3:51821"
		}},
		{"endpoint in own allowed route", func(c *Config) { c.Peers[0].Endpoint = "10.80.0.2:51821" }},
		{"endpoint in other peer route", func(c *Config) {
			p := c.Peers[0]
			b := make([]byte, 32)
			b[0] = 2
			p.PublicKey = base64.StdEncoding.EncodeToString(b)
			p.Endpoint = "10.80.0.2:51822"
			p.AllowedIPs = []string{"10.80.0.3/32"}
			c.Peers = append(c.Peers, p)
		}},
		{"keepalive", func(c *Config) { c.Peers[0].PersistentKeepaliveSeconds = -1 }},
		{"route host bits", func(c *Config) { c.Peers[0].AllowedIPs = []string{"10.80.0.2/24"} }},
		{"route owns local", func(c *Config) { c.Peers[0].AllowedIPs = []string{"10.80.0.0/24"} }},
		{"default route", func(c *Config) { c.Peers[0].AllowedIPs = []string{"0.0.0.0/0"} }},
		{"route duplicates", func(c *Config) { c.Peers[0].AllowedIPs = []string{"10.80.0.2/32", "10.80.0.2/32"} }},
		{"route overlaps peers", func(c *Config) {
			p := c.Peers[0]
			b := make([]byte, 32)
			b[0] = 2
			p.PublicKey = base64.StdEncoding.EncodeToString(b)
			p.Endpoint = "127.0.0.1:51822"
			c.Peers = append(c.Peers, p)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := fixture()
			tc.change(&c)
			if err := Validate(c, "linux"); err == nil {
				t.Fatal("accepted invalid configuration")
			} else if strings.Contains(err.Error(), "secret-invalid-key") {
				t.Fatal("error leaked input")
			}
		})
	}
	emptyPeers := fixture()
	emptyPeers.Peers = nil
	if err := Validate(emptyPeers, "linux"); err != nil {
		t.Fatalf("empty peer set rejected: %v", err)
	}
	c := fixture()
	c.Network.CIDR = "10.90.0.0/24"
	if err := Validate(c, "linux"); err != nil {
		t.Fatalf("valid network CIDR rejected: %v", err)
	}
	c.Interface.Name = "wg-prod"
	if err := Validate(c, "linux"); err != nil {
		t.Fatal(err)
	}
	for _, os := range []string{"darwin", "windows", "android"} {
		if err := Validate(c, os); err == nil {
			t.Fatalf("accepted Linux override on %s", os)
		}
	}
}

func TestValidateReportsDuplicatePeerEndpoint(t *testing.T) {
	cfg := fixture()
	second := cfg.Peers[0]
	key := make([]byte, 32)
	key[0] = 2
	second.PublicKey = base64.StdEncoding.EncodeToString(key)
	second.AllowedIPs = []string{"10.80.0.3/32"}
	cfg.Peers = append(cfg.Peers, second)

	err := Validate(cfg, "linux")
	if err == nil || !strings.Contains(err.Error(), "peers[1].endpoint 127.0.0.1:51821 duplicates peers[0].endpoint") {
		t.Fatalf("duplicate endpoint error = %v, want the endpoint and both peer indexes", err)
	}
}
func TestLoadStrictAndRelativePath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "static.yaml")
	data, err := json.Marshal(fixture())
	if err != nil {
		t.Fatal(err)
	}
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(string(data))
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Interface.PrivateKeyFile != filepath.Join(dir, "keys", "local.key") {
		t.Fatal("key path not relative to config")
	}
	// Load must not require the referenced key to exist.
	if _, err := os.Stat(cfg.Interface.PrivateKeyFile); !os.IsNotExist(err) {
		t.Fatal("unexpected key fixture")
	}
	for name, mutate := range map[string]func(string) string{
		"duplicate":                  func(s string) string { return strings.Replace(s, `"version":1`, `"version":1,"version":1`, 1) },
		"case-insensitive duplicate": func(s string) string { return strings.Replace(s, `"version":1`, `"version":1,"Version":1`, 1) },
		"unknown": func(s string) string {
			return strings.Replace(s, `"mode":"static"`, `"mode":"static","password":"do-not-echo"`, 1)
		},
		"missing": func(s string) string { return strings.Replace(s, `"version":1,`, "", 1) },
		"empty explicit interface": func(s string) string {
			return strings.Replace(s, `"listen_port":51820`, `"listen_port":51820,"name":""`, 1)
		},
		"case spelling":      func(s string) string { return strings.Replace(s, `"version":1`, `"VERSION":1`, 1) },
		"trailing":           func(s string) string { return s + ` {}` },
		"null":               func(s string) string { return strings.Replace(s, `"name":"Home Network"`, `"name":null`, 1) },
		"type":               func(s string) string { return strings.Replace(s, `"version":1`, `"version":"do-not-echo"`, 1) },
		"fractional version": func(s string) string { return strings.Replace(s, `"version":1`, `"version":1.9`, 1) },
		"fractional port":    func(s string) string { return strings.Replace(s, `"listen_port":51820`, `"listen_port":51820.9`, 1) },
		"fractional keepalive": func(s string) string {
			return strings.Replace(s, `"persistent_keepalive_seconds":25`, `"persistent_keepalive_seconds":25.9`, 1)
		},
		"syntax": func(s string) string { return `{"secret":"do-not-echo"` },
	} {
		t.Run(name, func(t *testing.T) {
			write(mutate(string(data)))
			_, err := Load(path)
			if err == nil {
				t.Fatal("accepted malformed YAML")
			}
			if strings.Contains(err.Error(), "do-not-echo") {
				t.Fatal("error leaked input")
			}
		})
	}
	write(strings.Repeat(" ", MaxSize+1))
	if _, err := Load(path); err == nil {
		t.Fatal("accepted oversized input")
	}
}

func TestPublicTemplates(t *testing.T) {
	for _, name := range []string{"peer-a.yaml", "peer-b.yaml"} {
		cfg, err := Load(filepath.Join("..", "..", "examples", name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(cfg.Peers) != 1 {
			t.Fatal("each template must describe the other peer")
		}
	}
}

func TestLoadPreservesOpenError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.yaml")
	_, err := Load(path)
	var pathErr *os.PathError
	if !errors.Is(err, os.ErrNotExist) || !errors.As(err, &pathErr) || pathErr.Path != path {
		t.Fatalf("lost underlying open error: %v", err)
	}
	if trace, ok := diagnostic.StackTrace(err); !ok || !strings.Contains(trace, "internal/config.Load") {
		t.Fatalf("missing load stack: %q", trace)
	}
}

func TestLoadRejectsAndRedactsInvalidInteger(t *testing.T) {
	data, err := json.Marshal(fixture())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "invalid.yaml")
	data = bytes.Replace(data, []byte(`"version":1`), []byte(`"version":"SECRET-VALUE"`), 1)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	_, err = Load(path)
	if !strings.Contains(err.Error(), "static config contains an invalid integer field") || strings.Contains(err.Error(), "SECRET-VALUE") {
		t.Fatalf("unsafe or missing decode context: %v", err)
	}
}

func TestLoadProvidesSafeYAMLLocation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "invalid.yaml")
	data := []byte("version: 1\nmode: static\nnetwork:\n  name: Home\ninterface:\n  listen_port: SECRET-VALUE\n")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil || strings.Contains(err.Error(), "SECRET-VALUE") || !strings.Contains(err.Error(), "invalid integer field") {
		t.Fatalf("unsafe or unhelpful default error: %v", err)
	}
	resource, detail, ok := diagnostic.Resource(err)
	if !ok || resource != path || detail != "YAML line 6, column 16" {
		t.Fatalf("resource diagnostics = %q, %q, %t", resource, detail, ok)
	}
}

func TestLoadProvidesSafeDecodeErrorLocation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "invalid.yaml")
	if err := os.WriteFile(path, []byte("version: 1\nmode: static\nnetwork: []\nSECRET-VALUE: hidden\n"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil || strings.Contains(err.Error(), "SECRET-VALUE") || !strings.Contains(err.Error(), "decode static YAML config") {
		t.Fatalf("unsafe or unhelpful default error: %v", err)
	}
	resource, detail, ok := diagnostic.Resource(err)
	if !ok || resource != path || detail != "YAML line 3" {
		t.Fatalf("resource diagnostics = %q, %q, %t", resource, detail, ok)
	}
}
