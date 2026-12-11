package maintenance

import (
	"crypto/rand"
	"encoding/base64"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func testWGKey(t *testing.T) string {
	t.Helper()
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b[:])
}

func validTestConfig(t *testing.T) Config {
	t.Helper()
	priv := testWGKey(t)
	pub := testWGKey(t)
	raw := "[Interface]\n" +
		"PrivateKey = " + priv + "\n" +
		"Address = 10.250.0.2/24\n" +
		"ListenPort = 51829\n\n" +
		"[Peer]\n" +
		"PublicKey = " + pub + "\n" +
		"AllowedIPs = 10.250.0.1/32\n" +
		"Endpoint = 203.0.113.10:51829\n" +
		"PersistentKeepalive = 25\n"
	cfg, err := ParseConfig("/var/lib/peerimeter-agent/pm-support.conf", raw)
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	return cfg
}

func TestDefaultMaintenancePathsUseAgentState(t *testing.T) {
	for _, targetOS := range []string{"linux", "darwin", "windows"} {
		t.Run(targetOS, func(t *testing.T) {
			stateDir := DefaultStateDirForOS(targetOS)
			if stateDir == "" {
				t.Fatal("DefaultStateDirForOS() returned an empty path")
			}
			if strings.Contains(strings.ToLower(stateDir), "maintenance") {
				t.Fatalf("default state path %q contains a separate maintenance directory", stateDir)
			}
			wantConfigPath := filepath.Join(stateDir, DefaultConfigFileName)
			if got := DefaultConfigPathForOS(targetOS); got != wantConfigPath {
				t.Fatalf("DefaultConfigPathForOS() = %q, want %q", got, wantConfigPath)
			}
		})
	}
}

func TestValidateConfigSuccess(t *testing.T) {
	cfg := validTestConfig(t)
	opts := ValidationOptions{
		TargetOS:           "linux",
		MainAgentCIDRs:     []netip.Prefix{netip.MustParsePrefix("10.100.0.0/16")},
		MainAgentPublicKey: testWGKey(t),
	}
	if err := ValidateConfig(cfg, opts); err != nil {
		t.Fatalf("expected valid config, got %v", err)
	}
}

func TestParseConfigRejectsUnsupportedFields(t *testing.T) {
	base := "[Interface]\nPrivateKey = " + testWGKey(t) + "\nAddress = 10.250.0.2/24\n"
	cases := []struct {
		name string
		text string
	}{
		{name: "DNS", text: base + "DNS = 1.1.1.1\n"},
		{name: "PostUp", text: base + "PostUp = echo unsafe\n"},
		{name: "peer preshared key", text: base + "[Peer]\nPresharedKey = " + testWGKey(t) + "\n"},
		{name: "peer PostDown", text: base + "[Peer]\nPostDown = echo unsafe\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseConfig("/tmp/pm-support.conf", tc.text); err == nil || !strings.Contains(err.Error(), "unsupported maintenance") {
				t.Fatalf("expected unsupported maintenance field error, got %v", err)
			}
		})
	}
}

func TestValidateConfigRejectsNativeWireGuardLimits(t *testing.T) {
	cfg := validTestConfig(t)
	cfg.Peers[0].PersistentKeepalive = 65536
	if err := ValidateConfig(cfg, ValidationOptions{TargetOS: "linux"}); err == nil || !strings.Contains(err.Error(), "65535") {
		t.Fatalf("expected keepalive upper bound error, got %v", err)
	}
}

func TestValidateConfigReportsDuplicatePeerEndpoints(t *testing.T) {
	cfg := validTestConfig(t)
	duplicate := cfg.Peers[0]
	duplicate.PublicKey = testWGKey(t)
	duplicate.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("10.250.0.3/32")}
	cfg.Peers = append(cfg.Peers, duplicate)
	err := ValidateConfig(cfg, ValidationOptions{TargetOS: "linux"})
	if err == nil || !strings.Contains(err.Error(), "[Peer] #2 Endpoint 203.0.113.10:51829 duplicates [Peer] #1") {
		t.Fatalf("expected duplicate endpoint details, got %v", err)
	}
}

func TestValidateConfigRejectsTermuxAndAndroid(t *testing.T) {
	cfg := validTestConfig(t)
	for _, tc := range []struct {
		name string
		opts ValidationOptions
	}{
		{name: "android", opts: ValidationOptions{TargetOS: "android"}},
		{name: "termux", opts: ValidationOptions{TargetOS: "linux", TermuxPackage: "com.termux"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateConfig(cfg, tc.opts)
			if err == nil || !strings.Contains(err.Error(), "VpnService") {
				t.Fatalf("expected VpnService error, got %v", err)
			}
		})
	}
}

func TestValidateConfigRejectsOverlapBroadRouteAndSharedKey(t *testing.T) {
	base := validTestConfig(t)

	t.Run("overlap address", func(t *testing.T) {
		err := ValidateConfig(base, ValidationOptions{
			TargetOS:       "linux",
			MainAgentCIDRs: []netip.Prefix{netip.MustParsePrefix("10.250.0.0/16")},
		})
		if err == nil || !strings.Contains(err.Error(), "overlaps") {
			t.Fatalf("expected overlap error, got %v", err)
		}
	})

	t.Run("broad default route", func(t *testing.T) {
		cfg := base
		cfg.Peers = []PeerConfig{{
			PublicKey:  base.Peers[0].PublicKey,
			AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
			Endpoint:   base.Peers[0].Endpoint,
		}}
		err := ValidateConfig(cfg, ValidationOptions{TargetOS: "linux"})
		if err == nil || !strings.Contains(err.Error(), "default and split-default routes are forbidden") {
			t.Fatalf("expected broad route error, got %v", err)
		}
	})

	t.Run("shared main key", func(t *testing.T) {
		err := ValidateConfig(base, ValidationOptions{
			TargetOS:           "linux",
			MainAgentPublicKey: base.Peers[0].PublicKey,
		})
		if err == nil || !strings.Contains(err.Error(), "independent of main agent key") {
			t.Fatalf("expected shared key error, got %v", err)
		}
	})

	t.Run("missing endpoint", func(t *testing.T) {
		cfg := base
		cfg.Peers = []PeerConfig{{
			PublicKey:  base.Peers[0].PublicKey,
			AllowedIPs: base.Peers[0].AllowedIPs,
		}}
		err := ValidateConfig(cfg, ValidationOptions{TargetOS: "linux"})
		if err == nil || !strings.Contains(err.Error(), "Endpoint") {
			t.Fatalf("expected endpoint error, got %v", err)
		}
	})

	t.Run("split default route rejected", func(t *testing.T) {
		cfg := base
		cfg.Peers = []PeerConfig{{
			PublicKey:  base.Peers[0].PublicKey,
			AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1")},
			Endpoint:   base.Peers[0].Endpoint,
		}}
		err := ValidateConfig(cfg, ValidationOptions{TargetOS: "linux"})
		if err == nil || !strings.Contains(err.Error(), "split-default") {
			t.Fatalf("expected split-default error, got %v", err)
		}
	})

	t.Run("endpoint capture rejected", func(t *testing.T) {
		cfg := base
		cfg.Peers = []PeerConfig{{
			PublicKey:  base.Peers[0].PublicKey,
			AllowedIPs: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
			Endpoint:   "203.0.113.10:51829",
		}}
		err := ValidateConfig(cfg, ValidationOptions{TargetOS: "linux"})
		if err == nil || !strings.Contains(err.Error(), "must not capture endpoint") {
			t.Fatalf("expected endpoint capture error, got %v", err)
		}
	})

	t.Run("shared interface private key rejected", func(t *testing.T) {
		privKey, err := wgtypes.ParseKey(base.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		err = ValidateConfig(base, ValidationOptions{
			TargetOS:           "linux",
			MainAgentPublicKey: privKey.PublicKey().String(),
		})
		if err == nil || !strings.Contains(err.Error(), "independent of main agent key") {
			t.Fatalf("expected shared interface key error, got %v", err)
		}
	})
}
