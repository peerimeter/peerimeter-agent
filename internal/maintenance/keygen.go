package maintenance

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/peerimeter/peerimeter-agent/internal/installstate"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// WGQuickPeer describes a single peer rendered into wg-maint.conf.
type WGQuickPeer struct {
	PublicKey           string
	AllowedIPs          []string
	Endpoint            string
	PersistentKeepalive int
}

// EnsureLocalKeypair loads an existing Curve25519 private key from keyPath or
// generates and persists a new independent maintenance keypair with 0600 perms.
func EnsureLocalKeypair(keyPath string) (string, string, error) {
	if _, statErr := os.Lstat(keyPath); statErr == nil {
		if err := installstate.CheckPrivateFile(keyPath); err != nil {
			return "", "", fmt.Errorf("existing maintenance key %s is unsafe: %w", keyPath, err)
		}
		data, err := os.ReadFile(keyPath)
		if err != nil {
			return "", "", fmt.Errorf("read maintenance key: %w", err)
		}
		trimmed := strings.TrimSpace(string(data))
		key, parseErr := wgtypes.ParseKey(trimmed)
		if parseErr != nil {
			return "", "", fmt.Errorf("parse maintenance key: %w", parseErr)
		}
		return key.String(), key.PublicKey().String(), nil
	} else if !os.IsNotExist(statErr) {
		return "", "", fmt.Errorf("inspect maintenance key: %w", statErr)
	}
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return "", "", fmt.Errorf("generate maintenance WireGuard key: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		return "", "", fmt.Errorf("create maintenance key directory: %w", err)
	}
	tmp := keyPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(key.String()+"\n"), 0o600); err != nil {
		return "", "", fmt.Errorf("write maintenance key: %w", err)
	}
	if err := os.Rename(tmp, keyPath); err != nil {
		_ = os.Remove(tmp)
		return "", "", fmt.Errorf("commit maintenance key: %w", err)
	}
	return key.String(), key.PublicKey().String(), nil
}

// WriteWGQuickConfig renders and validates an independent wg-maint.conf file
// outside the main agent runtime directory.
func WriteWGQuickConfig(path, privateKey, address string, listenPort int, peers []WGQuickPeer, opts ValidationOptions) error {
	addr, err := netip.ParseAddr(strings.TrimSpace(address))
	if err != nil || !addr.Is4() {
		return fmt.Errorf("invalid maintenance tunnel address %q", address)
	}
	var b strings.Builder
	b.WriteString("[Interface]\n")
	b.WriteString("PrivateKey = " + strings.TrimSpace(privateKey) + "\n")
	b.WriteString("Address = " + addr.String() + "/32\n")
	if listenPort > 0 {
		b.WriteString("ListenPort = " + strconv.Itoa(listenPort) + "\n")
	}
	for _, peer := range peers {
		b.WriteString("\n[Peer]\n")
		b.WriteString("PublicKey = " + strings.TrimSpace(peer.PublicKey) + "\n")
		b.WriteString("AllowedIPs = " + strings.Join(peer.AllowedIPs, ", ") + "\n")
		if strings.TrimSpace(peer.Endpoint) != "" {
			b.WriteString("Endpoint = " + strings.TrimSpace(peer.Endpoint) + "\n")
		}
		keepalive := peer.PersistentKeepalive
		if keepalive <= 0 {
			keepalive = 25
		}
		b.WriteString("PersistentKeepalive = " + strconv.Itoa(keepalive) + "\n")
	}

	parsed, err := ParseConfig(path, b.String())
	if err != nil {
		return err
	}
	if err := ValidateConfig(parsed, opts); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create maintenance config directory: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err != nil {
		return fmt.Errorf("write maintenance config: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("commit maintenance config: %w", err)
	}
	return nil
}
