// Package maintenance implements Phase 7.b remote-safe update orchestration
// using an independent OS-managed maintenance WireGuard tunnel and detached
// updater service.
package maintenance

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	staticconfig "github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/paths"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	// DefaultConfigFileName is the default support WireGuard config name.
	DefaultConfigFileName = "pm-support.conf"
	maxConfigFileSize     = 64 * 1024
)

// PeerConfig describes one authorized administrator peer in the maintenance tunnel.
type PeerConfig struct {
	PublicKey           string
	AllowedIPs          []netip.Prefix
	Endpoint            string
	PersistentKeepalive int
}

// Config represents an independent maintenance WireGuard configuration.
type Config struct {
	Path          string
	InterfaceName string
	PrivateKey    string
	Addresses     []netip.Prefix
	ListenPort    uint16
	MTU           int
	Peers         []PeerConfig
}

// ValidationOptions supplies optional main-agent settings to verify independence.
type ValidationOptions struct {
	TargetOS           string
	TermuxPackage      string
	MainAgentCIDRs     []netip.Prefix
	MainAgentPublicKey string
}

// DefaultConfigPath returns the default support config path inside agent state.
func DefaultConfigPath() string {
	dir := DefaultStateDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, DefaultConfigFileName)
}

// DefaultConfigPathForOS returns the default support config path for targetOS.
func DefaultConfigPathForOS(targetOS string) string {
	dir := DefaultStateDirForOS(targetOS)
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, DefaultConfigFileName)
}

// DefaultStateDir returns the agent's existing persistent state directory.
func DefaultStateDir() string {
	return DefaultStateDirForOS(runtime.GOOS)
}

// DefaultStateDirForOS returns the agent state directory for targetOS.
func DefaultStateDirForOS(targetOS string) string {
	layout, err := paths.ResolveForOS(paths.Options{}, targetOS)
	if err != nil {
		return ""
	}
	return layout.StateDir
}

func validateMaintenanceServiceLayout(targetOS string) error {
	if targetOS != "darwin" && targetOS != "windows" {
		return nil
	}
	if _, err := paths.ResolveForOS(paths.Options{}, targetOS); err != nil {
		return fmt.Errorf("resolve maintenance service state directory: %w", err)
	}
	return nil
}

// CheckPlatformSupport verifies that the host OS supports an independent maintenance tunnel.
func CheckPlatformSupport(targetOS, termuxPackage string) error {
	if targetOS == "" {
		targetOS = runtime.GOOS
	}
	if targetOS == "android" || strings.TrimSpace(termuxPackage) != "" {
		return errors.New("maintenance WireGuard tunnel is unsupported on Android/Nix-on-Droid because VpnService allows only one active VPN; use independently verified LAN SSH or console access")
	}
	switch targetOS {
	case "linux", "darwin", "windows":
		return nil
	default:
		return fmt.Errorf("maintenance WireGuard tunnel is unsupported on %s", targetOS)
	}
}

// LoadConfig reads and parses a standard WireGuard INI configuration file.
func LoadConfig(path string) (Config, error) {
	if strings.TrimSpace(path) == "" {
		return Config{}, errors.New("maintenance config path is required")
	}
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	info, err := os.Stat(path)
	if err != nil {
		return Config{}, fmt.Errorf("stat maintenance config %s: %w", path, err)
	}
	if info.Size() > maxConfigFileSize {
		return Config{}, fmt.Errorf("maintenance config %s exceeds maximum size (%d bytes)", path, maxConfigFileSize)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read maintenance config %s: %w", path, err)
	}
	return ParseConfig(path, string(data))
}

// ParseConfig parses a WireGuard INI configuration string for the given file path.
func ParseConfig(path, content string) (Config, error) {
	ifaceName := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	cfg := Config{
		Path:          path,
		InterfaceName: ifaceName,
	}
	var section string
	var currentPeer *PeerConfig

	scanner := bufio.NewScanner(strings.NewReader(content))
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if idx := strings.IndexAny(line, "#;"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			if currentPeer != nil {
				cfg.Peers = append(cfg.Peers, *currentPeer)
				currentPeer = nil
			}
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			switch section {
			case "interface":
			case "peer":
				currentPeer = &PeerConfig{}
			default:
				return Config{}, fmt.Errorf("line %d: unsupported WireGuard section [%s]", lineNo, section)
			}
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return Config{}, fmt.Errorf("line %d: expected key = value", lineNo)
		}
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		switch section {
		case "interface":
			if err := applyInterfaceField(&cfg, key, val, lineNo); err != nil {
				return Config{}, err
			}
		case "peer":
			if err := applyPeerField(currentPeer, key, val, lineNo); err != nil {
				return Config{}, err
			}
		default:
			return Config{}, fmt.Errorf("line %d: key %q outside [Interface] or [Peer]", lineNo, key)
		}
	}
	if err := scanner.Err(); err != nil {
		return Config{}, err
	}
	if currentPeer != nil {
		cfg.Peers = append(cfg.Peers, *currentPeer)
	}
	return cfg, nil
}

func applyInterfaceField(cfg *Config, key, val string, lineNo int) error {
	switch key {
	case "privatekey":
		cfg.PrivateKey = val
	case "address":
		prefixes, err := parsePrefixList(val)
		if err != nil {
			return fmt.Errorf("line %d: invalid Address: %w", lineNo, err)
		}
		cfg.Addresses = append(cfg.Addresses, prefixes...)
	case "listenport":
		port, err := strconv.ParseUint(val, 10, 16)
		if err != nil || port == 0 {
			return fmt.Errorf("line %d: invalid ListenPort %q", lineNo, val)
		}
		cfg.ListenPort = uint16(port)
	case "mtu":
		mtu, err := strconv.Atoi(val)
		if err != nil || mtu < 576 || mtu > 65535 {
			return fmt.Errorf("line %d: invalid MTU %q", lineNo, val)
		}
		cfg.MTU = mtu
	default:
		return fmt.Errorf("line %d: unsupported maintenance [Interface] field %q; embedded tunnels support PrivateKey, Address, ListenPort, and MTU", lineNo, key)
	}
	return nil
}

func applyPeerField(peer *PeerConfig, key, val string, lineNo int) error {
	switch key {
	case "publickey":
		peer.PublicKey = val
	case "allowedips":
		prefixes, err := parsePrefixList(val)
		if err != nil {
			return fmt.Errorf("line %d: invalid AllowedIPs: %w", lineNo, err)
		}
		peer.AllowedIPs = append(peer.AllowedIPs, prefixes...)
	case "endpoint":
		peer.Endpoint = val
	case "persistentkeepalive":
		keepalive, err := strconv.Atoi(val)
		if err != nil || keepalive < 0 {
			return fmt.Errorf("line %d: invalid PersistentKeepalive %q", lineNo, val)
		}
		peer.PersistentKeepalive = keepalive
	default:
		return fmt.Errorf("line %d: unsupported maintenance [Peer] field %q; embedded tunnels support PublicKey, AllowedIPs, Endpoint, and PersistentKeepalive", lineNo, key)
	}
	return nil
}

func parsePrefixList(val string) ([]netip.Prefix, error) {
	parts := strings.Split(val, ",")
	out := make([]netip.Prefix, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(trimmed)
		if err != nil {
			return nil, err
		}
		out = append(out, prefix)
	}
	if len(out) == 0 {
		return nil, errors.New("empty prefix list")
	}
	return out, nil
}

// ValidateConfig validates that the maintenance tunnel configuration is safe,
// narrow, and independent of the main Peerimeter agent.
func ValidateConfig(cfg Config, opts ValidationOptions) error {
	targetOS := opts.TargetOS
	if targetOS == "" {
		targetOS = runtime.GOOS
	}
	if err := CheckPlatformSupport(targetOS, opts.TermuxPackage); err != nil {
		return err
	}
	if err := validateInterfaceName(cfg.InterfaceName); err != nil {
		return err
	}
	ifaceKey, err := wgtypes.ParseKey(strings.TrimSpace(cfg.PrivateKey))
	if err != nil {
		return errors.New("maintenance [Interface] PrivateKey must be a valid 32-byte base64 WireGuard key")
	}
	if ifaceKey == (wgtypes.Key{}) {
		return errors.New("maintenance [Interface] PrivateKey must not be all zeroes")
	}
	if opts.MainAgentPublicKey != "" && ifaceKey.PublicKey().String() == opts.MainAgentPublicKey {
		return errors.New("maintenance [Interface] key must be independent of main agent key")
	}
	if len(cfg.Addresses) == 0 || len(cfg.Addresses) > 16 {
		return errors.New("maintenance [Interface] must define 1–16 Address prefixes")
	}
	for i, addr := range cfg.Addresses {
		if !addr.IsValid() || addr.Addr().IsUnspecified() {
			return fmt.Errorf("invalid maintenance interface address %q", addr)
		}
		for _, previous := range cfg.Addresses[:i] {
			if addr.Overlaps(previous) {
				return fmt.Errorf("maintenance interface address %s overlaps another local address", addr)
			}
		}
		for _, mainCIDR := range opts.MainAgentCIDRs {
			if addr.Overlaps(mainCIDR) {
				return fmt.Errorf("maintenance address %s overlaps with main agent CIDR %s", addr, mainCIDR)
			}
		}
	}
	if len(cfg.Peers) == 0 {
		return errors.New("maintenance config must define at least one [Peer]")
	}
	if len(cfg.Peers) > 1024 {
		return errors.New("maintenance config supports at most 1024 peers")
	}
	var allEndpointIPs []netip.Addr
	endpoints := make(map[string]int, len(cfg.Peers))
	for i, peer := range cfg.Peers {
		if err := validateEndpoint(peer.Endpoint); err != nil {
			return fmt.Errorf("maintenance [Peer] #%d Endpoint: %w", i+1, err)
		}
		epHost, epPort, _ := net.SplitHostPort(peer.Endpoint)
		endpointKey := strings.ToLower(net.JoinHostPort(epHost, epPort))
		if previousPeer, exists := endpoints[endpointKey]; exists {
			return fmt.Errorf("maintenance [Peer] #%d Endpoint %s duplicates [Peer] #%d", i+1, peer.Endpoint, previousPeer)
		}
		endpoints[endpointKey] = i + 1
		if epAddr, err := netip.ParseAddr(epHost); err == nil {
			allEndpointIPs = append(allEndpointIPs, epAddr)
		}
	}
	publicKeys := make(map[string]bool, len(cfg.Peers))
	var allAllowedIPs []netip.Prefix
	totalRoutes := 0
	for i, peer := range cfg.Peers {
		if !isValidWGKey(peer.PublicKey) {
			return fmt.Errorf("maintenance [Peer] #%d PublicKey must be a valid 32-byte base64 WireGuard key", i+1)
		}
		if peer.PublicKey == ifaceKey.PublicKey().String() {
			return fmt.Errorf("maintenance [Peer] #%d PublicKey must differ from the interface key", i+1)
		}
		if publicKeys[peer.PublicKey] {
			return fmt.Errorf("maintenance [Peer] #%d PublicKey duplicates another peer", i+1)
		}
		publicKeys[peer.PublicKey] = true
		if peer.PersistentKeepalive < 0 || peer.PersistentKeepalive > 65535 {
			return fmt.Errorf("maintenance [Peer] #%d PersistentKeepalive must be between 0 and 65535", i+1)
		}
		if opts.MainAgentPublicKey != "" && peer.PublicKey == opts.MainAgentPublicKey {
			return fmt.Errorf("maintenance [Peer] #%d PublicKey must be independent of main agent key", i+1)
		}
		if len(peer.AllowedIPs) == 0 {
			return fmt.Errorf("maintenance [Peer] #%d must define narrow AllowedIPs", i+1)
		}
		if len(peer.AllowedIPs) > 256 {
			return fmt.Errorf("maintenance [Peer] #%d supports at most 256 AllowedIPs", i+1)
		}
		for _, allowed := range peer.AllowedIPs {
			if allowed.Bits() <= 1 {
				return fmt.Errorf("maintenance [Peer] #%d AllowedIPs %s is too broad; default and split-default routes are forbidden", i+1, allowed)
			}
			if !allowed.IsValid() || allowed != allowed.Masked() || !allowed.Addr().IsGlobalUnicast() || allowed.Addr().Is4In6() {
				return fmt.Errorf("maintenance [Peer] #%d AllowedIPs %s must be a canonical unicast prefix", i+1, allowed)
			}
			for _, epAddr := range allEndpointIPs {
				if allowed.Contains(epAddr) {
					return fmt.Errorf("maintenance [Peer] #%d AllowedIPs %s must not capture endpoint %s", i+1, allowed, epAddr)
				}
			}
			for _, local := range cfg.Addresses {
				if allowed.Contains(local.Addr()) {
					return fmt.Errorf("maintenance [Peer] #%d AllowedIPs %s contains a local interface address", i+1, allowed)
				}
			}
			for _, previous := range allAllowedIPs {
				if allowed.Overlaps(previous) {
					return fmt.Errorf("maintenance [Peer] #%d AllowedIPs %s overlaps another peer route", i+1, allowed)
				}
			}
			totalRoutes++
			if totalRoutes > 4096 {
				return errors.New("maintenance config supports at most 4096 total AllowedIPs routes")
			}
			allAllowedIPs = append(allAllowedIPs, allowed)
			for _, mainCIDR := range opts.MainAgentCIDRs {
				if allowed.Overlaps(mainCIDR) {
					return fmt.Errorf("maintenance [Peer] #%d AllowedIPs %s overlaps with main agent CIDR %s", i+1, allowed, mainCIDR)
				}
			}
		}
	}
	return validateNativeMaintenanceConfig(cfg, targetOS)
}

func validateNativeMaintenanceConfig(cfg Config, targetOS string) error {
	listenPort := int(cfg.ListenPort)
	if listenPort == 0 {
		listenPort = 1
	}
	privateKeyFile := cfg.Path
	if strings.TrimSpace(privateKeyFile) == "" {
		privateKeyFile = "maintenance.key"
	}
	native := staticconfig.Config{
		Version: 1,
		Mode:    "static",
		Network: staticconfig.Network{
			ID:   "maintenance-" + MaintenanceServiceID(cfg),
			Name: "Peerimeter maintenance",
		},
		Interface: staticconfig.Interface{
			PrivateKeyFile: privateKeyFile,
			Address:        make([]string, 0, len(cfg.Addresses)),
			ListenPort:     listenPort,
			MTU:            cfg.MTU,
		},
		Peers: make([]staticconfig.Peer, 0, len(cfg.Peers)),
	}
	if targetOS == "linux" {
		native.Interface.Name = cfg.InterfaceName
	}
	for _, address := range cfg.Addresses {
		native.Interface.Address = append(native.Interface.Address, address.String())
	}
	for _, peer := range cfg.Peers {
		host, port, err := net.SplitHostPort(peer.Endpoint)
		if err != nil {
			return fmt.Errorf("parse maintenance endpoint %q: %w", peer.Endpoint, err)
		}
		if strings.TrimSpace(host) == "" {
			return fmt.Errorf("maintenance endpoint %q has an empty host", peer.Endpoint)
		}
		portNumber, err := strconv.Atoi(port)
		if err != nil || portNumber < 1 || portNumber > 65535 {
			return fmt.Errorf("maintenance endpoint %q has an invalid UDP port", peer.Endpoint)
		}
		allowedIPs := make([]string, 0, len(peer.AllowedIPs))
		for _, prefix := range peer.AllowedIPs {
			allowedIPs = append(allowedIPs, prefix.String())
		}
		native.Peers = append(native.Peers, staticconfig.Peer{
			PublicKey:                  peer.PublicKey,
			AllowedIPs:                 allowedIPs,
			Endpoint:                   net.JoinHostPort("127.0.0.1", strconv.Itoa(portNumber)),
			PersistentKeepaliveSeconds: peer.PersistentKeepalive,
		})
	}
	if err := staticconfig.Validate(native, targetOS); err != nil {
		return fmt.Errorf("validate embedded maintenance tunnel config: %w", err)
	}
	return nil
}

// PrimaryIP returns the first configured maintenance tunnel IP address as a string.
func (c Config) PrimaryIP() string {
	if len(c.Addresses) == 0 {
		return ""
	}
	return c.Addresses[0].Addr().String()
}

func validateInterfaceName(name string) error {
	if name == "" || len(name) > 15 {
		return fmt.Errorf("maintenance interface name %q must be 1..15 characters", name)
	}
	for _, r := range name {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
			return fmt.Errorf("maintenance interface name %q contains invalid character %q", name, r)
		}
	}
	return nil
}

func isValidWGKey(k string) bool {
	if strings.TrimSpace(k) == "" {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(k))
	return err == nil && len(decoded) == 32
}

func validateEndpoint(ep string) error {
	if strings.TrimSpace(ep) == "" {
		return errors.New("a reachable UDP endpoint on the underlay is required")
	}
	host, portStr, err := net.SplitHostPort(ep)
	if err != nil {
		return fmt.Errorf("invalid host:port %q: %w", ep, err)
	}
	if strings.TrimSpace(host) == "" {
		return errors.New("endpoint host cannot be empty")
	}
	if addr, err := netip.ParseAddr(host); err == nil && addr.IsUnspecified() {
		return errors.New("endpoint host cannot be unspecified")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return fmt.Errorf("invalid UDP port %q", portStr)
	}
	return nil
}
