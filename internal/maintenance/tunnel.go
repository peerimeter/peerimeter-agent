package maintenance

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

// Runner executes OS commands for managing the independent maintenance tunnel
// and detached updater service.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// ExecRunner executes commands via os/exec.
type ExecRunner struct{}

// Run executes the named command with arguments and returns combined output.
func (ExecRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// TunnelStatus describes the observed state of the maintenance WireGuard interface.
type TunnelStatus struct {
	Interface string `json:"interface"`
	Active    bool   `json:"active"`
	Backend   string `json:"backend"`
	Detail    string `json:"detail,omitempty"`
}

// TunnelManager manages the lifecycle of the independent maintenance WireGuard tunnel.
type TunnelManager interface {
	Start(ctx context.Context, cfg Config) error
	Stop(ctx context.Context, cfg Config) error
	Status(ctx context.Context, cfg Config) (TunnelStatus, error)
}

// OSTunnelManager implements TunnelManager for Linux, macOS, and Windows.
type OSTunnelManager struct {
	TargetOS      string
	TermuxPackage string
	Runner        Runner
	// MacOSLaunchdLabel optionally overrides the launchd label for wireguard-go/utun.
	MacOSLaunchdLabel string
	// MacOSLaunchdPlist optionally points to a preconfigured launchd plist path.
	MacOSLaunchdPlist string
}

var tunnelLifecycleMu sync.Mutex

// MaintenanceServiceID returns a stable identifier for an OS-managed tunnel
// helper based on its canonical config path.
func MaintenanceServiceID(cfg Config) string {
	configPath := filepath.Clean(cfg.Path)
	serviceDir := filepath.Dir(configPath)
	if filepath.Base(filepath.Dir(serviceDir)) == "maintenance-services" {
		if id := filepath.Base(serviceDir); len(id) == 16 {
			if _, err := hex.DecodeString(id); err == nil {
				return id
			}
		}
	}
	sum := sha256.Sum256([]byte(configPath))
	return hex.EncodeToString(sum[:8])
}

// MaintenanceWindowsServiceName returns the stable Windows SCM name for a
// maintenance config.
func MaintenanceWindowsServiceName(cfg Config) string {
	return "PeerimeterMaintenance-" + MaintenanceServiceID(cfg)
}

// NewTunnelManager returns an OSTunnelManager for the current host OS.
func NewTunnelManager() *OSTunnelManager {
	return &OSTunnelManager{
		TargetOS: runtime.GOOS,
	}
}

func (m *OSTunnelManager) targetOS() string {
	if m.TargetOS != "" {
		return m.TargetOS
	}
	return runtime.GOOS
}

func (m *OSTunnelManager) runner() Runner {
	if m.Runner != nil {
		return m.Runner
	}
	return ExecRunner{}
}

// Start brings up the independent maintenance WireGuard tunnel.
func (m *OSTunnelManager) Start(ctx context.Context, cfg Config) error {
	tunnelLifecycleMu.Lock()
	defer tunnelLifecycleMu.Unlock()
	target := m.targetOS()
	if err := CheckPlatformSupport(target, m.TermuxPackage); err != nil {
		return err
	}
	if m.Runner == nil {
		if err := validateMaintenanceServiceLayout(target); err != nil {
			return err
		}
	}
	if err := validateInterfaceName(cfg.InterfaceName); err != nil {
		return err
	}
	r := m.runner()
	switch target {
	case "linux":
		if m.Runner == nil {
			if err := startLinuxMaintenanceTunnel(ctx, cfg); err != nil {
				return fmt.Errorf("start Linux native maintenance WireGuard %s: %w", cfg.InterfaceName, err)
			}
			return nil
		}
		out, err := r.Run(ctx, "wg-quick", "up", cfg.Path)
		if err != nil {
			return fmt.Errorf("start Linux kernel maintenance WireGuard %s: %w (%s)", cfg.InterfaceName, err, strings.TrimSpace(string(out)))
		}
		return nil
	case "darwin":
		if m.MacOSLaunchdPlist != "" {
			out, err := r.Run(ctx, "launchctl", "bootstrap", "system", m.MacOSLaunchdPlist)
			if err != nil {
				return fmt.Errorf("start macOS launchd maintenance tunnel %s: %w (%s)", cfg.InterfaceName, err, strings.TrimSpace(string(out)))
			}
			return nil
		}
		if m.Runner == nil {
			if err := startDarwinEmbeddedMaintenanceTunnel(ctx, cfg); err != nil {
				return fmt.Errorf("start macOS embedded maintenance WireGuard %s: %w", cfg.InterfaceName, err)
			}
			return nil
		}
		out, err := r.Run(ctx, "wg-quick", "up", cfg.Path)
		if err != nil {
			return fmt.Errorf("start macOS wireguard-go/utun maintenance tunnel %s: %w (%s)", cfg.InterfaceName, err, strings.TrimSpace(string(out)))
		}
		return nil
	case "windows":
		if m.Runner == nil {
			if err := startWindowsEmbeddedMaintenanceTunnel(ctx, cfg); err != nil {
				return fmt.Errorf("start Windows embedded maintenance WireGuard %s: %w", cfg.InterfaceName, err)
			}
			return nil
		}
		out, err := r.Run(ctx, "wireguard.exe", "/installtunnelservice", cfg.Path)
		if err != nil {
			return fmt.Errorf("start Windows maintenance WireGuard tunnel service %s: %w (%s)", cfg.InterfaceName, err, strings.TrimSpace(string(out)))
		}
		return nil
	default:
		return fmt.Errorf("unsupported OS %s", target)
	}
}

// Stop tears down the independent maintenance WireGuard tunnel.
func (m *OSTunnelManager) Stop(ctx context.Context, cfg Config) error {
	tunnelLifecycleMu.Lock()
	defer tunnelLifecycleMu.Unlock()
	target := m.targetOS()
	if err := CheckPlatformSupport(target, m.TermuxPackage); err != nil {
		return err
	}
	if m.Runner == nil {
		if err := validateMaintenanceServiceLayout(target); err != nil {
			return err
		}
	}
	if err := validateInterfaceName(cfg.InterfaceName); err != nil {
		return err
	}
	r := m.runner()
	switch target {
	case "linux":
		if m.Runner == nil {
			if err := stopLinuxMaintenanceTunnel(ctx, cfg); err != nil {
				return fmt.Errorf("stop Linux native maintenance WireGuard %s: %w", cfg.InterfaceName, err)
			}
			return nil
		}
		out, err := r.Run(ctx, "wg-quick", "down", cfg.Path)
		if err != nil {
			return fmt.Errorf("stop Linux kernel maintenance WireGuard %s: %w (%s)", cfg.InterfaceName, err, strings.TrimSpace(string(out)))
		}
		return nil
	case "darwin":
		if m.MacOSLaunchdLabel != "" {
			out, err := r.Run(ctx, "launchctl", "bootout", "system/"+m.MacOSLaunchdLabel)
			if err != nil {
				return fmt.Errorf("stop macOS launchd maintenance tunnel %s: %w (%s)", cfg.InterfaceName, err, strings.TrimSpace(string(out)))
			}
			return nil
		}
		if m.Runner == nil {
			if err := stopDarwinEmbeddedMaintenanceTunnel(ctx, cfg); err != nil {
				return fmt.Errorf("stop macOS embedded maintenance WireGuard %s: %w", cfg.InterfaceName, err)
			}
			return nil
		}
		out, err := r.Run(ctx, "wg-quick", "down", cfg.Path)
		if err != nil {
			return fmt.Errorf("stop macOS wireguard-go/utun maintenance tunnel %s: %w (%s)", cfg.InterfaceName, err, strings.TrimSpace(string(out)))
		}
		return nil
	case "windows":
		if m.Runner == nil {
			if err := stopWindowsEmbeddedMaintenanceTunnel(ctx, cfg); err != nil {
				return fmt.Errorf("stop Windows embedded maintenance WireGuard %s: %w", cfg.InterfaceName, err)
			}
			return nil
		}
		out, err := r.Run(ctx, "wireguard.exe", "/uninstalltunnelservice", cfg.InterfaceName)
		if err != nil {
			return fmt.Errorf("stop Windows maintenance WireGuard tunnel service %s: %w (%s)", cfg.InterfaceName, err, strings.TrimSpace(string(out)))
		}
		return nil
	default:
		return fmt.Errorf("unsupported OS %s", target)
	}
}

// Status inspects whether the independent maintenance WireGuard tunnel is active.
func (m *OSTunnelManager) Status(ctx context.Context, cfg Config) (TunnelStatus, error) {
	target := m.targetOS()
	if err := CheckPlatformSupport(target, m.TermuxPackage); err != nil {
		return TunnelStatus{}, err
	}
	if m.Runner == nil {
		if err := validateMaintenanceServiceLayout(target); err != nil {
			return TunnelStatus{}, err
		}
	}
	if cfg.InterfaceName == "" {
		return TunnelStatus{}, errors.New("maintenance interface name is required")
	}
	r := m.runner()
	switch target {
	case "linux":
		if m.Runner == nil {
			active, err := statusLinuxMaintenanceTunnel(ctx, cfg)
			if err != nil {
				return TunnelStatus{}, fmt.Errorf("inspect Linux native maintenance WireGuard %s: %w", cfg.InterfaceName, err)
			}
			return TunnelStatus{
				Interface: cfg.InterfaceName,
				Active:    active,
				Backend:   "linux-kernel-wgctrl",
				Detail:    "managed by the agent's embedded WireGuard and netlink clients",
			}, nil
		}
		out, err := r.Run(ctx, "wg", "show", cfg.InterfaceName)
		return TunnelStatus{
			Interface: cfg.InterfaceName,
			Active:    err == nil,
			Backend:   "linux-kernel-wg",
			Detail:    strings.TrimSpace(string(out)),
		}, nil
	case "darwin":
		if m.MacOSLaunchdLabel != "" {
			runtimeIface := resolveDarwinRuntimeInterface(cfg.InterfaceName)
			out, err := r.Run(ctx, "wg", "show", runtimeIface)
			return TunnelStatus{Interface: runtimeIface, Active: err == nil, Backend: "darwin-launchd-utun", Detail: strings.TrimSpace(string(out))}, nil
		}
		if m.Runner == nil {
			active, err := statusDarwinEmbeddedMaintenanceTunnel(ctx, cfg)
			if err != nil {
				return TunnelStatus{}, fmt.Errorf("inspect macOS embedded maintenance WireGuard %s: %w", cfg.InterfaceName, err)
			}
			return TunnelStatus{Interface: cfg.InterfaceName, Active: active, Backend: "darwin-launchd-wireguard-go", Detail: "managed by the agent's embedded WireGuard and utun backend"}, nil
		}
		runtimeIface := resolveDarwinRuntimeInterface(cfg.InterfaceName)
		out, err := r.Run(ctx, "wg", "show", runtimeIface)
		return TunnelStatus{
			Interface: runtimeIface,
			Active:    err == nil,
			Backend:   "darwin-launchd-utun",
			Detail:    strings.TrimSpace(string(out)),
		}, nil
	case "windows":
		if m.Runner == nil {
			active, err := statusWindowsEmbeddedMaintenanceTunnel(ctx, cfg)
			if err != nil {
				return TunnelStatus{}, fmt.Errorf("inspect Windows embedded maintenance WireGuard %s: %w", cfg.InterfaceName, err)
			}
			return TunnelStatus{Interface: cfg.InterfaceName, Active: active, Backend: "windows-service-wireguardnt", Detail: "managed by the agent's embedded WireGuardNT backend"}, nil
		}
		svcName := "WireGuardTunnel$" + cfg.InterfaceName
		out, err := r.Run(ctx, "sc.exe", "query", svcName)
		active := err == nil && strings.Contains(string(out), "RUNNING")
		return TunnelStatus{
			Interface: cfg.InterfaceName,
			Active:    active,
			Backend:   "windows-wireguard-service",
			Detail:    strings.TrimSpace(string(out)),
		}, nil
	default:
		return TunnelStatus{}, fmt.Errorf("unsupported OS %s", target)
	}
}

func resolveDarwinRuntimeInterface(configName string) string {
	nameFile := filepath.Join("/var/run/wireguard", configName+".name")
	data, err := os.ReadFile(nameFile)
	if err != nil {
		return configName
	}
	resolved := strings.TrimSpace(string(data))
	if validateInterfaceName(resolved) != nil {
		return configName
	}
	return resolved
}
