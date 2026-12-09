package maintenance

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type recordedCmd struct {
	name string
	args []string
}

type fakeRunner struct {
	mu      sync.Mutex
	cmds    []recordedCmd
	handler func(name string, args ...string) ([]byte, error)
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	f.cmds = append(f.cmds, recordedCmd{name: name, args: append([]string(nil), args...)})
	f.mu.Unlock()
	if f.handler != nil {
		return f.handler(name, args...)
	}
	return nil, nil
}

type fakeTunnelManager struct {
	mu         sync.Mutex
	active     bool
	startCalls int
	stopCalls  int
}

func (f *fakeTunnelManager) Start(context.Context, Config) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.active = true
	f.startCalls++
	return nil
}

func (f *fakeTunnelManager) Stop(context.Context, Config) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.active = false
	f.stopCalls++
	return nil
}

func (f *fakeTunnelManager) Status(_ context.Context, cfg Config) (TunnelStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return TunnelStatus{Interface: cfg.InterfaceName, Active: f.active, Backend: "fake"}, nil
}

type fakeUpdater struct {
	launches []LaunchOptions
	err      error
}

func (f *fakeUpdater) Launch(_ context.Context, opts LaunchOptions) error {
	f.launches = append(f.launches, opts)
	return f.err
}

func TestOSTunnelManagerCommandsAcrossDesktopOS(t *testing.T) {
	cfg := validTestConfig(t)
	ctx := context.Background()

	t.Run("linux", func(t *testing.T) {
		r := &fakeRunner{}
		m := &OSTunnelManager{TargetOS: "linux", Runner: r}
		if err := m.Start(ctx, cfg); err != nil {
			t.Fatal(err)
		}
		if err := m.Stop(ctx, cfg); err != nil {
			t.Fatal(err)
		}
		if _, err := m.Status(ctx, cfg); err != nil {
			t.Fatal(err)
		}
		if len(r.cmds) != 3 || r.cmds[0].name != "wg-quick" || r.cmds[1].name != "wg-quick" || r.cmds[2].name != "wg" {
			t.Fatalf("unexpected linux commands: %+v", r.cmds)
		}
	})

	t.Run("darwin launchd", func(t *testing.T) {
		r := &fakeRunner{}
		m := &OSTunnelManager{
			TargetOS:          "darwin",
			Runner:            r,
			MacOSLaunchdPlist: "/Library/LaunchDaemons/com.peerimeter.maint.plist",
			MacOSLaunchdLabel: "com.peerimeter.maint",
		}
		if err := m.Start(ctx, cfg); err != nil {
			t.Fatal(err)
		}
		if err := m.Stop(ctx, cfg); err != nil {
			t.Fatal(err)
		}
		if len(r.cmds) != 2 || r.cmds[0].name != "launchctl" || r.cmds[0].args[0] != "bootstrap" || r.cmds[1].args[0] != "bootout" {
			t.Fatalf("unexpected darwin commands: %+v", r.cmds)
		}
	})

	t.Run("windows service", func(t *testing.T) {
		r := &fakeRunner{
			handler: func(name string, args ...string) ([]byte, error) {
				if name == "sc.exe" {
					return []byte("STATE              : 4  RUNNING"), nil
				}
				return nil, nil
			},
		}
		m := &OSTunnelManager{TargetOS: "windows", Runner: r}
		if err := m.Start(ctx, cfg); err != nil {
			t.Fatal(err)
		}
		st, err := m.Status(ctx, cfg)
		if err != nil || !st.Active {
			t.Fatalf("expected active windows status, got %+v, err=%v", st, err)
		}
		if err := m.Stop(ctx, cfg); err != nil {
			t.Fatal(err)
		}
		if r.cmds[0].name != "wireguard.exe" || r.cmds[0].args[0] != "/installtunnelservice" || r.cmds[2].args[0] != "/uninstalltunnelservice" {
			t.Fatalf("unexpected windows commands: %+v", r.cmds)
		}
	})
}

func TestOSDetachedUpdaterAcrossDesktopOS(t *testing.T) {
	ctx := context.Background()
	t.Run("linux systemd-run", func(t *testing.T) {
		r := &fakeRunner{}
		u := &OSDetachedUpdater{TargetOS: "linux", Runner: r}
		if err := u.Launch(ctx, LaunchOptions{Executable: "/usr/local/bin/peerimeter-agent", StateDir: "/var/lib/peerimeter-maintenance"}); err != nil {
			t.Fatal(err)
		}
		if len(r.cmds) != 1 || r.cmds[0].name != "systemd-run" {
			t.Fatalf("unexpected linux updater cmds: %+v", r.cmds)
		}
	})

	t.Run("darwin launchd plist", func(t *testing.T) {
		r := &fakeRunner{}
		plistDir := t.TempDir()
		u := &OSDetachedUpdater{TargetOS: "darwin", Runner: r, PlistDir: plistDir}
		if err := u.Launch(ctx, LaunchOptions{Executable: "/usr/local/bin/peerimeter-agent", StateDir: "/var/lib/peerimeter-maintenance"}); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(plistDir, darwinUpdaterLabel+".plist"))
		if err != nil || !strings.Contains(string(data), "run-pending") {
			t.Fatalf("expected launchd plist with run-pending, err=%v", err)
		}
	})

	t.Run("windows schtasks", func(t *testing.T) {
		r := &fakeRunner{}
		u := &OSDetachedUpdater{TargetOS: "windows", Runner: r}
		if err := u.Launch(ctx, LaunchOptions{Executable: `C:\Program Files\Peerimeter\peerimeter-agent.exe`, StateDir: `C:\ProgramData\PeerimeterMaintenance`}); err != nil {
			t.Fatal(err)
		}
		if len(r.cmds) != 2 || r.cmds[0].name != "schtasks.exe" || r.cmds[1].args[0] != "/Run" {
			t.Fatalf("unexpected windows updater cmds: %+v", r.cmds)
		}
	})
}

func TestOrchestratorPreflightFailureLeavesMainServiceUntouched(t *testing.T) {
	store := NewStateStore(t.TempDir())
	tunnels := &fakeTunnelManager{}
	updater := &fakeUpdater{}
	orch := &Orchestrator{
		Store:   store,
		Tunnels: tunnels,
		Updater: updater,
		SelfUpdate: func(context.Context, string, string) error {
			t.Fatal("self-update must not run when preflight fails")
			return nil
		},
	}

	cfg := validTestConfig(t)
	_, err := orch.StartUpdate(context.Background(), StartOptions{
		Config: cfg,
		ValidationOptions: ValidationOptions{
			TargetOS:       "linux",
			MainAgentCIDRs: []netip.Prefix{netip.MustParsePrefix("10.250.0.0/16")},
		},
		TargetVersion: "v1.2.3",
		Executable:    "/usr/local/bin/peerimeter-agent",
	})
	if err == nil || !strings.Contains(err.Error(), "main service left running") {
		t.Fatalf("expected preflight failure leaving main service running, got %v", err)
	}
	if tunnels.startCalls != 0 || len(updater.launches) != 0 {
		t.Fatalf("expected zero tunnel/updater calls on preflight failure")
	}
}

func TestOrchestratorEndToEndSuccessAndCleanupAfterMainSSH(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "pm-support.conf")
	priv := testWGKey(t)
	pub := testWGKey(t)
	raw := "[Interface]\nPrivateKey = " + priv + "\nAddress = 10.250.0.2/24\n[Peer]\nPublicKey = " + pub + "\nAllowedIPs = 10.250.0.1/32\nEndpoint = 203.0.113.10:51829\nPersistentKeepalive = 25\n"
	if err := os.WriteFile(cfgPath, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseConfig(cfgPath, raw)
	if err != nil {
		t.Fatal(err)
	}

	store := NewStateStore(filepath.Join(tmp, "state"))
	tunnels := &fakeTunnelManager{}
	updater := &fakeUpdater{}
	updated := false
	orch := &Orchestrator{
		Store:           store,
		Tunnels:         tunnels,
		Updater:         updater,
		SSHPollInterval: 10 * time.Millisecond,
		SSHWaitTimeout:  2 * time.Second,
		SelfUpdate: func(_ context.Context, version, _ string) error {
			if version != "v1.2.3" {
				return errors.New("unexpected version")
			}
			updated = true
			return nil
		},
	}

	// Simulate fresh maintenance SSH confirmation arriving shortly after tunnel start.
	go func() {
		for {
			time.Sleep(20 * time.Millisecond)
			if _, err := ConfirmSSH(store, SSHChannelMaintenance, "10.250.0.1 54321 10.250.0.2 22", true); err == nil {
				return
			}
		}
	}()

	state, err := orch.StartUpdate(context.Background(), StartOptions{
		Config:            cfg,
		ValidationOptions: ValidationOptions{TargetOS: "linux"},
		TargetVersion:     "v1.2.3",
		MainMeshIP:        "10.100.0.5",
		Executable:        "/usr/local/bin/peerimeter-agent",
		SSHWaitTimeout:    2 * time.Second,
		SSHPollInterval:   10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("StartUpdate failed: %v", err)
	}
	if state.Phase != PhaseUpdating || len(updater.launches) != 1 || !tunnels.active {
		t.Fatalf("unexpected state after StartUpdate: %+v, active=%v", state, tunnels.active)
	}

	// Now simulate the detached OS service running RunPending, and confirm main SSH after update.
	go func() {
		for {
			time.Sleep(20 * time.Millisecond)
			if _, err := ConfirmSSH(store, SSHChannelMain, "10.100.0.1 40000 10.100.0.5 22", true); err == nil {
				return
			}
		}
	}()

	finalState, err := orch.RunPending(context.Background())
	if err != nil {
		t.Fatalf("RunPending failed: %v", err)
	}
	if !updated || finalState.Phase != PhaseCompleted || tunnels.active || tunnels.stopCalls != 1 {
		t.Fatalf("expected completed update and stopped maintenance tunnel, got state=%+v active=%v stops=%d", finalState, tunnels.active, tunnels.stopCalls)
	}
}

func TestOrchestratorRetainsMaintenanceOnRollbackAndRestoresOnReboot(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "pm-support.conf")
	priv := testWGKey(t)
	pub := testWGKey(t)
	raw := "[Interface]\nPrivateKey = " + priv + "\nAddress = 10.250.0.2/24\n[Peer]\nPublicKey = " + pub + "\nAllowedIPs = 10.250.0.1/32\nEndpoint = 203.0.113.10:51829\n"
	if err := os.WriteFile(cfgPath, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseConfig(cfgPath, raw)
	if err != nil {
		t.Fatal(err)
	}

	store := NewStateStore(filepath.Join(tmp, "state"))
	tunnels := &fakeTunnelManager{}
	updater := &fakeUpdater{}
	orch := &Orchestrator{
		Store:   store,
		Tunnels: tunnels,
		Updater: updater,
		SelfUpdate: func(context.Context, string, string) error {
			return errors.New("forced rollback failure")
		},
	}

	if _, err := orch.StartUpdate(context.Background(), StartOptions{
		Config:            cfg,
		ValidationOptions: ValidationOptions{TargetOS: "linux"},
		TargetVersion:     "v1.2.3",
		Executable:        "/usr/local/bin/peerimeter-agent",
		SSHConnectionEnv:  "10.250.0.1 55555 10.250.0.2 22",
	}); err != nil {
		t.Fatalf("StartUpdate: %v", err)
	}

	_, err = orch.RunPending(context.Background())
	if err == nil || !strings.Contains(err.Error(), "retained for recovery") {
		t.Fatalf("expected retained maintenance error, got %v", err)
	}
	if !tunnels.active || tunnels.stopCalls != 0 {
		t.Fatalf("expected maintenance tunnel to stay active after rollback failure")
	}

	// Simulate unexpected reboot where tunnel interface is down, then Recover runs.
	tunnels.active = false
	recovered, ok, err := orch.Recover(context.Background())
	if err != nil || !ok || !recovered.RetainsMaintenance() || !tunnels.active {
		t.Fatalf("expected Recover to restore maintenance tunnel, got state=%+v ok=%v active=%v err=%v", recovered, ok, tunnels.active, err)
	}
}

func TestConfirmSSHRequiresKnownMainMeshIP(t *testing.T) {
	store := NewStateStore(t.TempDir())
	if err := store.Save(PendingUpdate{
		Version:               StateSchemaVersion,
		ID:                    "run-no-main-ip",
		Phase:                 PhaseAwaitingMainSSH,
		MaintenanceConfigPath: "/etc/peerimeter-maintenance/pm-support.conf",
		InterfaceName:         "pm-support",
		MaintenanceIP:         "10.250.0.2",
	}); err != nil {
		t.Fatal(err)
	}
	_, err := ConfirmSSH(store, SSHChannelMain, "10.250.0.1 12345 10.250.0.2 22", true)
	if err == nil || !strings.Contains(err.Error(), "main-network mesh IP is unknown") {
		t.Fatalf("expected error for unknown MainMeshIP, got %v", err)
	}
}
