package cli

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/installstate"
	"github.com/peerimeter/peerimeter-agent/internal/maintenance"
)

func TestMaintenanceBinaryEndToEnd(t *testing.T) {
	if os.Getenv("PEERIMETER_MAINTENANCE_E2E") != "1" {
		t.Skip("set PEERIMETER_MAINTENANCE_E2E=1 to run maintenance binary end-to-end tests")
	}
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		t.Skipf("unsupported E2E platform %s", runtime.GOOS)
	}
	if runtime.GOOS == "linux" {
		t.Setenv("TMPDIR", "/tmp")
	}

	root := moduleRoot(t)
	temp := t.TempDir()
	artifactDir := filepath.Join(temp, "build")
	if err := os.MkdirAll(artifactDir, 0700); err != nil {
		t.Fatal(err)
	}

	var serverMu sync.RWMutex
	var releaseFiles map[string][]byte
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/latest" {
			_, _ = io.WriteString(w, `{"tag_name":"v1.2.0"}`)
			return
		}
		serverMu.RLock()
		defer serverMu.RUnlock()
		if data, ok := releaseFiles[strings.TrimPrefix(r.URL.Path, "/download/v1.2.0/")]; ok {
			_, _ = w.Write(data)
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	caPath := filepath.Join(temp, "release-test-ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}

	oldBinary := filepath.Join(artifactDir, "old", executableName())
	newBinary := filepath.Join(artifactDir, "new", executableName())
	if err := os.MkdirAll(filepath.Dir(oldBinary), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(newBinary), 0700); err != nil {
		t.Fatal(err)
	}
	buildAgentE2E(t, root, oldBinary, "v1.0.0", server.URL)
	buildAgentE2E(t, root, newBinary, "v1.2.0", server.URL)

	newBytes, err := os.ReadFile(newBinary)
	if err != nil {
		t.Fatal(err)
	}
	notices := []byte("maintenance E2E notices")
	assetName := "peerimeter-agent-" + runtime.GOOS + "-" + e2eReleaseArch(runtime.GOARCH)
	assetBytes := newBytes
	serverMu.Lock()
	releaseFiles = map[string][]byte{}
	if runtime.GOOS == "windows" {
		assetName += ".zip"
		dll := []byte("test WireGuardNT binary held constant during agent update")
		wintun := []byte("test Wintun binary held constant during agent update")
		assetBytes = makeWindowsE2EArchive(t, newBytes, notices, dll, wintun)
		releaseFiles["peerimeter-agent.NOTICES.txt"] = notices
		releaseFiles["wireguard.dll"] = dll
		releaseFiles["wintun.dll"] = wintun
	} else {
		releaseFiles[assetName+".NOTICES.txt"] = notices
	}
	manifest := e2eSumLine(assetName, assetBytes)
	if runtime.GOOS != "windows" {
		manifest += e2eSumLine(assetName+".NOTICES.txt", notices)
	}
	releaseFiles["SHA256SUMS"] = []byte(manifest)
	releaseFiles[assetName] = assetBytes
	serverMu.Unlock()

	shimBinDir := filepath.Join(temp, "shims")
	if err := os.MkdirAll(shimBinDir, 0700); err != nil {
		t.Fatal(err)
	}
	buildMaintenanceShims(t, shimBinDir)

	markerDir := filepath.Join(temp, "markers")
	if err := os.MkdirAll(markerDir, 0700); err != nil {
		t.Fatal(err)
	}
	tunnelUpMarker := filepath.Join(markerDir, "tunnel.up")

	writeMaintConfig := func(t *testing.T, allowed string) string {
		t.Helper()
		cfgPath := filepath.Join(t.TempDir(), "pm-support.conf")
		raw := "[Interface]\n" +
			"PrivateKey = " + e2eWGKey(t) + "\n" +
			"Address = 10.250.0.2/24\n" +
			"ListenPort = 51829\n\n" +
			"[Peer]\n" +
			"PublicKey = " + e2eWGKey(t) + "\n" +
			"AllowedIPs = " + allowed + "\n" +
			"Endpoint = 203.0.113.10:51829\n" +
			"PersistentKeepalive = 25\n"
		if err := os.WriteFile(cfgPath, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		return cfgPath
	}

	isolatedHome := filepath.Join(temp, "isolated-home")
	_ = os.MkdirAll(isolatedHome, 0700)
	programDataRoot := ""
	if runtime.GOOS == "windows" {
		var err error
		programDataRoot, err = installstate.CreatePrivateTempDir(temp, "program-data-")
		if err != nil {
			t.Fatalf("create protected ProgramData fixture: %v", err)
		}
	}
	baseEnv := func(env []string) []string {
		env = withTestEnv(env, "PATH", shimBinDir+string(os.PathListSeparator)+os.Getenv("PATH"))
		env = withTestEnv(env, "SSL_CERT_FILE", caPath)
		env = withTestEnv(env, "NO_COLOR", "1")
		env = withTestEnv(env, "TERMUX_APP__PACKAGE_NAME", "")
		env = withTestEnv(env, "HOME", isolatedHome)
		env = withTestEnv(env, "XDG_CONFIG_HOME", filepath.Join(isolatedHome, "config"))
		env = withTestEnv(env, "XDG_STATE_HOME", filepath.Join(isolatedHome, "state"))
		env = withTestEnv(env, "XDG_RUNTIME_DIR", filepath.Join(isolatedHome, "run"))
		if programDataRoot != "" {
			env = withTestEnv(env, "ProgramData", programDataRoot)
		}
		env = withTestEnv(env, "PEERIMETER_MAINT_E2E_MARKER", tunnelUpMarker)
		env = withTestEnv(env, "PEERIMETER_MAINT_E2E_LOG", filepath.Join(markerDir, "run-pending.log"))
		env = withTestEnv(env, "PEERIMETER_MAINT_E2E_LAUNCH_LOG", filepath.Join(markerDir, "updater.log"))
		env = withTestEnv(env, "PEERIMETER_MAINT_LAUNCHD_DIR", markerDir)
		return env
	}

	t.Run("failed preflight leaves tunnel untouched", func(t *testing.T) {
		install := prepareE2EInstallation(t, oldBinary, notices, releaseFiles)
		badCfg := writeMaintConfig(t, "0.0.0.0/0")
		stateDir := filepath.Join(t.TempDir(), "state")
		exe := filepath.Join(install.installDir, executableName())
		cmd := exec.Command(exe, "maintenance", "update", "--yes", "--config", badCfg, "--state-dir", stateDir, "--main-ip", "10.100.0.5")
		cmd.Env = baseEnv(os.Environ())
		out, runErr := cmd.CombinedOutput()
		if runErr == nil || !strings.Contains(string(out), "split-default") {
			t.Fatalf("expected broad-route preflight failure, got err=%v out=%s", runErr, out)
		}
		if _, err := os.Stat(tunnelUpMarker); !os.IsNotExist(err) {
			t.Fatalf("expected tunnel not to be started on preflight failure")
		}
	})

	t.Run("end-to-end update cleans up tunnel only after main SSH", func(t *testing.T) {
		_ = os.Remove(tunnelUpMarker)
		install := prepareE2EInstallation(t, oldBinary, notices, releaseFiles)
		cfgPath := writeMaintConfig(t, "10.250.0.1/32")
		stateDir := filepath.Join(t.TempDir(), "state")
		exe := filepath.Join(install.installDir, executableName())
		env := baseEnv(os.Environ())

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()

		// Confirm maintenance SSH asynchronously once the tunnel is up and awaiting confirmation.
		go func() {
			for ctx.Err() == nil {
				time.Sleep(50 * time.Millisecond)
				c := exec.CommandContext(ctx, exe, "maintenance", "confirm-ssh", "--channel", "maintenance", "--state-dir", stateDir)
				c.Env = withTestEnv(env, "SSH_CONNECTION", "10.250.0.1 50000 10.250.0.2 22")
				if c.Run() == nil {
					return
				}
			}
		}()

		cmd := exec.CommandContext(ctx, exe, "maintenance", "update", "--yes", "--config", cfgPath, "--state-dir", stateDir, "--main-ip", "10.100.0.5", "--ssh-timeout", "30s")
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("maintenance update failed: %v\n%s", err, out)
		}

		// Wait until detached run-pending finishes self-update and reaches awaiting_main_ssh.
		store := maintenance.NewStateStore(stateDir)
		deadline := time.Now().Add(75 * time.Second)
		for time.Now().Before(deadline) {
			st, ok, loadErr := store.Load()
			if loadErr == nil && ok && st.Phase == maintenance.PhaseAwaitingMainSSH {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		st, ok, err := store.Load()
		if err != nil || !ok || st.Phase != maintenance.PhaseAwaitingMainSSH {
			runLog, _ := os.ReadFile(filepath.Join(markerDir, "run-pending.log"))
			var resultDump strings.Builder
			if matches, _ := filepath.Glob(filepath.Join(install.lockDir, "*.result.json")); len(matches) > 0 {
				for _, m := range matches {
					b, _ := os.ReadFile(m)
					resultDump.WriteString(m + ": " + string(b) + "\n")
				}
			}
			t.Fatalf("expected phase awaiting_main_ssh, got %+v ok=%v err=%v\nrun-pending.log:\n%s\nresults:\n%s", st, ok, err, runLog, resultDump.String())
		}
		if _, err := os.Stat(tunnelUpMarker); err != nil {
			t.Fatalf("expected maintenance tunnel to remain active before main SSH login: %v", err)
		}

		// Confirm main-network SSH and wait for detached updater to tear down maintenance and complete.
		c := exec.CommandContext(ctx, exe, "maintenance", "confirm-ssh", "--channel", "main", "--state-dir", stateDir)
		c.Env = withTestEnv(env, "SSH_CONNECTION", "10.100.0.1 50001 10.100.0.5 22")
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("confirm-ssh main failed: %v\n%s", err, out)
		}

		deadline = time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) {
			st, ok, loadErr := store.Load()
			if loadErr == nil && ok && st.Phase == maintenance.PhaseCompleted {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		st, _, _ = store.Load()
		if st.Phase != maintenance.PhaseCompleted {
			t.Fatalf("expected phase completed after main SSH, got %+v", st)
		}
		if _, err := os.Stat(tunnelUpMarker); !os.IsNotExist(err) {
			t.Fatalf("expected maintenance tunnel to be stopped after main SSH verification")
		}

		verOut, err := exec.Command(exe, "version", "--json").CombinedOutput()
		if err != nil || !strings.Contains(string(verOut), "v1.2.0") {
			t.Fatalf("expected updated version v1.2.0, got err=%v out=%s", err, verOut)
		}
		if runtime.GOOS == "windows" {
			waitForWindowsUpdateCleanup(t, ctx, install.lockDir)
		}
	})

	t.Run("forced update failure retains maintenance and recover restores tunnel", func(t *testing.T) {
		_ = os.Remove(tunnelUpMarker)
		install := prepareE2EInstallation(t, oldBinary, notices, releaseFiles)
		cfgPath := writeMaintConfig(t, "10.250.0.1/32")
		stateDir := filepath.Join(t.TempDir(), "state")
		exe := filepath.Join(install.installDir, executableName())
		env := withTestEnv(baseEnv(os.Environ()), "SSH_CONNECTION", "10.250.0.1 50002 10.250.0.2 22")

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()

		badDigest := strings.Repeat("0", 64)
		cmd := exec.CommandContext(ctx, exe, "maintenance", "update", "--yes", "--config", cfgPath, "--state-dir", stateDir, "--main-ip", "10.100.0.5", "--sha256", badDigest, "--ssh-timeout", "30s")
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("maintenance update launch failed: %v\n%s", err, out)
		}

		store := maintenance.NewStateStore(stateDir)
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) {
			st, ok, loadErr := store.Load()
			if loadErr == nil && ok && st.Phase == maintenance.PhaseRollbackRetained {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		st, _, _ := store.Load()
		if st.Phase != maintenance.PhaseRollbackRetained {
			t.Fatalf("expected rollback_retained phase, got %+v", st)
		}
		if _, err := os.Stat(tunnelUpMarker); err != nil {
			t.Fatalf("expected maintenance tunnel to remain active after failure: %v", err)
		}

		// Simulate unexpected reboot dropping the tunnel, then run recover.
		if err := os.Remove(tunnelUpMarker); err != nil {
			t.Fatal(err)
		}
		rec := exec.CommandContext(ctx, exe, "maintenance", "recover", "--state-dir", stateDir)
		rec.Env = env
		if out, err := rec.CombinedOutput(); err != nil {
			t.Fatalf("maintenance recover failed: %v\n%s", err, out)
		}
		if _, err := os.Stat(tunnelUpMarker); err != nil {
			t.Fatalf("expected recover to restore maintenance tunnel: %v", err)
		}
	})
}

func e2eWGKey(t *testing.T) string {
	t.Helper()
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b[:])
}

func buildMaintenanceShims(t *testing.T, dir string) {
	t.Helper()
	srcDir := t.TempDir()
	src := `package main

import (
	"encoding/xml"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type plistDoc struct {
	Dict struct {
		Strings []string ` + "`xml:\"array>string\"`" + `
	} ` + "`xml:\"dict\"`" + `
}

func main() {
	name := strings.ToLower(filepath.Base(os.Args[0]))
	name = strings.TrimSuffix(name, ".exe")
	marker := os.Getenv("PEERIMETER_MAINT_E2E_MARKER")
	taskCmdFile := os.Getenv("PEERIMETER_MAINT_E2E_LAUNCH_LOG") + ".task"
	switch name {
	case "wg-quick":
		if len(os.Args) >= 2 && os.Args[1] == "up" {
			_ = os.WriteFile(marker, []byte("up\n"), 0600)
		} else if len(os.Args) >= 2 && os.Args[1] == "down" {
			_ = os.Remove(marker)
		}
	case "wg":
		if _, err := os.Stat(marker); err != nil {
			os.Exit(1)
		}
		fmt.Println("interface: pm-support")
	case "wireguard":
		if len(os.Args) >= 2 && os.Args[1] == "/installtunnelservice" {
			_ = os.WriteFile(marker, []byte("up\n"), 0600)
		} else if len(os.Args) >= 2 && os.Args[1] == "/uninstalltunnelservice" {
			_ = os.Remove(marker)
		}
	case "sc":
		serviceName := "maintenance"
		if len(os.Args) > 2 {
			serviceName = os.Args[2]
		}
		servicePath := marker + "." + serviceName + ".service"
		pidPath := servicePath + ".pid"
		commandPath := servicePath + ".cmd"
		readyPath := ""
		switch strings.ToLower(os.Args[1]) {
		case "create", "config":
			for i, arg := range os.Args[3:] {
				if strings.HasPrefix(strings.ToLower(arg), "binpath=") {
					_, commandLine, _ := strings.Cut(arg, "=")
					if commandLine == "" && i+4 < len(os.Args) {
						commandLine = os.Args[i+4]
					}
					_ = os.WriteFile(commandPath, []byte(commandLine), 0600)
				}
			}
		case "query":
			state, err := os.ReadFile(servicePath)
			if err != nil {
				fmt.Println("[SC] OpenService FAILED 1060:")
				os.Exit(1)
			}
			if _, markerErr := os.Stat(marker); markerErr == nil && strings.TrimSpace(string(state)) == "running" {
				fmt.Println("STATE              : 4  RUNNING")
			} else {
				fmt.Println("STATE              : 1  STOPPED")
			}
		case "queryex":
			state, err := os.ReadFile(servicePath)
			if err != nil {
				fmt.Println("[SC] OpenService FAILED 1060:")
				os.Exit(1)
			}
			if strings.TrimSpace(string(state)) != "running" {
				fmt.Println("[SC] OpenService FAILED 1062:")
				os.Exit(1)
			}
			pid, _ := os.ReadFile(pidPath)
			fmt.Printf("STATE              : 4  RUNNING\n        PID                : %s\n", strings.TrimSpace(string(pid)))
		case "start":
			commandLine, _ := os.ReadFile(commandPath)
			parts := splitQuoted(string(commandLine))
			for j := 0; j+1 < len(parts); j++ {
				if parts[j] == "--config" {
					readyPath = strings.TrimSuffix(parts[j+1], filepath.Ext(parts[j+1])) + ".ready"
			}
			}
			pid := fmt.Sprint(os.Getpid())
			_ = os.WriteFile(servicePath, []byte("running\n"), 0600)
			_ = os.WriteFile(pidPath, []byte(pid), 0600)
			if readyPath != "" {
				_ = os.WriteFile(readyPath, []byte("ready "+pid+"\n"), 0600)
			}
			_ = os.WriteFile(marker, []byte("up\n"), 0600)
		case "stop":
			_ = os.WriteFile(servicePath, []byte("stopped\n"), 0600)
		case "delete":
			_ = os.Remove(servicePath)
			_ = os.Remove(pidPath)
			_ = os.Remove(commandPath)
			_ = os.Remove(marker)
		}
	case "systemd-run":
		for i, a := range os.Args[1:] {
			if !strings.HasPrefix(a, "-") {
				spawn(os.Args[1+i], os.Args[2+i:])
				return
			}
		}
	case "launchctl":
		if len(os.Args) >= 3 && os.Args[1] == "print" {
			label := filepath.Base(os.Args[2])
			pidPath := filepath.Join(filepath.Dir(marker), label+".pid")
			if _, markerErr := os.Stat(marker); markerErr == nil {
				pid, err := os.ReadFile(pidPath)
				if err != nil {
					fmt.Println("Could not find service")
					os.Exit(1)
				}
				fmt.Printf("pid = %s\n", strings.TrimSpace(string(pid)))
			} else {
				fmt.Println("Could not find service")
				os.Exit(1)
			}
		} else if len(os.Args) >= 3 && os.Args[1] == "bootout" {
			label := filepath.Base(os.Args[2])
			pidPath := filepath.Join(filepath.Dir(marker), label+".pid")
			if _, err := os.Stat(pidPath); err == nil {
				_ = os.Remove(pidPath)
				_ = os.Remove(marker)
			}
		} else if len(os.Args) >= 4 && os.Args[1] == "bootstrap" {
			data, err := os.ReadFile(os.Args[3])
			if err != nil {
				os.Exit(1)
			}
			var doc plistDoc
			if err := xml.Unmarshal(data, &doc); err != nil {
				os.Exit(1)
			}
			if len(doc.Dict.Strings) > 0 {
				configPath := ""
				isTunnelHelper := false
				for i, arg := range doc.Dict.Strings {
					if arg == "run-tunnel" {
						isTunnelHelper = true
					}
					if arg == "--config" && i+1 < len(doc.Dict.Strings) {
						configPath = doc.Dict.Strings[i+1]
					}
				}
				if !isTunnelHelper {
					spawn(doc.Dict.Strings[0], doc.Dict.Strings[1:])
				} else {
					pid := fmt.Sprint(os.Getpid())
					readyPath := strings.TrimSuffix(configPath, filepath.Ext(configPath)) + ".ready"
					_ = os.WriteFile(readyPath, []byte("ready "+pid+"\n"), 0600)
					label := filepath.Base(strings.TrimSuffix(os.Args[3], filepath.Ext(os.Args[3])))
					_ = os.WriteFile(filepath.Join(filepath.Dir(marker), label+".pid"), []byte(pid), 0600)
					_ = os.WriteFile(marker, []byte("up\n"), 0600)
				}
			}
		}
	case "schtasks":
		if len(os.Args) >= 2 && os.Args[1] == "/Create" {
			for i, a := range os.Args {
				if a == "/TR" && i+1 < len(os.Args) {
					_ = os.WriteFile(taskCmdFile, []byte(os.Args[i+1]), 0600)
					return
				}
			}
		} else if len(os.Args) >= 2 && os.Args[1] == "/Run" {
			raw, err := os.ReadFile(taskCmdFile)
			if err != nil {
				os.Exit(1)
			}
			parts := splitQuoted(string(raw))
			if len(parts) > 0 {
				_ = os.WriteFile(os.Getenv("PEERIMETER_MAINT_E2E_LAUNCH_LOG"), []byte(strings.Join(parts, " ")+"\n"), 0600)
				spawn(parts[0], parts[1:])
			}
		}
	}
}

func spawn(bin string, args []string) {
	cmd := exec.Command(bin, args...)
	cmd.Env = os.Environ()
	if logPath := os.Getenv("PEERIMETER_MAINT_E2E_LOG"); logPath != "" {
		if f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600); err == nil {
			cmd.Stdout = f
			cmd.Stderr = f
		}
	}
	_ = cmd.Start()
}

func splitQuoted(s string) []string {
	var out []string
	var cur strings.Builder
	inQuote := false
	for _, r := range s {
		switch {
		case r == '"':
			inQuote = !inQuote
		case r == ' ' && !inQuote:
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}
`
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(src), 0600); err != nil {
		t.Fatal(err)
	}
	shimNames := []string{"wg-quick", "wg", "systemd-run"}
	if runtime.GOOS == "darwin" {
		shimNames = []string{"wg-quick", "wg", "launchctl"}
	} else if runtime.GOOS == "windows" {
		shimNames = []string{"wireguard.exe", "sc.exe", "schtasks.exe"}
	}
	master := filepath.Join(dir, shimNames[0])
	buildCmd := exec.Command("go", "build", "-o", master, filepath.Join(srcDir, "main.go"))
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build maintenance shim: %v\n%s", err, out)
	}
	data, err := os.ReadFile(master)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range shimNames[1:] {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0755); err != nil {
			t.Fatal(err)
		}
	}
}

func TestBuildMaintenanceShims(t *testing.T) {
	buildMaintenanceShims(t, t.TempDir())
}
