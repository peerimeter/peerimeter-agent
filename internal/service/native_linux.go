//go:build linux

package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const linuxServiceName = "peerimeter-agent.service"
const linuxServicePath = "/etc/systemd/system/" + linuxServiceName
const linuxServiceMarker = "# Managed by peerimeter-agent; do not replace with an unrelated service.\n"

// Dispatch is used only by Windows' service dispatcher. Unix runs foreground
// under its native supervisor so signals reach the same runtime used by run.
func Dispatch(context.Context, func(context.Context) error) (bool, error) { return false, nil }
func DispatchNamed(context.Context, string, func(context.Context) error) (bool, error) {
	return false, nil
}
func nativeSecureFiles(...string) error { return nil }

// IsNativeServiceProcess detects this systemd unit, including older registrations.
func IsNativeServiceProcess() bool {
	if os.Getenv("PEERIMETER_SERVICE_MODE") == "1" {
		return true
	}
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return false
	}
	return isPeerimeterSystemdCgroup(data)
}

func isPeerimeterSystemdCgroup(data []byte) bool {
	for _, line := range strings.Split(string(data), "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		for _, component := range strings.Split(parts[2], "/") {
			if component == linuxServiceName {
				return true
			}
		}
	}
	return false
}

func linuxSystemdQuote(value string) string {
	// ExecStart uses systemd's own C-style quoting, environment expansion and
	// specifiers. It is never a shell command. Escape literal $ and % separately.
	return strings.ReplaceAll(strings.ReplaceAll(strconv.Quote(value), "$", "$$"), "%", "%%")
}

func linuxSystemdEnvironmentQuote(value string) string {
	// Environment= does not expand dollar signs, but it does expand specifiers.
	return strings.ReplaceAll(strconv.Quote(value), "%", "%%")
}

func linuxServiceUnit(executable string, cfg Config) ([]byte, error) {
	if err := validateEnvironment(cfg.Environment); err != nil {
		return nil, err
	}
	paths := []string{executable, cfg.StateDirectory, serviceRuntime(cfg), snapshotDirectory(cfg)}
	if cfg.ConfigPath != "" {
		paths = append(paths, cfg.ConfigPath)
	}
	for _, path := range paths {
		if !filepath.IsAbs(path) || strings.ContainsAny(path, "\x00\r\n") {
			return nil, errors.New("systemd service paths must be absolute and contain no newlines or NUL")
		}
	}
	args := []string{linuxSystemdQuote(executable), "daemon", "--service-mode"}
	if cfg.ConfigPath != "" {
		args = append(args, "--config", linuxSystemdQuote(cfg.ConfigPath))
	}
	args = append(args, "--state-dir", linuxSystemdQuote(cfg.StateDirectory), "--runtime-dir", linuxSystemdQuote(serviceRuntime(cfg)), "--config-dir", linuxSystemdQuote(snapshotDirectory(cfg)))
	if cfg.Operator != "" {
		if len(cfg.Operator) > 256 || strings.TrimSpace(cfg.Operator) != cfg.Operator || strings.ContainsAny(cfg.Operator, "\x00\r\n") {
			return nil, errors.New("invalid systemd local operator identity")
		}
		args = append(args, "--operator", linuxSystemdQuote(cfg.Operator))
	}
	var environment strings.Builder
	for _, assignment := range cfg.Environment {
		environment.WriteString("Environment=")
		environment.WriteString(linuxSystemdEnvironmentQuote(assignment))
		environment.WriteByte('\n')
	}
	command := strings.Join(args, " ")
	unit := linuxServiceMarker + `[Unit]
Description=Peerimeter offline WireGuard agent
After=network.target
StartLimitIntervalSec=60
StartLimitBurst=5

[Service]
Type=simple
User=root
Group=root
ExecStart=` + command + `
Restart=on-failure
` + environment.String() + `RestartSec=3s
KillSignal=SIGTERM
TimeoutStopSec=20s
UMask=0077
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
`
	if len(unit) > maxNativeServiceConfigSize {
		return nil, errors.New("systemd service unit exceeds the maximum supported size")
	}
	return []byte(unit), nil
}
func readLinuxService(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxNativeServiceConfigSize {
		return nil, errors.New("systemd service path is not a regular owned unit file")
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(string(contents), linuxServiceMarker) {
		return nil, errors.New("systemd unit belongs to another installation; refusing to modify it")
	}
	return contents, nil
}
func writeLinuxService(path string, contents []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".peerimeter-service-*")
	if err != nil {
		return err
	}
	temp := f.Name()
	defer os.Remove(temp)
	if err := f.Chmod(0644); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(contents); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(temp, path)
}
func linuxSystemctl(args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "systemctl", args...)
	if err := cmd.Run(); err != nil {
		// Unit stdout/journal output is not copied into CLI errors; it may include
		// messages written by another process. journalctl remains available locally.
		return fmt.Errorf("could not %s the Peerimeter Agent systemd service; check 'peerimeter-agent service status', 'peerimeter-agent service logs', and 'journalctl -u %s -b --no-pager': %w", strings.Join(args, " "), linuxServiceName, err)
	}
	return nil
}
func nativeManage(action string, cfg Config) error {
	if os.Geteuid() != 0 {
		return errors.New("system service management requires root (run with sudo)")
	}
	if action == "install" {
		executable, err := os.Executable()
		if err != nil {
			return errors.New("cannot locate the installed agent executable")
		}
		contents, err := linuxServiceUnit(executable, cfg)
		if err != nil {
			return err
		}
		before, existed, err := installLinuxService(linuxServicePath, contents)
		if err != nil {
			return err
		}
		restore := func(cause error) error {
			var rollback error
			if existed {
				rollback = writeLinuxService(linuxServicePath, before)
			} else {
				rollback = os.Remove(linuxServicePath)
				_ = linuxSystemctl("disable", linuxServiceName)
			}
			reloadErr := linuxSystemctl("daemon-reload")
			return errors.Join(cause, rollback, reloadErr)
		}
		if err := linuxSystemctl("daemon-reload"); err != nil {
			return restore(err)
		}
		// Enable boot activation, but leave the first start as an explicit action.
		if err := linuxSystemctl("enable", linuxServiceName); err != nil {
			return restore(err)
		}
		return nil
	}
	if _, err := readLinuxService(linuxServicePath); err != nil {
		if action == "uninstall" && os.IsNotExist(err) {
			return nil
		}
		return err
	}
	switch action {
	case "start", "stop":
		return linuxSystemctl(action, linuxServiceName)
	case "uninstall":
		if err := linuxSystemctl("stop", linuxServiceName); err != nil {
			return err
		}
		if err := linuxSystemctl("disable", linuxServiceName); err != nil {
			return err
		}
		if err := os.Remove(linuxServicePath); err != nil {
			return err
		}
		// Protected config, identity, keys and chosen interface state are preserved.
		return linuxSystemctl("daemon-reload")
	default:
		return errors.New("unsupported Linux service action")
	}
}

func nativeStatus() (Status, error) {
	if _, err := readLinuxService(linuxServicePath); err != nil {
		if os.IsNotExist(err) {
			return Status{}, nil
		}
		return Status{}, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "systemctl", "is-active", linuxServiceName).CombinedOutput()
	state := strings.TrimSpace(string(output))
	if err != nil && state == "" {
		return Status{}, fmt.Errorf("inspect systemd service state: %w", err)
	}
	switch state {
	case "active", "inactive", "failed", "activating", "deactivating", "reloading", "maintenance", "unknown":
	default:
		return Status{}, errors.New("cannot determine systemd service state")
	}
	return Status{Installed: true, Running: state == "active"}, nil
}

func RemoveOwned(ctx context.Context, expectedExe string, cfg Config) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	data, err := readLinuxService(linuxServicePath)
	if os.IsNotExist(err) {
		if linuxSystemctl("is-active", "--quiet", linuxServiceName) == nil {
			return errors.New("active systemd service has no verifiable owned registration")
		}
		return nil
	}
	if err != nil {
		return err
	}
	if err := verifyLinuxServiceUnitOwnership(data, expectedExe, cfg); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return nativeManage("uninstall", cfg)
}

func verifyLinuxServiceUnitOwnership(data []byte, expectedExe string, cfg Config) error {
	expectedConfig := cfg.ConfigPath
	if expectedConfig == "" {
		expectedConfig = filepath.Join(snapshotDirectory(cfg), "service.yaml")
	}
	prefixes := []string{
		"ExecStart=" + linuxSystemdQuote(expectedExe) + " daemon --config " + linuxSystemdQuote(expectedConfig) + " --state-dir " + linuxSystemdQuote(cfg.StateDirectory),
		"ExecStart=" + linuxSystemdQuote(expectedExe) + " daemon --service-mode --config " + linuxSystemdQuote(expectedConfig) + " --state-dir " + linuxSystemdQuote(cfg.StateDirectory),
		"ExecStart=" + linuxSystemdQuote(expectedExe) + " run --config " + linuxSystemdQuote(expectedConfig) + " --state-dir " + linuxSystemdQuote(cfg.StateDirectory),
	}
	if equalServicePath(expectedConfig, filepath.Join(snapshotDirectory(cfg), "service.yaml")) {
		prefixes = append(prefixes,
			"ExecStart="+linuxSystemdQuote(expectedExe)+" daemon --state-dir "+linuxSystemdQuote(cfg.StateDirectory),
			"ExecStart="+linuxSystemdQuote(expectedExe)+" daemon --service-mode --state-dir "+linuxSystemdQuote(cfg.StateDirectory),
			"ExecStart="+linuxSystemdQuote(expectedExe)+" run --state-dir "+linuxSystemdQuote(cfg.StateDirectory),
		)
	}
	found := false
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "ExecStart=") {
			continue
		}
		prefix := ""
		for _, candidate := range prefixes {
			if strings.HasPrefix(line, candidate) {
				prefix = candidate
				break
			}
		}
		if found || prefix == "" {
			return errors.New("systemd service belongs to another installation")
		}
		found = true
		remainder := strings.TrimPrefix(line, prefix)
		runtimeFlag := " --runtime-dir " + linuxSystemdQuote(serviceRuntime(cfg))
		if strings.HasPrefix(remainder, runtimeFlag) {
			remainder = strings.TrimPrefix(remainder, runtimeFlag)
		} else {
			return errors.New("systemd unit has no runtime directory")
		}
		configFlag := " --config-dir " + linuxSystemdQuote(snapshotDirectory(cfg))
		if strings.HasPrefix(remainder, configFlag) {
			remainder = strings.TrimPrefix(remainder, configFlag)
		} else {
			return errors.New("systemd unit has no configuration directory")
		}
		if remainder != "" && !strings.HasPrefix(remainder, " --operator ") {
			return errors.New("systemd service has unverifiable arguments")
		}
	}
	if !found {
		return errors.New("systemd executable registration is missing")
	}
	return nil
}

// installLinuxService refuses to repurpose even a Peerimeter-marked unit when
// its executable, layout or options differ. Marker ownership is not permission
// to take another installation's service registration.
func installLinuxService(path string, contents []byte) ([]byte, bool, error) {
	before, err := readLinuxService(path)
	if err == nil {
		if !bytes.Equal(before, contents) {
			return before, true, errors.New("existing Peerimeter systemd unit has different executable, paths or options; explicitly uninstall that service first")
		}
		return before, true, nil
	}
	if !os.IsNotExist(err) {
		return nil, false, err
	}
	if err := writeLinuxService(path, contents); err != nil {
		return nil, false, fmt.Errorf("write systemd service: %w", err)
	}
	return nil, false, nil
}

// HasOwnedRegistration is read-only and deliberately ignores inventory flags:
// upgrades and interrupted registration can leave a legitimate native unit
// before any profile was recorded. Such a unit must block executable removal.
func HasOwnedRegistration(ctx context.Context, expectedExe string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	data, err := os.ReadFile(linuxServicePath)
	if os.IsNotExist(err) {
		if info, e := os.Stat("/run/systemd/system"); e == nil && info.IsDir() {
			bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			state, e := exec.CommandContext(bounded, "systemctl", "show", "--property=LoadState", "--value", linuxServiceName).Output()
			if e != nil {
				return false, errors.New("cannot verify whether an untracked systemd registration remains")
			}
			if strings.TrimSpace(string(state)) != "not-found" {
				return false, errors.New("a loaded systemd registration has no inspectable unit; program files were preserved")
			}
		}
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if len(data) > maxNativeServiceConfigSize {
		return false, errors.New("systemd registration is oversized")
	}
	return linuxRegistrationUsesExecutable(data, expectedExe)
}
func linuxRegistrationUsesExecutable(data []byte, expectedExe string) (bool, error) {
	owned := false
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if !strings.HasPrefix(line, "ExecStart=") {
			continue
		}
		command := strings.TrimSpace(strings.TrimPrefix(line, "ExecStart="))
		if command == "" {
			owned = false
			continue
		}
		executable, err := parseSystemdExecStartExecutable(command)
		if err != nil {
			return false, err
		}
		if equalServicePath(executable, expectedExe) {
			owned = true
		}
	}
	return owned, nil
}

func parseSystemdExecStartExecutable(command string) (string, error) {
	command = strings.TrimLeft(command, "-+!:@")
	var executable string
	if strings.HasPrefix(command, `"`) {
		end := 1
		for ; end < len(command); end++ {
			if command[end] == '\\' {
				end++
				continue
			}
			if command[end] == '"' {
				break
			}
		}
		if end >= len(command) {
			return "", errors.New("cannot parse systemd executable registration")
		}
		value, err := strconv.Unquote(command[:end+1])
		if err != nil {
			return "", errors.New("cannot decode systemd executable registration")
		}
		executable = value
	} else {
		fields := strings.Fields(command)
		if len(fields) > 0 && strings.ContainsAny(fields[0], "\\%$") {
			return "", errors.New("unsupported escaped or dynamic unquoted systemd executable; program files were preserved")
		}
		if len(fields) == 0 {
			return "", errors.New("systemd executable registration is missing")
		}
		executable = fields[0]
	}
	executable = strings.ReplaceAll(strings.ReplaceAll(executable, "$$", "$"), "%%", "%")
	if !filepath.IsAbs(executable) {
		return "", errors.New("cannot establish exact executable ownership for systemd registration")
	}
	return executable, nil
}
