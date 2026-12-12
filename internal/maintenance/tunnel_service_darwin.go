//go:build darwin

package maintenance

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/peerimeter/peerimeter-agent/internal/installstate"
)

func startDarwinEmbeddedMaintenanceTunnel(ctx context.Context, cfg Config) error {
	active, err := statusDarwinEmbeddedMaintenanceTunnel(ctx, cfg)
	if err != nil {
		return err
	}
	if active {
		matches, err := persistentMaintenanceConfigMatches(cfg)
		if err != nil {
			return err
		}
		if !matches {
			return errors.New("maintenance tunnel is running with a different config; use maintenance reload")
		}
		return nil
	}
	label := darwinMaintenanceLabel(cfg)
	if _, err := (ExecRunner{}).Run(ctx, darwinLaunchctlCommand(), "print", "system/"+label); err == nil {
		if waitErr := waitForMaintenanceTunnelReady(ctx, cfg); waitErr == nil {
			if active, statusErr := statusDarwinEmbeddedMaintenanceTunnel(ctx, cfg); statusErr == nil && active {
				return nil
			}
		}
		if err := stopDarwinEmbeddedMaintenanceTunnel(ctx, cfg); err != nil {
			return err
		}
	}
	configPath, err := writePersistentMaintenanceConfig(cfg)
	if err != nil {
		return err
	}
	if err := os.Remove(persistentMaintenanceReadyPath(cfg)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("clear stale maintenance readiness marker: %w", err)
	}
	executable, err := stageDarwinMaintenanceExecutable(cfg)
	if err != nil {
		return err
	}
	plistPath := darwinMaintenancePlistPath(cfg)
	if err := writeDarwinMaintenancePlist(plistPath, darwinMaintenanceLabel(cfg), executable, configPath); err != nil {
		return err
	}
	if _, err := (ExecRunner{}).Run(ctx, darwinLaunchctlCommand(), "bootstrap", "system", plistPath); err != nil {
		bootstrapErr := fmt.Errorf("bootstrap launchd maintenance helper: %w", err)
		return errors.Join(bootstrapErr, stopDarwinEmbeddedMaintenanceTunnel(context.Background(), cfg))
	}
	if err := waitForMaintenanceTunnelReady(ctx, cfg); err != nil {
		stopErr := stopDarwinEmbeddedMaintenanceTunnel(context.Background(), cfg)
		return errors.Join(err, stopErr)
	}
	return nil
}

func stopDarwinEmbeddedMaintenanceTunnel(ctx context.Context, cfg Config) error {
	label := darwinMaintenanceLabel(cfg)
	out, err := (ExecRunner{}).Run(ctx, darwinLaunchctlCommand(), "bootout", "system/"+label)
	if err != nil && !launchdServiceNotFound(out) {
		return fmt.Errorf("stop launchd maintenance helper: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return errors.Join(
		removeMaintenanceFile(darwinMaintenancePlistPath(cfg)),
		removeMaintenanceFile(persistentMaintenanceConfigPath(cfg)),
		removeMaintenanceFile(persistentMaintenanceReadyPath(cfg)),
		removeMaintenanceFile(darwinMaintenanceExecutablePath(cfg)),
	)
}

func statusDarwinEmbeddedMaintenanceTunnel(ctx context.Context, cfg Config) (bool, error) {
	out, err := (ExecRunner{}).Run(ctx, darwinLaunchctlCommand(), "print", "system/"+darwinMaintenanceLabel(cfg))
	if err != nil {
		if launchdServiceNotFound(out) {
			return false, nil
		}
		return false, fmt.Errorf("query launchd maintenance helper: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	ready, err := os.ReadFile(persistentMaintenanceReadyPath(cfg))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read maintenance readiness marker: %w", err)
	}
	pid, err := launchdMaintenancePID(out)
	if err != nil {
		return false, nil
	}
	readyPID, err := strconv.Atoi(strings.TrimPrefix(strings.TrimSpace(string(ready)), "ready "))
	return err == nil && readyPID == pid, nil
}

func maintenanceTunnelSupervisorPID(ctx context.Context, cfg Config) (int, error) {
	out, err := (ExecRunner{}).Run(ctx, darwinLaunchctlCommand(), "print", "system/"+darwinMaintenanceLabel(cfg))
	if err != nil {
		if launchdServiceNotFound(out) {
			return 0, errMaintenanceTunnelNotRunning
		}
		return 0, fmt.Errorf("query launchd maintenance helper: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return launchdMaintenancePID(out)
}

func launchdMaintenancePID(output []byte) (int, error) {
	for _, line := range strings.Split(string(output), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "pid = ") {
			pid, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "pid = ")))
			if err != nil || pid <= 0 {
				return 0, errors.New("launchd maintenance helper has no process ID")
			}
			return pid, nil
		}
	}
	return 0, errMaintenanceTunnelNotRunning
}

func launchdServiceNotFound(output []byte) bool {
	message := strings.ToLower(string(output))
	return strings.Contains(message, "could not find service") || strings.Contains(message, "no such process") || strings.Contains(message, "service not found")
}

func darwinMaintenanceLabel(cfg Config) string {
	return "com.peerimeter.maintenance." + MaintenanceServiceID(cfg)
}

func darwinMaintenancePlistPath(cfg Config) string {
	directory := os.Getenv("PEERIMETER_MAINT_LAUNCHD_DIR")
	if directory == "" || os.Getenv("PEERIMETER_MAINTENANCE_E2E") != "1" || os.Geteuid() == 0 {
		directory = "/Library/LaunchDaemons"
	}
	return filepath.Join(directory, darwinMaintenanceLabel(cfg)+".plist")
}

func darwinLaunchctlCommand() string {
	if os.Getenv("PEERIMETER_MAINTENANCE_E2E") == "1" && os.Geteuid() != 0 {
		return "launchctl"
	}
	return "/bin/launchctl"
}

func darwinMaintenanceExecutablePath(cfg Config) string {
	return filepath.Join(persistentMaintenanceServiceDir(cfg), "peerimeter-agent-helper")
}

func stageDarwinMaintenanceExecutable(cfg Config) (string, error) {
	source, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("resolve Peerimeter executable: %w", err)
	}
	data, err := os.ReadFile(source)
	if err != nil {
		return "", fmt.Errorf("read Peerimeter executable for launchd helper: %w", err)
	}
	directory := persistentMaintenanceServiceDir(cfg)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return "", fmt.Errorf("create protected macOS maintenance service directory: %w", err)
	}
	if err := installstate.CheckDirectory(directory); err != nil {
		return "", fmt.Errorf("verify protected macOS maintenance service directory: %w", err)
	}
	path := darwinMaintenanceExecutablePath(cfg)
	if err := removeMaintenanceFile(path); err != nil {
		return "", err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
	if err != nil {
		return "", fmt.Errorf("create protected macOS maintenance helper: %w", err)
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return "", fmt.Errorf("stage macOS maintenance helper: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return "", fmt.Errorf("sync macOS maintenance helper: %w", err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return "", fmt.Errorf("close macOS maintenance helper: %w", err)
	}
	if err := installstate.CheckFile(path); err != nil {
		_ = os.Remove(path)
		return "", fmt.Errorf("verify protected macOS maintenance helper: %w", err)
	}
	return path, nil
}

func writeDarwinMaintenancePlist(path, label, executable, configPath string) error {
	if !filepath.IsAbs(executable) || !filepath.IsAbs(configPath) {
		return errors.New("launchd maintenance helper paths must be absolute")
	}
	var output strings.Builder
	output.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n<plist version=\"1.0\"><dict>")
	writePlistString(&output, "Label", label)
	output.WriteString("<key>ProgramArguments</key><array>")
	for _, arg := range []string{executable, "maintenance", "run-tunnel", "--config", configPath} {
		output.WriteString("<string>")
		if err := xml.EscapeText(&output, []byte(arg)); err != nil {
			return errors.New("encode launchd maintenance argument")
		}
		output.WriteString("</string>")
	}
	output.WriteString("</array><key>RunAtLoad</key><true/><key>KeepAlive</key><true/><key>ProcessType</key><string>Background</string></dict></plist>\n")
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return fmt.Errorf("create launchd maintenance directory: %w", err)
	}
	if err := installstate.WritePrivate(path, []byte(output.String())); err != nil {
		return fmt.Errorf("write launchd maintenance helper plist: %w", err)
	}
	return nil
}

func writePlistString(output *strings.Builder, key, value string) {
	fmt.Fprintf(output, "<key>%s</key><string>", key)
	_ = xml.EscapeText(output, []byte(value))
	output.WriteString("</string>")
}
