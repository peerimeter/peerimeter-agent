//go:build windows

package maintenance

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/installstate"
)

func startWindowsEmbeddedMaintenanceTunnel(ctx context.Context, cfg Config) (resultErr error) {
	runner := ExecRunner{}
	serviceName := windowsMaintenanceServiceName(cfg)
	if active, err := statusWindowsEmbeddedMaintenanceTunnel(ctx, cfg); err != nil {
		return err
	} else if active {
		matches, err := persistentMaintenanceConfigMatches(cfg)
		if err != nil {
			return err
		}
		if !matches {
			return errors.New("maintenance tunnel is running with a different config; use maintenance reload")
		}
		return nil
	}
	output, queryErr := runner.Run(ctx, "sc.exe", "query", serviceName)
	serviceMissing := windowsServiceNotFound(output, queryErr)
	if queryErr == nil && (strings.Contains(string(output), "RUNNING") || strings.Contains(string(output), "START_PENDING")) {
		if err := waitForMaintenanceTunnelReady(ctx, cfg); err != nil {
			return errors.Join(err, stopWindowsEmbeddedMaintenanceTunnel(context.Background(), cfg))
		}
		return nil
	}
	if queryErr == nil && strings.Contains(string(output), "STOP_PENDING") {
		if err := waitWindowsMaintenanceServiceStopped(ctx, runner, serviceName); err != nil {
			return err
		}
		output, queryErr = runner.Run(ctx, "sc.exe", "query", serviceName)
		serviceMissing = windowsServiceNotFound(output, queryErr)
	}
	if queryErr != nil && !serviceMissing {
		return fmt.Errorf("query Windows maintenance service: %w (%s)", queryErr, strings.TrimSpace(string(output)))
	}
	snapshots, err := snapshotWindowsMaintenanceFiles(cfg)
	if err != nil {
		return err
	}
	serviceRegistered := false
	defer func() {
		if resultErr != nil && !serviceRegistered {
			resultErr = errors.Join(resultErr, restoreWindowsMaintenanceFiles(snapshots))
		}
	}()
	configPath, err := writePersistentMaintenanceConfig(cfg)
	if err != nil {
		return err
	}
	if err := os.Remove(persistentMaintenanceReadyPath(cfg)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("clear stale maintenance readiness marker: %w", err)
	}
	executable, err := stageWindowsMaintenanceExecutable(cfg)
	if err != nil {
		return err
	}
	if err := stageWindowsWireGuardDLL(cfg); err != nil {
		return err
	}
	commandLine := windowsCommandLine(executable, "maintenance", "run-tunnel", "--config", configPath, "--service-name", serviceName)
	if serviceMissing {
		output, err = runner.Run(ctx, "sc.exe", "create", serviceName, "binPath=", commandLine, "start=", "auto", "obj=", "LocalSystem", "DisplayName=", "Peerimeter maintenance tunnel "+cfg.InterfaceName)
	} else {
		output, err = runner.Run(ctx, "sc.exe", "config", serviceName, "binPath=", commandLine, "start=", "auto", "obj=", "LocalSystem")
	}
	if err != nil {
		return fmt.Errorf("register Windows maintenance service: %w (%s)", err, strings.TrimSpace(string(output)))
	}
	serviceRegistered = true
	output, err = runner.Run(ctx, "sc.exe", "failure", serviceName, "reset=", "60", "actions=", "restart/5000/restart/10000/restart/30000")
	if err != nil {
		cause := fmt.Errorf("configure Windows maintenance service recovery: %w (%s)", err, strings.TrimSpace(string(output)))
		return errors.Join(cause, stopWindowsEmbeddedMaintenanceTunnel(context.Background(), cfg))
	}
	output, err = runner.Run(ctx, "sc.exe", "start", serviceName)
	if err != nil {
		cause := fmt.Errorf("start Windows maintenance service: %w (%s)", err, strings.TrimSpace(string(output)))
		return errors.Join(cause, stopWindowsEmbeddedMaintenanceTunnel(context.Background(), cfg))
	}
	if err := waitForMaintenanceTunnelReady(ctx, cfg); err != nil {
		stopErr := stopWindowsEmbeddedMaintenanceTunnel(context.Background(), cfg)
		return errors.Join(err, stopErr)
	}
	return nil
}

type windowsMaintenanceFileSnapshot struct {
	path    string
	data    []byte
	existed bool
}

func snapshotWindowsMaintenanceFiles(cfg Config) ([]windowsMaintenanceFileSnapshot, error) {
	paths := []string{
		persistentMaintenanceConfigPath(cfg),
		persistentMaintenanceReadyPath(cfg),
		windowsMaintenanceExecutablePath(cfg),
		filepath.Join(persistentMaintenanceServiceDir(cfg), "wireguard.dll"),
	}
	snapshots := make([]windowsMaintenanceFileSnapshot, 0, len(paths))
	for _, path := range paths {
		snapshot := windowsMaintenanceFileSnapshot{path: path}
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			snapshots = append(snapshots, snapshot)
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("inspect existing Windows maintenance file: %w", err)
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("existing Windows maintenance file is not a regular file: %s", path)
		}
		if err := installstate.CheckFile(path); err != nil {
			return nil, fmt.Errorf("verify existing Windows maintenance file: %w", err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read existing Windows maintenance file: %w", err)
		}
		snapshot.data = data
		snapshot.existed = true
		snapshots = append(snapshots, snapshot)
	}
	return snapshots, nil
}

func restoreWindowsMaintenanceFiles(snapshots []windowsMaintenanceFileSnapshot) error {
	var restoreErr error
	for _, snapshot := range snapshots {
		if snapshot.existed {
			restoreErr = errors.Join(restoreErr, writeMaintenanceServiceFile(snapshot.path, snapshot.data))
		} else {
			restoreErr = errors.Join(restoreErr, removeMaintenanceFile(snapshot.path))
		}
	}
	return restoreErr
}

func stopWindowsEmbeddedMaintenanceTunnel(ctx context.Context, cfg Config) error {
	runner := ExecRunner{}
	serviceName := windowsMaintenanceServiceName(cfg)
	output, err := runner.Run(ctx, "sc.exe", "query", serviceName)
	if windowsServiceNotFound(output, err) {
		return removeWindowsMaintenanceFiles(cfg)
	}
	if err != nil {
		return fmt.Errorf("query Windows maintenance service: %w (%s)", err, strings.TrimSpace(string(output)))
	}
	if err := stopWindowsMaintenanceService(ctx, runner, serviceName); err != nil {
		return err
	}
	output, err = runner.Run(ctx, "sc.exe", "delete", serviceName)
	if err != nil && !windowsServiceNotFound(output, err) {
		return fmt.Errorf("remove Windows maintenance service: %w (%s)", err, strings.TrimSpace(string(output)))
	}
	return removeWindowsMaintenanceFiles(cfg)
}

func windowsServiceCannotAcceptControl(output []byte, err error) bool {
	return err != nil && (strings.Contains(string(output), "1061") || strings.Contains(strings.ToLower(string(output)), "cannot accept control"))
}

func stopWindowsMaintenanceService(ctx context.Context, runner Runner, serviceName string) error {
	stopCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		output, err := runner.Run(stopCtx, "sc.exe", "query", serviceName)
		if windowsServiceNotFound(output, err) || windowsServiceNotActive(output, err) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("query Windows maintenance service while stopping: %w (%s)", err, strings.TrimSpace(string(output)))
		}
		switch {
		case strings.Contains(string(output), "STOPPED"):
			return nil
		case strings.Contains(string(output), "STOP_PENDING"):
			return waitWindowsMaintenanceServiceStopped(stopCtx, runner, serviceName)
		case strings.Contains(string(output), "RUNNING"):
			output, err = runner.Run(stopCtx, "sc.exe", "stop", serviceName)
			if err != nil && !windowsServiceNotActive(output, err) && !windowsServiceCannotAcceptControl(output, err) {
				return fmt.Errorf("stop Windows maintenance service: %w (%s)", err, strings.TrimSpace(string(output)))
			}
		case strings.Contains(string(output), "START_PENDING"):
			// The service cannot accept a stop yet. Requery until it reaches a
			// state where the stop control can be accepted.
		}
		select {
		case <-stopCtx.Done():
			if errors.Is(stopCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
				return errors.New("timed out waiting for Windows maintenance service to stop")
			}
			return stopCtx.Err()
		case <-ticker.C:
		}
	}
}

func statusWindowsEmbeddedMaintenanceTunnel(ctx context.Context, cfg Config) (bool, error) {
	output, err := (ExecRunner{}).Run(ctx, "sc.exe", "query", windowsMaintenanceServiceName(cfg))
	if err != nil {
		if windowsServiceNotFound(output, err) {
			return false, nil
		}
		return false, fmt.Errorf("query Windows maintenance service: %w (%s)", err, strings.TrimSpace(string(output)))
	}
	if !strings.Contains(string(output), "RUNNING") {
		return false, nil
	}
	ready, err := os.ReadFile(persistentMaintenanceReadyPath(cfg))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read maintenance readiness marker: %w", err)
	}
	pid, err := windowsMaintenanceServicePID(ctx, cfg)
	if err != nil {
		return false, err
	}
	readyPID, err := strconv.Atoi(strings.TrimPrefix(strings.TrimSpace(string(ready)), "ready "))
	return err == nil && readyPID == pid, nil
}

func maintenanceTunnelSupervisorPID(ctx context.Context, cfg Config) (int, error) {
	return windowsMaintenanceServicePID(ctx, cfg)
}

func windowsMaintenanceServicePID(ctx context.Context, cfg Config) (int, error) {
	output, err := (ExecRunner{}).Run(ctx, "sc.exe", "queryex", windowsMaintenanceServiceName(cfg))
	if windowsServiceNotActive(output, err) || windowsServiceNotFound(output, err) {
		return 0, errMaintenanceTunnelNotRunning
	}
	if err != nil {
		return 0, fmt.Errorf("query Windows maintenance service process: %w (%s)", err, strings.TrimSpace(string(output)))
	}
	for _, line := range strings.Split(string(output), "\n") {
		key, value, found := strings.Cut(strings.TrimSpace(line), ":")
		if found && strings.EqualFold(strings.TrimSpace(key), "PID") {
			pid, parseErr := strconv.Atoi(strings.TrimSpace(value))
			if parseErr != nil || pid <= 0 {
				return 0, errMaintenanceTunnelNotRunning
			}
			return pid, nil
		}
	}
	return 0, errMaintenanceTunnelNotRunning
}

func windowsServiceNotFound(output []byte, err error) bool {
	return err != nil && strings.Contains(strings.ToUpper(string(output)), "FAILED 1060")
}

func windowsServiceNotActive(output []byte, err error) bool {
	return err != nil && strings.Contains(strings.ToUpper(string(output)), "FAILED 1062")
}

func waitWindowsMaintenanceServiceStopped(ctx context.Context, runner Runner, serviceName string) error {
	timer := time.NewTimer(45 * time.Second)
	defer timer.Stop()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		output, err := runner.Run(ctx, "sc.exe", "query", serviceName)
		if err != nil {
			return fmt.Errorf("verify Windows maintenance service stopped: %w (%s)", err, strings.TrimSpace(string(output)))
		}
		if strings.Contains(string(output), "STOPPED") {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return errors.New("timed out waiting for Windows maintenance service to stop")
		case <-ticker.C:
		}
	}
}

func windowsMaintenanceServiceName(cfg Config) string {
	return MaintenanceWindowsServiceName(cfg)
}

func windowsMaintenanceExecutablePath(cfg Config) string {
	return filepath.Join(persistentMaintenanceServiceDir(cfg), windowsMaintenanceServiceName(cfg)+".exe")
}

func stageWindowsMaintenanceExecutable(cfg Config) (string, error) {
	executable, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("resolve Peerimeter executable: %w", err)
	}
	data, err := os.ReadFile(executable)
	if err != nil {
		return "", fmt.Errorf("read Peerimeter executable for maintenance service: %w", err)
	}
	directory := persistentMaintenanceServiceDir(cfg)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return "", fmt.Errorf("create protected Windows maintenance service directory: %w", err)
	}
	if err := checkMaintenanceServiceDirectory(directory); err != nil {
		return "", fmt.Errorf("verify protected Windows maintenance service directory: %w", err)
	}
	path := windowsMaintenanceExecutablePath(cfg)
	if err := writeMaintenanceServiceFile(path, data); err != nil {
		return "", fmt.Errorf("stage protected Windows maintenance executable: %w", err)
	}
	return path, nil
}

func stageWindowsWireGuardDLL(cfg Config) error {
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve WireGuardNT source directory: %w", err)
	}
	source := filepath.Join(filepath.Dir(executable), "wireguard.dll")
	data, err := os.ReadFile(source)
	if err != nil {
		return fmt.Errorf("read installed WireGuardNT DLL: %w", err)
	}
	destination := filepath.Join(persistentMaintenanceServiceDir(cfg), "wireguard.dll")
	if err := checkMaintenanceServiceDirectory(filepath.Dir(destination)); err != nil {
		return fmt.Errorf("verify protected Windows maintenance service directory: %w", err)
	}
	if err := writeMaintenanceServiceFile(destination, data); err != nil {
		return fmt.Errorf("stage protected WireGuardNT DLL: %w", err)
	}
	return nil
}

func windowsCommandLine(executable string, args ...string) string {
	parts := make([]string, 0, len(args)+1)
	parts = append(parts, syscall.EscapeArg(executable))
	for _, arg := range args {
		parts = append(parts, syscall.EscapeArg(arg))
	}
	return strings.Join(parts, " ")
}

func removeWindowsMaintenanceFiles(cfg Config) error {
	return errors.Join(
		removeMaintenanceFile(persistentMaintenanceConfigPath(cfg)),
		removeMaintenanceFile(persistentMaintenanceReadyPath(cfg)),
		removeMaintenanceFile(windowsMaintenanceExecutablePath(cfg)),
		removeMaintenanceFile(filepath.Join(persistentMaintenanceServiceDir(cfg), "wireguard.dll")),
	)
}
