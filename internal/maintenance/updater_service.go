package maintenance

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/peerimeter/peerimeter-agent/internal/installstate"
)

const (
	linuxUpdaterUnitName   = "peerimeter-maint-update"
	darwinUpdaterLabel     = "com.peerimeter.maint-update"
	windowsUpdaterTaskName = "PeerimeterMaintUpdate"
)

// LaunchOptions configures launching the detached OS-managed updater service.
type LaunchOptions struct {
	Executable string
	StateDir   string
}

// DetachedUpdater launches `maintenance run-pending` under an OS-managed service
// independent of the initiating SSH session.
type DetachedUpdater interface {
	Launch(ctx context.Context, opts LaunchOptions) error
}

// OSDetachedUpdater implements DetachedUpdater for Linux, macOS, and Windows.
type OSDetachedUpdater struct {
	TargetOS      string
	TermuxPackage string
	Runner        Runner
	PlistDir      string
}

// NewDetachedUpdater returns an OSDetachedUpdater for the current host OS.
func NewDetachedUpdater() *OSDetachedUpdater {
	return &OSDetachedUpdater{
		TargetOS: runtime.GOOS,
		Runner:   ExecRunner{},
	}
}

func (u *OSDetachedUpdater) targetOS() string {
	if u.TargetOS != "" {
		return u.TargetOS
	}
	return runtime.GOOS
}

func (u *OSDetachedUpdater) runner() Runner {
	if u.Runner != nil {
		return u.Runner
	}
	return ExecRunner{}
}

// Launch starts the OS-managed updater service detached from the initiating SSH session.
func (u *OSDetachedUpdater) Launch(ctx context.Context, opts LaunchOptions) error {
	target := u.targetOS()
	if err := CheckPlatformSupport(target, u.TermuxPackage); err != nil {
		return err
	}
	if strings.TrimSpace(opts.Executable) == "" {
		return errors.New("agent executable path is required to launch detached updater")
	}
	if strings.TrimSpace(opts.StateDir) == "" {
		opts.StateDir = DefaultStateDirForOS(target)
	}
	r := u.runner()

	switch target {
	case "linux":
		args := []string{
			"--unit=" + linuxUpdaterUnitName,
			"--description=Peerimeter maintenance remote-safe update",
			"--collect",
			opts.Executable,
			"maintenance",
			"run-pending",
			"--state-dir", opts.StateDir,
		}
		out, err := r.Run(ctx, "systemd-run", args...)
		if err != nil {
			return fmt.Errorf("launch Linux systemd maintenance updater: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		return nil

	case "darwin":
		plistDir := u.PlistDir
		if plistDir == "" {
			plistDir = os.Getenv("PEERIMETER_MAINT_LAUNCHD_DIR")
		}
		if plistDir == "" {
			plistDir = "/Library/LaunchDaemons"
		}
		if err := os.MkdirAll(plistDir, 0755); err != nil {
			return fmt.Errorf("create launchd directory %s: %w", plistDir, err)
		}
		plistPath := filepath.Join(plistDir, darwinUpdaterLabel+".plist")
		plist := buildDarwinUpdaterPlist(opts.Executable, opts.StateDir)
		if err := os.WriteFile(plistPath, []byte(plist), 0644); err != nil {
			return fmt.Errorf("write launchd updater plist %s: %w", plistPath, err)
		}
		_, _ = r.Run(ctx, "launchctl", "bootout", "system/"+darwinUpdaterLabel)
		out, err := r.Run(ctx, "launchctl", "bootstrap", "system", plistPath)
		if err != nil {
			return fmt.Errorf("launch macOS launchd maintenance updater: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		return nil

	case "windows":
		runnerExe := opts.Executable
		if staged, stageErr := stageWindowsRunner(opts.Executable, opts.StateDir); stageErr == nil {
			runnerExe = staged
		}
		command := fmt.Sprintf(`"%s" maintenance run-pending --state-dir "%s"`, runnerExe, opts.StateDir)
		createArgs := []string{
			"/Create",
			"/F",
			"/RU", "SYSTEM",
			"/SC", "ONCE",
			"/ST", "00:00",
			"/TN", windowsUpdaterTaskName,
			"/TR", command,
		}
		if out, err := r.Run(ctx, "schtasks.exe", createArgs...); err != nil {
			return fmt.Errorf("register Windows maintenance updater task: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		if out, err := r.Run(ctx, "schtasks.exe", "/Run", "/TN", windowsUpdaterTaskName); err != nil {
			return fmt.Errorf("run Windows maintenance updater task: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		return nil

	default:
		return fmt.Errorf("unsupported OS %s", target)
	}
}

func stageWindowsRunner(executable, stateDir string) (string, error) {
	data, err := os.ReadFile(executable)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		return "", err
	}
	dst := filepath.Join(stateDir, "maint-runner.exe")
	if err := installstate.WritePrivate(dst, data); err != nil {
		return "", err
	}
	if err := os.Chmod(dst, 0700); err != nil {
		return "", err
	}
	return dst, nil
}

func buildDarwinUpdaterPlist(executable, stateDir string) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
		<string>%s</string>
		<string>maintenance</string>
		<string>run-pending</string>
		<string>--state-dir</string>
		<string>%s</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
</dict>
</plist>
`, darwinUpdaterLabel, xmlEscape(executable), xmlEscape(stateDir))
}

func xmlEscape(s string) string {
	replacer := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		`"`, "&quot;",
		"'", "&apos;",
	)
	return replacer.Replace(s)
}
