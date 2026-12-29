package cli

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
	"github.com/peerimeter/peerimeter-agent/internal/installstate"
	"github.com/peerimeter/peerimeter-agent/internal/local"
	"github.com/peerimeter/peerimeter-agent/internal/maintenance"
	"github.com/peerimeter/peerimeter-agent/internal/platform"
	"github.com/peerimeter/peerimeter-agent/internal/selfupdate"
	"github.com/peerimeter/peerimeter-agent/internal/service"
	"github.com/peerimeter/peerimeter-agent/internal/serviceapi"
)

func scheduleManagedAgentUpdate(installDir, receiptPath, tag, digest, id string) error {
	if !managedUpdateStableTag.MatchString(tag) || !validUpdateArtifactDigest(digest) || !managedUpdateRunnerID.MatchString(id) {
		return errors.New("managed update target is invalid")
	}
	if _, err := loadManagedUpdateReceipt(receiptPath, id, tag, digest); err != nil {
		return errors.New("managed update receipt does not match the scheduled job")
	}
	executable := filepath.Join(installDir, "peerimeter-agent")
	if runtime.GOOS == "windows" {
		executable += ".exe"
	}
	if err := installstate.CheckFile(executable); err != nil {
		return errors.New("installed agent executable is unsafe")
	}
	args := []string{"__managed-update-runner", receiptPath, tag, digest, id}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	switch runtime.GOOS {
	case "linux":
		unit := "peerimeter-agent-update-" + id
		cmd := exec.CommandContext(ctx, "systemd-run", "--quiet", "--no-block", "--collect", "--unit="+unit, "--property=Type=oneshot", "--", executable, args[0], args[1], args[2], args[3], args[4])
		if err := cmd.Run(); err != nil {
			return errors.New("systemd could not start the managed update helper")
		}
		return nil
	case "darwin":
		return scheduleLaunchdUpdate(ctx, executable, receiptPath, tag, digest, id)
	case "windows":
		return scheduleWindowsManagedUpdate(ctx, executable, args, id)
	default:
		return errors.New("managed update helper is unavailable on this operating system")
	}
}

func managedUpdateSchedulerAvailable() bool {
	switch runtime.GOOS {
	case "linux":
		_, err := exec.LookPath("systemd-run")
		return err == nil
	case "darwin":
		info, err := os.Stat("/bin/launchctl")
		return err == nil && info.Mode().IsRegular()
	case "windows":
		_, taskSchedulerErr := exec.LookPath("schtasks.exe")
		_, powershellErr := exec.LookPath("powershell.exe")
		return taskSchedulerErr == nil && powershellErr == nil
	default:
		return false
	}
}

func managedAgentUpdateCapability(nativeService bool) bool {
	return nativeService && serviceapi.SupportsRemoteAgentUpdate(runtime.GOOS, runtime.GOARCH) && managedUpdateSchedulerAvailable()
}

func scheduleLaunchdUpdate(ctx context.Context, executable, receiptPath, tag, digest, id string) error {
	label := "com.peerimeter.agent.update." + id
	plistPath := "/Library/LaunchDaemons/" + label + ".plist"
	values := []string{executable, "__managed-update-runner", receiptPath, tag, digest, id}
	var b strings.Builder
	b.WriteString(xml.Header + "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\"><plist version=\"1.0\"><dict><key>Label</key><string>")
	_ = xml.EscapeText(&b, []byte(label))
	b.WriteString("</string><key>ProgramArguments</key><array>")
	for _, value := range values {
		if strings.ContainsAny(value, "\x00\r\n") {
			return errors.New("managed update helper arguments are invalid")
		}
		b.WriteString("<string>")
		_ = xml.EscapeText(&b, []byte(value))
		b.WriteString("</string>")
	}
	b.WriteString("</array><key>RunAtLoad</key><true/><key>KeepAlive</key><false/></dict></plist>\n")
	file, err := os.OpenFile(plistPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return errors.New("cannot create protected launchd update helper")
	}
	_, writeErr := file.Write([]byte(b.String()))
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		_ = os.Remove(plistPath)
		return errors.New("cannot write launchd update helper")
	}
	cmd := exec.CommandContext(ctx, "/bin/launchctl", "bootstrap", "system", plistPath)
	if err := cmd.Run(); err != nil {
		_ = os.Remove(plistPath)
		return errors.New("launchd could not start the managed update helper")
	}
	return nil
}

func scheduleWindowsManagedUpdate(ctx context.Context, executable string, args []string, id string) error {
	taskName := "PeerimeterAgentUpdate-" + id
	parts := make([]string, 0, len(args)+1)
	for _, arg := range args {
		parts = append(parts, quoteWindowsCommandArg(arg))
	}
	taskDir, err := installstate.CreatePrivateTempDir(filepath.Dir(executable), ".peerimeter-managed-task-")
	if err != nil {
		return diagnostic.WithResource(fmt.Errorf("cannot create protected managed update task directory: %w", err), filepath.Dir(executable), err.Error())
	}
	defer func() { _ = os.RemoveAll(taskDir) }()
	definition, err := windowsManagedUpdateTaskXML(executable, strings.Join(parts, " "), time.Now().Add(2*time.Minute))
	if err != nil {
		return err
	}
	definitionPath := filepath.Join(taskDir, "task.xml")
	if err := installstate.WritePrivate(definitionPath, definition); err != nil {
		return diagnostic.WithResource(fmt.Errorf("cannot write protected managed update task definition: %w", err), definitionPath, err.Error())
	}
	create := exec.CommandContext(ctx, "schtasks.exe", "/Create", "/TN", taskName, "/XML", definitionPath, "/F")
	if output, err := create.CombinedOutput(); err != nil {
		return fmt.Errorf("Task Scheduler could not create the managed update helper: %s: %w", strings.TrimSpace(string(output)), err)
	}
	run := exec.CommandContext(ctx, "schtasks.exe", "/Run", "/TN", taskName)
	if output, err := run.CombinedOutput(); err != nil {
		_ = exec.CommandContext(ctx, "schtasks.exe", "/Delete", "/TN", taskName, "/F").Run()
		return fmt.Errorf("Task Scheduler could not start the managed update helper: %s: %w", strings.TrimSpace(string(output)), err)
	}
	return nil
}

func windowsManagedUpdateTaskXML(executable, arguments string, runAt time.Time) ([]byte, error) {
	if strings.ContainsAny(executable+arguments, "\x00\r\n") {
		return nil, errors.New("managed update helper arguments are invalid")
	}
	definition := windowsManagedUpdateTaskDefinition{
		XMLNS:   "http://schemas.microsoft.com/windows/2004/02/mit/task",
		Version: "1.2",
		Triggers: windowsManagedUpdateTaskTriggers{Time: windowsManagedUpdateTaskTimeTrigger{
			StartBoundary: runAt.Format("2006-01-02T15:04:05"),
			Enabled:       true,
		}},
		Principals: windowsManagedUpdateTaskPrincipals{Principal: windowsManagedUpdateTaskPrincipal{
			ID:       "Author",
			UserID:   "S-1-5-18",
			RunLevel: "HighestAvailable",
		}},
		Settings: windowsManagedUpdateTaskSettings{
			MultipleInstancesPolicy:    "IgnoreNew",
			DisallowStartIfOnBatteries: false,
			StopIfGoingOnBatteries:     false,
			AllowHardTerminate:         true,
			StartWhenAvailable:         true,
			Enabled:                    true,
			Hidden:                     true,
			ExecutionTimeLimit:         "PT72H",
			Priority:                   7,
		},
		Actions: windowsManagedUpdateTaskActions{Context: "Author", Exec: windowsManagedUpdateTaskExec{
			Command:   executable,
			Arguments: arguments,
		}},
	}
	data, err := xml.Marshal(definition)
	if err != nil {
		return nil, errors.New("cannot encode managed update task definition")
	}
	document := append([]byte("<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n"), data...)
	codeUnits := utf16.Encode([]rune(string(document)))
	encoded := make([]byte, 2+2*len(codeUnits))
	encoded[0], encoded[1] = 0xff, 0xfe
	for index, codeUnit := range codeUnits {
		binary.LittleEndian.PutUint16(encoded[2+2*index:], codeUnit)
	}
	return encoded, nil
}

type windowsManagedUpdateTaskDefinition struct {
	XMLName    xml.Name                           `xml:"Task"`
	XMLNS      string                             `xml:"xmlns,attr"`
	Version    string                             `xml:"version,attr"`
	Triggers   windowsManagedUpdateTaskTriggers   `xml:"Triggers"`
	Principals windowsManagedUpdateTaskPrincipals `xml:"Principals"`
	Settings   windowsManagedUpdateTaskSettings   `xml:"Settings"`
	Actions    windowsManagedUpdateTaskActions    `xml:"Actions"`
}

type windowsManagedUpdateTaskTriggers struct {
	Time windowsManagedUpdateTaskTimeTrigger `xml:"TimeTrigger"`
}

type windowsManagedUpdateTaskTimeTrigger struct {
	StartBoundary string `xml:"StartBoundary"`
	Enabled       bool   `xml:"Enabled"`
}

type windowsManagedUpdateTaskPrincipals struct {
	Principal windowsManagedUpdateTaskPrincipal `xml:"Principal"`
}

type windowsManagedUpdateTaskPrincipal struct {
	ID       string `xml:"id,attr"`
	UserID   string `xml:"UserId"`
	RunLevel string `xml:"RunLevel"`
}

type windowsManagedUpdateTaskSettings struct {
	MultipleInstancesPolicy    string `xml:"MultipleInstancesPolicy"`
	DisallowStartIfOnBatteries bool   `xml:"DisallowStartIfOnBatteries"`
	StopIfGoingOnBatteries     bool   `xml:"StopIfGoingOnBatteries"`
	AllowHardTerminate         bool   `xml:"AllowHardTerminate"`
	StartWhenAvailable         bool   `xml:"StartWhenAvailable"`
	Enabled                    bool   `xml:"Enabled"`
	Hidden                     bool   `xml:"Hidden"`
	ExecutionTimeLimit         string `xml:"ExecutionTimeLimit"`
	Priority                   int    `xml:"Priority"`
}

type windowsManagedUpdateTaskActions struct {
	Context string                       `xml:"Context,attr"`
	Exec    windowsManagedUpdateTaskExec `xml:"Exec"`
}

type windowsManagedUpdateTaskExec struct {
	Command   string `xml:"Command"`
	Arguments string `xml:"Arguments"`
}

func quoteWindowsCommandArg(value string) string {
	var result strings.Builder
	result.WriteByte('"')
	backslashes := 0
	for _, char := range value {
		if char == '\\' {
			backslashes++
			continue
		}
		if char == '"' {
			result.WriteString(strings.Repeat(`\`, backslashes*2+1))
			result.WriteRune(char)
			backslashes = 0
			continue
		}
		result.WriteString(strings.Repeat(`\`, backslashes))
		backslashes = 0
		result.WriteRune(char)
	}
	result.WriteString(strings.Repeat(`\`, backslashes*2))
	result.WriteByte('"')
	return result.String()
}

func runManagedUpdateRunner(ctx context.Context, args []string) (runErr error) {
	if len(args) != 4 {
		return errors.New("invalid managed update helper arguments")
	}
	receiptPath, tag, digest, id := args[0], args[1], args[2], args[3]
	if !managedUpdateStableTag.MatchString(tag) || !validUpdateArtifactDigest(digest) || !managedUpdateRunnerID.MatchString(id) {
		return errors.New("managed update helper arguments are invalid")
	}
	receiptPath, err := filepath.Abs(receiptPath)
	if err != nil {
		return errors.New("managed update receipt path is invalid")
	}
	runnerLock, err := installstate.LockNamed(filepath.Dir(receiptPath), ".agent-update-runner-"+id+".lock", false)
	if errors.Is(err, installstate.ErrLockBusy) {
		return nil
	}
	if err != nil {
		return errors.New("cannot lock managed update helper")
	}
	defer func() { runErr = errors.Join(runErr, cleanupManagedUpdateRunner(id)) }()
	defer runnerLock.Close()
	executable, err := os.Executable()
	if err != nil {
		return errors.New("cannot locate managed update helper executable")
	}
	receipt, err := loadManagedUpdateReceipt(receiptPath, id, tag, digest)
	if err != nil {
		return err
	}
	if err := validateManagedUpdateReservation(filepath.Dir(executable), receiptPath, receipt); err != nil {
		return err
	}
	mainRestartAt := time.Now().UTC()
	progress := newSelfUpdateProgress(io.Discard)
	progress.onStage = func(message string) error {
		switch message {
		case "Stopping the managed agent service":
			if err := reportManagedUpdateProgress(ctx, receiptPath, id, "installing"); err != nil {
				return err
			}
		case "Replacing inventoried program files":
			if err := reportManagedUpdateAuthorization(ctx, receiptPath, id, "installing"); err != nil {
				return err
			}
		case "Starting the updated agent service":
			mainRestartAt = time.Now().UTC()
			if err := reportManagedUpdateProgress(ctx, receiptPath, id, "restarting"); err != nil {
				return err
			}
		}
		return nil
	}
	progress.onStageDone = func(message string, stageErr error) {
		if stageErr == nil && strings.HasPrefix(message, "Downloading and verifying ") {
			if err := reportManagedUpdateProgress(ctx, receiptPath, id, "verifying"); err != nil {
				slog.Warn("could not fully record managed update verification progress; local or dashboard status may be incomplete", "state", "verifying", "error", err)
			}
		}
	}
	updateErr := runManagedSelfUpdate(ctx, filepath.Dir(executable), tag, digest, progress, receiptPath, id)
	runErr = updateErr
	if runErr == nil && receipt.Maintenance != nil {
		runErr = verifyMainHandshakeAndTeardownMaintenance(ctx, receiptPath, id, receipt.Maintenance, mainRestartAt)
	}
	if err := finishManagedUpdateReceipt(receiptPath, id, runErr); err != nil {
		runErr = errors.Join(runErr, err)
	}
	return runErr
}

type localOrWgctrlHandshakeInspector struct {
	runtimeDir string
}

func (i localOrWgctrlHandshakeInspector) InspectPeer(ctx context.Context, iface, peerPublicKey string) (maintenance.PeerHandshake, error) {
	if i.runtimeDir != "" {
		var buf bytes.Buffer
		if err := local.Request(ctx, i.runtimeDir, "status", &buf); err == nil {
			var snap platform.Snapshot
			if json.Unmarshal(buf.Bytes(), &snap) == nil {
				for _, peer := range snap.Peers {
					if peer.PublicKey == peerPublicKey {
						return maintenance.PeerHandshake{
							PublicKey:         peerPublicKey,
							LastHandshakeTime: peer.LastHandshake.UTC(),
							ReceiveBytes:      int64(peer.ReceivedBytes),
						}, nil
					}
				}
			}
		}
	}
	return (maintenance.WgctrlHandshakeInspector{}).InspectPeer(ctx, iface, peerPublicKey)
}

func verifyMainHandshakeAndTeardownMaintenance(ctx context.Context, receiptPath, helperID string, maint *managedUpdateMaintenance, since time.Time) error {
	if maint == nil {
		return nil
	}
	if maint.Mode == "ssh" {
		_ = reportManagedUpdateProgress(ctx, receiptPath, helperID, "awaiting_main_ssh")
		maintStore := maintenance.NewStateStore(filepath.Dir(maint.ConfigPath))
		if loaded, ok, err := maintStore.Load(); err == nil && ok {
			loaded.Phase = maintenance.PhaseAwaitingMainSSH
			_ = maintStore.Save(loaded)
		}
		if err := waitForSSHGate(ctx, maintStore, "", maintenance.SSHChannelMain, 10*time.Minute, 500*time.Millisecond); err != nil {
			// Also check matching job ID if set.
			return errors.New("main_ssh_timeout")
		}
		if maint.RetainOnSuccess {
			return errors.New("maintenance_retained_on_success")
		}
		if maint.ConfigPath == "" {
			return errors.New("maintenance_teardown_failed")
		}
		cfg, err := maintenance.LoadConfig(maint.ConfigPath)
		if err != nil {
			return errors.New("maintenance_teardown_failed")
		}
		if err := maintenance.NewTunnelManager().Stop(ctx, cfg); err != nil {
			return errors.New("maintenance_teardown_failed")
		}
		if loaded, ok, err := maintStore.Load(); err == nil && ok {
			loaded.Phase = maintenance.PhaseCompleted
			_ = maintStore.Save(loaded)
		}
		return nil
	}
	_ = reportManagedUpdateProgress(ctx, receiptPath, helperID, "awaiting_main_handshake")
	if maint.MainInterfaceName == "" || maint.BastionMainPublicKey == "" {
		return errors.New("main_handshake_timeout")
	}
	inspector := localOrWgctrlHandshakeInspector{runtimeDir: local.DefaultDirectory()}
	hs, err := maintenance.WaitForFreshHandshake(ctx, inspector, maint.MainInterfaceName, maint.BastionMainPublicKey, since, false, 45*time.Second, 500*time.Millisecond)
	if err != nil {
		// Retain maintenance tunnel when main-network handshake fails or times out.
		return errors.New("main_handshake_timeout")
	}
	loaded, loadErr := loadManagedUpdateReceipt(receiptPath, helperID, "", "")
	if loadErr != nil || loaded.Maintenance == nil {
		return errors.New("maintenance_receipt_persist_failed")
	}
	hsTime := hs.LastHandshakeTime
	loaded.Maintenance.MainLastHandshake = &hsTime
	encoded, mErr := json.Marshal(loaded)
	if mErr != nil {
		return errors.New("maintenance_receipt_persist_failed")
	}
	if writeErr := writeManagedUpdateReceipt(receiptPath, loaded.Job.ID, append(encoded, '\n')); writeErr != nil {
		return errors.New("maintenance_receipt_persist_failed")
	}
	if maint.RetainOnSuccess {
		return errors.New("maintenance_retained_on_success")
	}
	if maint.ConfigPath == "" {
		return errors.New("maintenance_teardown_failed")
	}
	cfg, err := maintenance.LoadConfig(maint.ConfigPath)
	if err != nil {
		return errors.New("maintenance_teardown_failed")
	}
	if err := maintenance.NewTunnelManager().Stop(ctx, cfg); err != nil {
		return errors.New("maintenance_teardown_failed")
	}
	return nil
}

func validateManagedUpdateReservation(installDir, receiptPath string, receipt managedUpdateReceipt) error {
	if time.Now().After(receipt.Job.ExpiresAt) {
		return errors.New("managed update claim expired before helper start")
	}
	inv, err := installstate.Load(installDir)
	if err != nil {
		return errors.New("managed update installation inventory is unavailable")
	}
	reservation, err := readManagedUpdateReservation(filepath.Join(inv.LockDir, managedUpdateReservationName))
	if err != nil {
		return err
	}
	stateDir, err := filepath.Abs(filepath.Dir(filepath.Dir(receiptPath)))
	if err != nil {
		return errors.New("managed update receipt state directory is invalid")
	}
	if reservation.OwnerID != receipt.ReservationID || reservation.NetworkID != receipt.Job.NetworkID || reservation.NodeID != receipt.Job.NodeID || reservation.JobID != receipt.Job.ID || reservation.StateDir != stateDir || time.Now().After(reservation.ExpiresAt) {
		return errors.New("managed update reservation does not match the helper receipt")
	}
	return nil
}

func runManagedSelfUpdate(ctx context.Context, installDir, tag, digest string, progress *selfUpdateProgress, receiptPath, helperID string) error {
	var output bytes.Buffer
	err := selfUpdateAt(selfUpdateOptions{
		ctx: ctx, out: &output, jsonOutput: true, installDir: installDir,
		currentVersion: Version, targetVersion: tag, expectedDigest: digest,
		goos: runtime.GOOS, goarch: runtime.GOARCH,
		deps: selfUpdateDeps{
			latest: latestStableReleaseTag, fetch: selfupdate.Fetch, fetchVersion: selfupdate.FetchVersion,
			verify: verifyUpdatedBinary, manage: service.Manage, wait: waitForService,
			yes: true, progress: progress,
			managedUpdateAuthorization: &managedUpdateAuthorization{ReceiptPath: receiptPath, HelperID: helperID},
		},
	})
	if err != nil || runtime.GOOS != "windows" {
		return err
	}
	var result selfUpdateResult
	if err := json.Unmarshal(output.Bytes(), &result); err != nil || result.State != "scheduled" || result.ResultFile == "" {
		return errors.New("Windows update helper did not return a valid completion receipt")
	}
	return waitForWindowsManagedUpdate(ctx, installDir, result.ResultFile, tag)
}

func waitForWindowsManagedUpdate(ctx context.Context, installDir, resultPath, targetVersion string) error {
	inv, err := installstate.Load(installDir)
	if err != nil {
		return errors.New("cannot load Windows update inventory")
	}
	canonicalResult, err := installstate.Canonical(resultPath)
	if err != nil || !pathWithin(inv.LockDir, canonicalResult) {
		return errors.New("Windows update result is outside the protected installation lock directory")
	}
	deadline := time.NewTimer(30 * time.Minute)
	defer deadline.Stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		privateErr := installstate.CheckPrivateFile(canonicalResult)
		data, readErr := []byte(nil), privateErr
		if privateErr == nil {
			data, readErr = os.ReadFile(canonicalResult)
		}
		if readErr == nil {
			var result windowsUpdateResult
			if json.Unmarshal(data, &result) != nil {
				return errors.New("Windows update completion receipt is invalid")
			}
			switch result.State {
			case "updated":
				if result.UpdatedVersion != targetVersion {
					return errors.New("Windows update helper committed an unexpected version")
				}
				return nil
			case "failed":
				return errors.New("Windows update helper failed before committing the replacement")
			case "rolled_back":
				return &selfUpdateRolledBackError{cause: errors.New("Windows update helper restored the previous program files")}
			case "pending":
				if !result.HelperReady && result.Message != "" {
					return errors.New("Windows update helper left recovery pending")
				}
			default:
				return errors.New("Windows update helper returned an unknown completion state")
			}
		} else if !errors.Is(readErr, os.ErrNotExist) {
			return errors.New("cannot read Windows update completion receipt")
		} else if verifyUpdatedBinary(ctx, filepath.Join(installDir, "peerimeter-agent.exe"), targetVersion) == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return errors.New("Windows update helper did not finish before the recovery deadline")
		case <-ticker.C:
		}
	}
}

func finishManagedUpdateReceipt(path, id string, runErr error) error {
	receipt, err := loadManagedUpdateReceipt(path, id, "", "")
	if err != nil {
		return err
	}
	receipt.HelperFinished = true
	if runErr != nil {
		receipt.HelperError = "update_failed"
		if runErr.Error() == "main_handshake_timeout" || runErr.Error() == "main_ssh_timeout" || runErr.Error() == "maintenance_teardown_failed" || runErr.Error() == "maintenance_receipt_persist_failed" || runErr.Error() == "maintenance_retained_on_success" {
			receipt.HelperError = runErr.Error()
		}
		var rolledBack *selfUpdateRolledBackError
		if errors.As(runErr, &rolledBack) {
			receipt.HelperError = "rolled_back"
		}
	}
	encoded, err := json.Marshal(receipt)
	if err != nil {
		return errors.New("cannot encode managed update receipt result")
	}
	return writeManagedUpdateReceipt(path, receipt.Job.ID, append(encoded, '\n'))
}

func loadManagedUpdateReceipt(path, id, tag, digest string) (managedUpdateReceipt, error) {
	var receipt managedUpdateReceipt
	if !managedUpdateRunnerID.MatchString(id) {
		return receipt, errors.New("invalid helper identity")
	}
	absolute, err := filepath.Abs(path)
	if err != nil || filepath.Base(filepath.Dir(absolute)) != "managed" {
		return receipt, errors.New("receipt is outside a managed state directory")
	}
	networkID := strings.TrimSuffix(filepath.Base(absolute), ".update-job.json")
	if !config.ValidIdentifier(networkID) || filepath.Base(absolute) != networkID+".update-job.json" {
		return receipt, errors.New("receipt filename does not identify a network")
	}
	if err := installstate.CheckDirectory(filepath.Dir(absolute)); err != nil {
		return receipt, errors.New("managed state directory is unsafe")
	}
	if err := installstate.CheckPrivateFile(absolute); err != nil {
		return receipt, errors.New("managed update receipt is unsafe")
	}
	data, err := os.ReadFile(absolute)
	if err != nil {
		return receipt, err
	}
	if err := json.Unmarshal(data, &receipt); err != nil {
		return managedUpdateReceipt{}, errors.New("managed update receipt does not match helper identity")
	}
	legacyAttempt := receipt.Job.Attempt == 0
	if legacyAttempt {
		receipt.Job.Attempt = 1
	}
	if receipt.Version != 1 || receipt.HelperID != id || (receipt.ReservationID != "" && receipt.ReservationID != id) || !config.ValidIdentifier(receipt.Job.ID) || receipt.Job.Version != 1 || receipt.Job.Attempt <= 0 ||
		receipt.Job.NetworkID != networkID || !config.ValidIdentifier(receipt.Job.NodeID) || !managedUpdateStableTag.MatchString(receipt.Job.ReleaseTag) ||
		receipt.Job.OS != runtime.GOOS || receipt.Job.Arch != runtime.GOARCH || receipt.Job.State != "downloading" || receipt.Job.ExpiresAt.IsZero() ||
		receipt.Job.QueuedAt.IsZero() || receipt.Job.ClaimedAt.IsZero() || receipt.Job.UpdatedAt.IsZero() || !validUpdateArtifactDigest(receipt.Job.ArtifactSHA256) ||
		(receipt.HelperError != "" && !managedUpdateSafeError.MatchString(receipt.HelperError)) || (tag != "" && receipt.Job.ReleaseTag != tag) || (digest != "" && receipt.Job.ArtifactSHA256 != digest) {
		return managedUpdateReceipt{}, errors.New("managed update receipt does not match helper identity")
	}
	if legacyAttempt {
		updated, err := json.Marshal(receipt)
		if err != nil || installstate.WritePrivate(absolute, append(updated, '\n')) != nil {
			return managedUpdateReceipt{}, errors.New("cannot migrate legacy managed update receipt")
		}
	}
	return receipt, nil
}

func cleanupManagedUpdateRunner(id string) error {
	switch runtime.GOOS {
	case "darwin":
		label := "com.peerimeter.agent.update." + id
		plist := "/Library/LaunchDaemons/" + label + ".plist"
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = exec.CommandContext(ctx, "/bin/launchctl", "bootout", "system/"+label).Run()
		return os.Remove(plist)
	case "windows":
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return exec.CommandContext(ctx, "schtasks.exe", "/Delete", "/TN", "PeerimeterAgentUpdate-"+id, "/F").Run()
	default:
		return nil
	}
}
