package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/helperprocess"
	"github.com/peerimeter/peerimeter-agent/internal/installstate"
	"github.com/peerimeter/peerimeter-agent/internal/selfupdate"
	"github.com/peerimeter/peerimeter-agent/internal/service"
)

const updateManifestName = ".update.json"
const updateResultSuffix = ".result.json"

var errWindowsHelperReplacementFailed = errors.New("Windows update helper could not replace installed files")
var errWindowsHelperRecoveryPending = errors.New("Windows update recovery is pending; run update recovery")

type windowsUpdateResult struct {
	State             string                `json:"state"`
	HelperReady       bool                  `json:"helper_ready,omitempty"`
	UpdatedVersion    string                `json:"updated_version,omitempty"`
	Message           string                `json:"message,omitempty"`
	StoppedProfile    *installstate.Profile `json:"stopped_profile,omitempty"`
	StoppedProfileSet bool                  `json:"stopped_profile_set,omitempty"`
}

type helperManifest struct {
	Version       string                      `json:"version"`
	InstallID     string                      `json:"installation_id"`
	Hashes        map[string]string           `json:"hashes"`
	Snapshot      updateInventorySnapshot     `json:"inventory_snapshot"`
	ManagedUpdate *managedUpdateAuthorization `json:"managed_update,omitempty"`
}

type managedUpdateAuthorization struct {
	ReceiptPath string `json:"receipt_path"`
	HelperID    string `json:"helper_id"`
}

type windowsUpdateScheduleOptions struct {
	inventory                  installstate.Inventory
	files                      map[string][]byte
	tag                        string
	profile                    *installstate.Profile
	out                        io.Writer
	jsonOutput                 bool
	managedUpdateAuthorization *managedUpdateAuthorization
}

func scheduleWindowsUpdate(options windowsUpdateScheduleOptions) error {
	inv, files, tag, profile, out, jsonOutput := options.inventory, options.files, options.tag, options.profile, options.out, options.jsonOutput
	dir, err := installstate.CreatePrivateTempDir(inv.LockDir, ".peerimeter-update-")
	if err != nil {
		return restartManagedServiceAfterFailure(profile, fmt.Errorf("create update staging directory under recorded lock directory: %w", err))
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	hashes := make(map[string]string, len(files))
	for name, data := range files {
		sum := sha256.Sum256(data)
		hashes[name] = hex.EncodeToString(sum[:])
		mode := os.FileMode(0600)
		if name == "peerimeter-agent.exe" {
			mode = 0700
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, mode); err != nil {
			cleanup()
			return restartManagedServiceAfterFailure(profile, err)
		}
	}
	manifest, err := json.Marshal(helperManifest{Version: tag, InstallID: inv.ID, Hashes: hashes, Snapshot: snapshotUpdateInventory(inv), ManagedUpdate: options.managedUpdateAuthorization})
	if err != nil {
		cleanup()
		return restartManagedServiceAfterFailure(profile, err)
	}
	if err := installstate.WritePrivate(filepath.Join(dir, updateManifestName), append(manifest, '\n')); err != nil {
		cleanup()
		return restartManagedServiceAfterFailure(profile, err)
	}
	resultPath := dir + updateResultSuffix
	pending, _ := json.Marshal(windowsUpdateResult{State: "pending", StoppedProfile: profile, StoppedProfileSet: true})
	if err := installstate.WritePrivate(resultPath, append(pending, '\n')); err != nil {
		cleanup()
		return restartManagedServiceAfterFailure(profile, fmt.Errorf("create Windows update result file: %w", err))
	}
	helper := filepath.Join(dir, "peerimeter-agent.exe")
	cmd := exec.Command(helper, "__update-helper", inv.InstallDir, dir)
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	cmd.Dir = inv.LockDir
	cmd.SysProcAttr = updateHelperProcessAttributes()
	if err := cmd.Start(); err != nil {
		cleanup()
		return restartManagedServiceAfterFailure(profile, fmt.Errorf("start Windows update helper: %w", err))
	}
	if !helperprocess.WaitUntilReady(cmd, resultPath) {
		return restartManagedServiceAfterFailure(profile, windowsUpdateHelperStartupError(resultPath))
	}
	_ = cmd.Process.Release()
	return writeSelfUpdateResult(out, jsonOutput, selfUpdateResult{State: "scheduled", PreviousVersion: Version, UpdatedVersion: tag, ResultFile: resultPath}, false)
}

func windowsUpdateHelperStartupError(resultPath string) error {
	message := "inspect " + resultPath
	data, err := os.ReadFile(resultPath)
	if err == nil {
		var result windowsUpdateResult
		if json.Unmarshal(data, &result) == nil && result.Message != "" {
			message = result.Message + "; inspect " + resultPath
		}
	}
	return fmt.Errorf("Windows update helper could not initialize: %s", message)
}

func scheduleWindowsRecovery(inv installstate.Inventory) error {
	dir, err := installstate.CreatePrivateTempDir(inv.LockDir, ".peerimeter-recovery-")
	if err != nil {
		return fmt.Errorf("create protected Windows recovery helper directory: %w", err)
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	executable, err := os.Executable()
	if err != nil {
		cleanup()
		return err
	}
	source, err := os.Open(executable)
	if err != nil {
		cleanup()
		return err
	}
	helperPath := filepath.Join(dir, "peerimeter-agent.exe")
	help, err := os.OpenFile(helperPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0700)
	if err != nil {
		_ = source.Close()
		cleanup()
		return err
	}
	_, copyErr := io.Copy(help, source)
	closeSourceErr := source.Close()
	syncErr := help.Sync()
	closeHelperErr := help.Close()
	if err := errors.Join(copyErr, closeSourceErr, syncErr, closeHelperErr); err != nil {
		cleanup()
		return err
	}
	if err := installstate.CheckFile(helperPath); err != nil {
		cleanup()
		return fmt.Errorf("verify protected Windows recovery helper: %w", err)
	}
	cmd := exec.Command(helperPath, "__recover-helper", inv.InstallDir, dir)
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	if err := cmd.Start(); err != nil {
		cleanup()
		return fmt.Errorf("start Windows recovery helper: %w", err)
	}
	_ = cmd.Process.Release()
	return nil
}

func runWindowsRecoveryHelper(ctx context.Context, args []string) error {
	if len(args) != 2 {
		return errors.New("invalid recovery helper arguments")
	}
	installDir, err := installstate.Canonical(args[0])
	if err != nil {
		return err
	}
	helperDir, err := installstate.Canonical(args[1])
	if err != nil {
		return err
	}
	inv, err := installstate.Load(installDir)
	if err != nil {
		return err
	}
	updateLock, err := acquireWindowsUpdateLock(ctx, inv, 45*time.Second)
	if err != nil {
		return err
	}
	defer updateLock.Close()
	inv, err = installstate.Load(installDir)
	if err != nil {
		return err
	}
	if !pathWithin(inv.LockDir, helperDir) || installstate.CheckDirectory(helperDir) != nil {
		return errors.New("recovery helper is outside the protected installation lock directory")
	}
	defer func() { _ = scheduleWindowsCleanup(helperDir) }()
	journalPath := filepath.Join(inv.LockDir, selfupdate.JournalFilename)
	if _, err := os.Lstat(journalPath); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	} else if err := installstate.CheckPrivateFile(journalPath); err != nil {
		return err
	}
	profile, err := findAndCheckActiveProfiles(inv.Profiles, func(_ string, _ error) error {
		return errors.New("stop active agent profiles before update recovery")
	})
	if errors.Is(err, errMultipleServiceProfiles) {
		return errors.New("multiple service profiles prevent safe update recovery")
	}
	if err != nil {
		return err
	}
	if profile != nil {
		if err := service.Manage("stop", profileServiceConfig(*profile)); err != nil {
			return fmt.Errorf("stop service before update recovery: %w", err)
		}
	}
	lock, err := installstate.Lock(installDir)
	if err != nil {
		return err
	}
	profileCheckFailed, recoveryErr := retryWindowsRecoveryLocked(ctx, installDir)
	if profileCheckFailed {
		return restartServiceAfterRecoveryAbort(recoveryAbortOptions{ctx: ctx, profile: profile, lock: lock, cause: recoveryErr, start: startManagedService, wait: waitForService})
	}
	if err := errors.Join(recoveryErr, lock.Close()); err != nil {
		return err
	}
	if profile != nil {
		if err := startManagedService(*profile); err != nil {
			return err
		}
		if err := waitForService(ctx, profile.RuntimeDir); err != nil {
			return err
		}
	}
	return nil
}

func retryWindowsRecoveryLocked(ctx context.Context, installDir string) (bool, error) {
	var recoveryErr error
	transactionDeadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(transactionDeadline) {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		current, err := installstate.Load(installDir)
		if err != nil {
			return false, err
		}
		if err := ensureNoActiveUpdateProfiles(current); err != nil {
			return true, err
		}
		recoveryErr = selfupdate.RecoverLocked(current)
		if recoveryErr == nil {
			return false, nil
		}
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
	return false, recoveryErr
}

type recoveryAbortOptions struct {
	ctx     context.Context
	profile *installstate.Profile
	lock    io.Closer
	cause   error
	start   func(installstate.Profile) error
	wait    func(context.Context, string) error
}

func restartServiceAfterRecoveryAbort(options recoveryAbortOptions) error {
	ctx, profile, lock, cause, start, wait := options.ctx, options.profile, options.lock, options.cause, options.start, options.wait
	closeErr := lock.Close()
	if profile == nil {
		return errors.Join(cause, closeErr)
	}
	restartErr := start(*profile)
	if restartErr == nil {
		restartErr = wait(ctx, profile.RuntimeDir)
	}
	return errors.Join(cause, closeErr, restartErr)
}

func runWindowsUpdateHelper(ctx context.Context, args []string) (resultErr error) {
	if len(args) != 2 {
		return errors.New("invalid update helper arguments")
	}
	installDir, err := installstate.Canonical(args[0])
	if err != nil {
		return err
	}
	transactionDir, err := installstate.Canonical(args[1])
	if err != nil {
		return err
	}
	resultPath := transactionDir + updateResultSuffix
	updatedVersion := ""
	var profile *installstate.Profile
	defer func() {
		message := ""
		if resultErr != nil {
			message = resultErr.Error()
		}
		data, marshalErr := json.Marshal(windowsUpdateResult{State: windowsUpdateResultState(resultErr), UpdatedVersion: updatedVersion, Message: message, StoppedProfile: profile, StoppedProfileSet: true})
		if marshalErr == nil {
			resultErr = errors.Join(resultErr, installstate.WritePrivate(resultPath, append(data, '\n')))
		}
	}()
	startupResult, err := readWindowsUpdateResult(resultPath)
	if err != nil {
		return err
	}
	inv, err := installstate.Load(installDir)
	if err != nil {
		return err
	}
	profile = stoppedProfileForHelper(startupResult, inv)
	serviceRestartAttempted := false
	defer func() {
		if !serviceRestartAttempted && profile != nil {
			resultErr = errors.Join(resultErr, startManagedService(*profile))
		}
	}()
	// Acknowledge process startup before waiting for the parent to release its
	// update lock. The parent releases that lock after it receives this signal.
	ready, err := json.Marshal(windowsUpdateResult{State: "pending", HelperReady: true, StoppedProfile: profile, StoppedProfileSet: true})
	if err != nil {
		return err
	}
	if err := installstate.WritePrivate(resultPath, append(ready, '\n')); err != nil {
		return fmt.Errorf("confirm Windows update helper startup: %w", err)
	}
	// The parent already stopped the service before scheduling this helper.
	// A bounded handoff lets the helper report failure and restart the service.
	updateLock, err := acquireWindowsUpdateLock(ctx, inv, 45*time.Second)
	if err != nil {
		return err
	}
	defer updateLock.Close()
	if !pathWithin(inv.LockDir, transactionDir) {
		return errors.New("update transaction is outside the recorded lock directory")
	}
	if err := installstate.CheckDirectory(transactionDir); err != nil {
		return err
	}
	defer func() { _ = scheduleWindowsCleanup(transactionDir) }()
	updatedVersion, updatedProfile, serviceRestartAttempted, err := applyWindowsHelperUpdate(ctx, installDir, transactionDir, inv, profile)
	profile = updatedProfile
	return err
}

func applyWindowsHelperUpdate(ctx context.Context, installDir, transactionDir string, inv installstate.Inventory, profile *installstate.Profile) (string, *installstate.Profile, bool, error) {
	manifest, files, manifestProfile, err := loadAndVerifyHelperManifest(transactionDir, inv)
	if err != nil {
		return "", profile, false, err
	}
	updatedVersion := manifest.Version
	if manifestProfile != nil {
		profile = manifestProfile
	}
	beforeApply := func() error {
		if manifest.ManagedUpdate == nil {
			return nil
		}
		receipt, err := loadManagedUpdateReceipt(manifest.ManagedUpdate.ReceiptPath, manifest.ManagedUpdate.HelperID, manifest.Version, "")
		if err != nil {
			return err
		}
		if err := validateManagedUpdateReservation(installDir, manifest.ManagedUpdate.ReceiptPath, receipt); err != nil {
			return err
		}
		return reportManagedUpdateAuthorization(ctx, manifest.ManagedUpdate.ReceiptPath, manifest.ManagedUpdate.HelperID, "installing")
	}
	_, rollback, commit, lock, err := applyHelperUpdateWithRetry(ctx, installDir, manifest, files, beforeApply)
	serviceRestartAttempted := false
	if err != nil {
		err, serviceRestartAttempted = restartAfterWindowsReplacementFailure(err, profile, startManagedService)
		return updatedVersion, profile, serviceRestartAttempted, err
	}
	if err := lock.Close(); err != nil {
		serviceRestartAttempted = profile != nil
		return updatedVersion, profile, serviceRestartAttempted, helperRollback(installDir, rollback, profileValue(profile), err)
	}
	if profile != nil {
		serviceRestartAttempted = true
		profileValue := *profile
		serviceConfig := profileServiceConfig(profileValue)
		err := startAndWaitForUpdatedService(
			func() error { return startManagedService(profileValue) },
			func() error { return waitForService(ctx, profileValue.RuntimeDir) },
			func() error { return service.Manage("stop", serviceConfig) },
			"start updated Windows service",
			"updated Windows service did not become ready",
		)
		if err != nil {
			if rollbackMustWaitForRecovery(err) {
				return updatedVersion, profile, serviceRestartAttempted, windowsHelperRecoveryPending(err)
			}
			return updatedVersion, profile, serviceRestartAttempted, helperRollback(installDir, rollback, profileValue, err)
		}
	} else if err := verifyUpdatedBinary(ctx, filepath.Join(installDir, "peerimeter-agent.exe"), manifest.Version); err != nil {
		return updatedVersion, profile, serviceRestartAttempted, helperRollback(installDir, rollback, installstate.Profile{}, err)
	}
	if err := commit(); err != nil {
		return updatedVersion, profile, serviceRestartAttempted, err
	}
	return updatedVersion, profile, serviceRestartAttempted, nil
}

func applyHelperUpdateWithRetry(ctx context.Context, installDir string, manifest helperManifest, files map[string][]byte, beforeApply func() error) (map[string]string, func() error, func() error, io.Closer, error) {
	lock, err := installstate.Lock(installDir)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	fail := func(cause error) (map[string]string, func() error, func() error, io.Closer, error) {
		_ = lock.Close()
		return nil, nil, nil, nil, cause
	}
	inv, err := installstate.Load(installDir)
	if err != nil {
		return fail(err)
	}
	if inv.Removing {
		return fail(errors.New("installation is being removed"))
	}
	if err := ensureNoActiveUpdateProfiles(inv); err != nil {
		return fail(fmt.Errorf("stop active agent profiles before update recovery: %w", err))
	}
	if err := selfupdate.RecoverLocked(inv); err != nil {
		return fail(windowsHelperRecoveryPending(err))
	}
	inv, err = installstate.Load(installDir)
	if err != nil {
		return fail(err)
	}
	if !manifest.Snapshot.matches(inv) {
		return fail(errors.New("installation profiles or files changed while the release was being fetched; retry self-update"))
	}
	var newHashes map[string]string
	var rollback func() error
	var commit func() error
	var lastErr error
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		if beforeApply != nil {
			if err := beforeApply(); err != nil {
				return fail(err)
			}
		}
		newHashes, rollback, commit, lastErr = selfupdate.Apply(inv, files)
		if lastErr == nil {
			if err := installstate.UpdateProgramHashesLocked(inv, newHashes); err != nil {
				restoreErr := rollback()
				if restoreErr != nil {
					cause := errors.Join(fmt.Errorf("record updated program hashes: %w", err), restoreErr)
					return fail(windowsHelperRecoveryPending(cause))
				}
				cause := classifyUpdateRollback(fmt.Errorf("record updated program hashes: %w", err), nil)
				return fail(errors.Join(errWindowsHelperReplacementFailed, cause))
			}
			return newHashes, rollback, commit, lock, nil
		}
		if recoverErr := ensureNoActiveUpdateProfiles(inv); recoverErr != nil {
			cause := errors.Join(lastErr, fmt.Errorf("stop active agent profiles before update recovery: %w", recoverErr))
			return fail(windowsHelperRecoveryPending(cause))
		}
		if recoverErr := selfupdate.RecoverLocked(inv); recoverErr != nil {
			return fail(windowsHelperRecoveryPending(errors.Join(lastErr, recoverErr)))
		}
		if verifyErr := verifyInstalledFiles(inv); verifyErr != nil {
			return fail(windowsHelperRecoveryPending(errors.Join(lastErr, verifyErr)))
		}
		time.Sleep(500 * time.Millisecond)
	}
	if lastErr != nil {
		_ = lock.Close()
		return nil, nil, nil, nil, fmt.Errorf("%w: %w", errWindowsHelperReplacementFailed, lastErr)
	}
	return fail(errors.New("Windows update helper update retry deadline elapsed"))
}

func windowsHelperRecoveryPending(cause error) error {
	return fmt.Errorf("%w: %w", errWindowsHelperRecoveryPending, cause)
}

func windowsUpdateResultState(err error) string {
	var rolledBack *selfUpdateRolledBackError
	var transactionRolledBack *selfupdate.RollbackCompleteError
	switch {
	case err == nil:
		return "updated"
	case errors.Is(err, errWindowsHelperRecoveryPending):
		return "pending"
	case errors.As(err, &rolledBack), errors.As(err, &transactionRolledBack):
		return "rolled_back"
	default:
		return "failed"
	}
}

func readWindowsUpdateResult(path string) (windowsUpdateResult, error) {
	if err := installstate.CheckPrivateFile(path); err != nil {
		return windowsUpdateResult{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return windowsUpdateResult{}, err
	}
	var result windowsUpdateResult
	if json.Unmarshal(data, &result) != nil || result.State != "pending" || result.HelperReady {
		return windowsUpdateResult{}, errors.New("Windows update helper startup result is invalid")
	}
	if result.StoppedProfile != nil && (!result.StoppedProfile.Service || result.StoppedProfile.ConfigDir == "" || result.StoppedProfile.StateDir == "" || result.StoppedProfile.RuntimeDir == "") {
		return windowsUpdateResult{}, errors.New("Windows update helper stopped-service context is invalid")
	}
	return result, nil
}

func stoppedProfileForHelper(result windowsUpdateResult, inv installstate.Inventory) *installstate.Profile {
	if result.StoppedProfileSet {
		return result.StoppedProfile
	}
	profile, _ := serviceProfileForHelper(inv.Profiles, nil, false)
	return profile
}

func restartAfterWindowsReplacementFailure(err error, profile *installstate.Profile, start func(installstate.Profile) error) (error, bool) {
	if errors.Is(err, errWindowsHelperRecoveryPending) {
		return err, true
	}
	if !errors.Is(err, errWindowsHelperReplacementFailed) || profile == nil {
		return err, false
	}
	return errors.Join(err, start(*profile)), true
}

func loadAndVerifyHelperManifest(transactionDir string, inv installstate.Inventory) (helperManifest, map[string][]byte, *installstate.Profile, error) {
	manifestPath := filepath.Join(transactionDir, updateManifestName)
	if _, err := os.Lstat(manifestPath); err != nil {
		return helperManifest{}, nil, nil, err
	}
	if err := installstate.CheckPrivateFile(manifestPath); err != nil {
		return helperManifest{}, nil, nil, err
	}
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		return helperManifest{}, nil, nil, err
	}
	var manifest helperManifest
	if json.Unmarshal(data, &manifest) != nil {
		return helperManifest{}, nil, nil, errors.New("update helper manifest is invalid")
	}
	if manifest.InstallID != inv.ID || manifest.Snapshot.ID != inv.ID || manifest.Snapshot.InstallDir != inv.InstallDir || manifest.Snapshot.LockDir != inv.LockDir {
		return helperManifest{}, nil, nil, errors.New("update helper manifest is invalid")
	}
	// Prefer the service profile recorded before staging if another profile was registered meanwhile.
	profile, multipleServiceProfiles := serviceProfileForHelper(inv.Profiles, manifest.Snapshot.Profiles, true)
	if !manifest.Snapshot.matches(inv) {
		return helperManifest{}, nil, nil, errors.New("update helper manifest is invalid")
	}
	if multipleServiceProfiles {
		return helperManifest{}, nil, nil, errors.New("multiple service profiles are unsupported")
	}
	if _, ok := parseReleaseVersion(manifest.Version); !ok {
		return helperManifest{}, nil, nil, errors.New("update helper version is invalid")
	}
	if manifest.Version != Version {
		return helperManifest{}, nil, nil, errors.New("update helper executable does not match the staged release version")
	}
	if inv.Removing {
		return helperManifest{}, nil, nil, errors.New("installation is being removed")
	}
	files := make(map[string][]byte, len(manifest.Hashes))
	for name, want := range manifest.Hashes {
		if !inv.HasFile(name) {
			return helperManifest{}, nil, nil, errors.New("update helper manifest contains an unowned file")
		}
		path := filepath.Join(transactionDir, name)
		if err := installstate.CheckFile(path); err != nil {
			return helperManifest{}, nil, nil, err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return helperManifest{}, nil, nil, err
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != want {
			return helperManifest{}, nil, nil, errors.New("staged update file failed its checksum check")
		}
		files[name] = data
	}
	if len(files) != len(inv.Files) {
		return helperManifest{}, nil, nil, errors.New("update helper package is incomplete")
	}
	for _, owned := range inv.Files {
		if owned.Name != "wireguard.dll" && owned.Name != "wintun.dll" {
			continue
		}
		installed, err := os.ReadFile(installstate.ResourcePath(inv, owned))
		if err != nil {
			return helperManifest{}, nil, nil, err
		}
		if !bytes.Equal(installed, files[owned.Name]) {
			return helperManifest{}, nil, nil, fmt.Errorf("staged update attempted to replace the pinned %s", owned.Name)
		}
	}
	return manifest, files, profile, nil
}

func serviceProfileForHelper(current, beforeUpdate []installstate.Profile, preferSnapshot bool) (*installstate.Profile, bool) {
	profile := func(profiles []installstate.Profile) *installstate.Profile {
		for i := range profiles {
			if profiles[i].Service {
				selected := profiles[i]
				return &selected
			}
		}
		return nil
	}
	selected := profile(current)
	if preferSnapshot {
		selected = profile(beforeUpdate)
	}
	serviceCount := 0
	for _, p := range current {
		if p.Service {
			serviceCount++
		}
	}
	return selected, serviceCount > 1
}

func profileValue(profile *installstate.Profile) installstate.Profile {
	if profile == nil {
		return installstate.Profile{}
	}
	return *profile
}

func helperRollback(dir string, rollback func() error, profile installstate.Profile, cause error) error {
	err := restoreUpdateFiles(nil, dir, rollback)
	if profile.Service {
		err = errors.Join(err, startManagedService(profile), waitForService(context.Background(), profile.RuntimeDir))
	}
	if err != nil {
		return errors.Join(cause, err)
	}
	return &selfUpdateRolledBackError{cause: cause}
}

func acquireWindowsUpdateLock(ctx context.Context, inv installstate.Inventory, timeout time.Duration) (io.Closer, error) {
	var deadline <-chan time.Time
	if timeout > 0 {
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		deadline = timer.C
	}
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		lock, err := selfupdate.LockUpdate(inv)
		if err == nil {
			return lock, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-deadline:
			return nil, fmt.Errorf("wait for update ownership lock: %w", err)
		case <-ticker.C:
		}
	}
}

func pathWithin(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func scheduleWindowsCleanup(dir string) error {
	quoted := strings.ReplaceAll(dir, "'", "''")
	script := "Start-Sleep -Seconds 2; Remove-Item -LiteralPath '" + quoted + "' -Recurse -Force"
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script)
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	return cmd.Start()
}
