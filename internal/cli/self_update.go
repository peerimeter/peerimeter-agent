package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
	"github.com/peerimeter/peerimeter-agent/internal/installstate"
	"github.com/peerimeter/peerimeter-agent/internal/local"
	"github.com/peerimeter/peerimeter-agent/internal/selfupdate"
	"github.com/peerimeter/peerimeter-agent/internal/service"
	"github.com/peerimeter/peerimeter-agent/internal/serviceapi"
	"github.com/spf13/cobra"
)

func newSelfUpdateCommand(app *application) *cobra.Command {
	var yes bool
	var targetVersion, expectedDigest string
	cmd := &cobra.Command{
		Use:   "self-update",
		Short: "Update this installed agent to a stable release",
		Long:  "Updates to the latest stable release by default, or to the exact stable release selected with --version. The SHA256SUMS entry and artifact digest are verified before replacing only inventoried program files.",
		Args:  noArguments,
		RunE: app.handle(func(cmd *cobra.Command) error {
			return selfUpdate(selfUpdateCommandOptions{ctx: cmd.Context(), out: app.out, promptOut: app.promptOut, in: app.in, jsonOutput: app.jsonOutput, yes: yes, targetVersion: targetVersion, expectedDigest: expectedDigest, colorMode: app.color})
		}),
	}
	cmd.Flags().BoolVar(&yes, "yes", false, "Update without asking for confirmation")
	cmd.Flags().StringVar(&targetVersion, "version", "", "Update to this exact stable release tag (for example v1.2.3)")
	cmd.Flags().StringVar(&expectedDigest, "sha256", "", "Require this pinned SHA-256 artifact digest (used by managed update jobs)")
	return cmd
}

type selfUpdateResult struct {
	State           string   `json:"state"`
	PreviousVersion string   `json:"previous_version,omitempty"`
	UpdatedVersion  string   `json:"updated_version,omitempty"`
	Files           []string `json:"files,omitempty"`
	ResultFile      string   `json:"result_file,omitempty"`
	Message         string   `json:"message,omitempty"`
}

type appliedUpdate struct {
	hashes   map[string]string
	rollback func() error
	commit   func() error
}

type serviceStartupFailure struct {
	err             error
	rollbackPending bool
}

func (failure *serviceStartupFailure) Error() string { return failure.err.Error() }
func (failure *serviceStartupFailure) Unwrap() error { return failure.err }

type selfUpdateRolledBackError struct {
	cause error
}

func (failure *selfUpdateRolledBackError) Error() string {
	return fmt.Sprintf("%v; previous program files were restored", failure.cause)
}

func (failure *selfUpdateRolledBackError) Unwrap() error { return failure.cause }

func startAndWaitForUpdatedService(start, wait, stop func() error, startMessage, readyMessage string) error {
	if err := start(); err != nil {
		cause := fmt.Errorf("%s: %w", startMessage, err)
		if stopErr := stop(); stopErr != nil {
			return &serviceStartupFailure{err: errors.Join(cause, fmt.Errorf("could not stop partially started service; rollback is pending a later update recovery: %w", stopErr)), rollbackPending: true}
		}
		return cause
	}
	if err := wait(); err != nil {
		cause := fmt.Errorf("%s: %w", readyMessage, err)
		if stopErr := stop(); stopErr != nil {
			return &serviceStartupFailure{err: errors.Join(cause, fmt.Errorf("could not stop updated service; rollback is pending a later update recovery: %w", stopErr)), rollbackPending: true}
		}
		return cause
	}
	return nil
}

func rollbackMustWaitForRecovery(err error) bool {
	var failure *serviceStartupFailure
	return errors.As(err, &failure) && failure.rollbackPending
}

func classifyUpdateRollback(cause, restoreErr error) error {
	if restoreErr != nil {
		return errors.Join(cause, restoreErr)
	}
	return &selfUpdateRolledBackError{cause: cause}
}

func restoreUpdateFiles(progress *selfUpdateProgress, dir string, rollback func() error) error {
	lock, err := runSelfUpdateStep(progress, "Locking installation to roll back", func() (io.Closer, error) {
		return installstate.Lock(dir)
	})
	if err != nil {
		return fmt.Errorf("automatic rollback was incomplete: %w", err)
	}
	inv, err := runSelfUpdateStep(progress, "Checking installation before rollback", func() (installstate.Inventory, error) {
		return installstate.Load(dir)
	})
	if err == nil {
		err = ensureNoActiveUpdateProfiles(inv)
	}
	if err != nil {
		_ = lock.Close()
		return fmt.Errorf("automatic rollback is pending because an agent profile may still be running: %w", err)
	}
	err = runSelfUpdateAction(progress, "Restoring previous program files and inventory", func() error {
		return errors.Join(rollback(), lock.Close())
	})
	if err != nil {
		return fmt.Errorf("automatic rollback was incomplete: %w", err)
	}
	return nil
}

type selfUpdateCommandOptions struct {
	ctx            context.Context
	out            io.Writer
	promptOut      io.Writer
	in             io.Reader
	jsonOutput     bool
	yes            bool
	installDir     string
	targetVersion  string
	expectedDigest string
	colorMode      string
}

func selfUpdate(options selfUpdateCommandOptions) error {
	ctx, out, promptOut, in, jsonOutput, yes, targetVersion, expectedDigest, colorMode := options.ctx, options.out, options.promptOut, options.in, options.jsonOutput, options.yes, options.targetVersion, options.expectedDigest, options.colorMode
	dir := options.installDir
	if dir == "" {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		dir = filepath.Dir(exe)
	}
	installDir, err := installstate.Canonical(dir)
	if err != nil {
		return err
	}
	return selfUpdateAt(selfUpdateOptions{ctx: ctx, out: out, jsonOutput: jsonOutput, installDir: installDir, currentVersion: Version, targetVersion: targetVersion, expectedDigest: expectedDigest, goos: runtime.GOOS, goarch: runtime.GOARCH, deps: selfUpdateDeps{
		latest: latestStableReleaseTag,
		fetch:  selfupdate.Fetch, fetchVersion: selfupdate.FetchVersion, verify: verifyUpdatedBinary, manage: service.Manage, wait: waitForService,
		yes: yes, progress: newSelfUpdateProgress(promptOut, colorMode), resultColor: shouldColor(out, colorMode),
		confirm: func(current, latest string) (bool, error) {
			return confirmSelfUpdate(in, promptOut, current, latest, colorMode)
		},
	}})
}

func latestStableReleaseTag(ctx context.Context) (string, error) {
	release, err := latestReleaseAt(ctx, latestReleaseURL, http.DefaultClient)
	if err != nil {
		return "", fmt.Errorf("check latest release before self-update: %w", err)
	}
	return release.TagName, nil
}

func confirmSelfUpdate(in io.Reader, promptOut io.Writer, current, latest string, colorMode ...string) (bool, error) {
	return confirmInteractive(in, promptOut, fmt.Sprintf("Update Peerimeter Agent from %s to %s?", current, latest), colorMode...)
}

type updateFetcher func(context.Context, *http.Client, string, string) (string, map[string][]byte, error)
type versionedUpdateFetcher func(context.Context, *http.Client, string, string, string, string) (string, map[string][]byte, error)
type updateReleaseChecker func(context.Context) (string, error)
type updateBinaryVerifier func(context.Context, string, string) error
type updateServiceManager func(string, service.Config) error
type updateServiceWaiter func(context.Context, string) error

type selfUpdateDeps struct {
	latest                     updateReleaseChecker
	fetch                      updateFetcher
	fetchVersion               versionedUpdateFetcher
	verify                     updateBinaryVerifier
	manage                     updateServiceManager
	wait                       updateServiceWaiter
	yes                        bool
	resultColor                bool
	confirm                    func(string, string) (bool, error)
	progress                   *selfUpdateProgress
	allowUnknownCurrent        bool
	managedUpdateAuthorization *managedUpdateAuthorization
}

// selfUpdateAt keeps release retrieval and binary execution injectable so the
// complete inventory-to-replacement flow can be exercised without network or
// service side effects.
type selfUpdateOptions struct {
	ctx            context.Context
	out            io.Writer
	jsonOutput     bool
	installDir     string
	currentVersion string
	targetVersion  string
	expectedDigest string
	goos           string
	goarch         string
	deps           selfUpdateDeps
}

func selfUpdateAt(options selfUpdateOptions) error {
	if options.expectedDigest != "" && options.targetVersion == "" {
		return errors.New("--sha256 requires --version")
	}
	ctx, out, jsonOutput, installDir, currentVersion, goos, goarch, deps := options.ctx, options.out, options.jsonOutput, options.installDir, options.currentVersion, options.goos, options.goarch, options.deps
	defer deps.progress.stop()
	color := deps.resultColor
	inv, err := runSelfUpdateStep(deps.progress, "Validating installation inventory", func() (installstate.Inventory, error) {
		return installstate.Load(installDir)
	})
	if err != nil {
		return fmt.Errorf("self-update requires a valid installation inventory: %w", err)
	}
	if inv.Removing {
		return errors.New("this installation is being removed")
	}
	updateLock, err := runSelfUpdateStep(deps.progress, "Checking update and uninstall locks", func() (io.Closer, error) {
		return selfupdate.LockUpdate(inv)
	})
	if err != nil {
		return fmt.Errorf("another update or uninstall is already using this installation: %w", err)
	}
	defer updateLock.Close()
	recovered, err := runSelfUpdateStep(deps.progress, "Checking for interrupted update recovery", func() (bool, error) {
		return recoverInterruptedUpdate(installDir, inv, goos)
	})
	if err != nil {
		return err
	}
	if recovered {
		state := "recovered"
		if goos == "windows" {
			state = "recovery_scheduled"
		}
		return writeSelfUpdateResult(out, jsonOutput, selfUpdateResult{State: state, PreviousVersion: Version}, color)
	}
	inv, err = runSelfUpdateStep(deps.progress, "Reloading installation inventory", func() (installstate.Inventory, error) {
		return installstate.Load(installDir)
	})
	if err != nil {
		return err
	}
	if err := runSelfUpdateAction(deps.progress, "Verifying installed program files", func() error {
		return verifyInstalledFiles(inv)
	}); err != nil {
		return err
	}
	if options.targetVersion != "" {
		deps.latest = func(context.Context) (string, error) { return options.targetVersion, nil }
		deps.allowUnknownCurrent = true
		target, targetValid := parseReleaseVersion(options.targetVersion)
		current, currentValid := parseReleaseVersion(currentVersion)
		if !targetValid {
			return fmt.Errorf("requested release %q is invalid", options.targetVersion)
		}
		if currentValid && compareVersion(target, current) < 0 {
			return fmt.Errorf("requested release %s is older than installed version %s", options.targetVersion, currentVersion)
		}
	}
	latestTag, done, err := checkReleaseAndConfirmUpdate(ctx, out, jsonOutput, currentVersion, deps)
	if err != nil || done {
		return err
	}
	updateSnapshot := inv
	updateSnapshot.Files = slices.Clone(inv.Files)
	updateSnapshot.Profiles = slices.Clone(inv.Profiles)
	type fetchedRelease struct {
		tag   string
		files map[string][]byte
	}
	fetched, err := runSelfUpdateStep(deps.progress, fmt.Sprintf("Downloading and verifying %s for %s/%s", latestTag, goos, goarch), func() (fetchedRelease, error) {
		var tag string
		var files map[string][]byte
		var err error
		if options.targetVersion != "" {
			tag, files, err = deps.fetchVersion(ctx, nil, goos, goarch, options.targetVersion, options.expectedDigest)
		} else {
			tag, files, err = deps.fetch(ctx, nil, goos, goarch)
		}
		return fetchedRelease{tag: tag, files: files}, err
	})
	if err != nil {
		return err
	}
	tag, files := fetched.tag, fetched.files
	if tag != latestTag {
		return fmt.Errorf("latest release changed from %s to %s while preparing the update; run self-update again", latestTag, tag)
	}
	if err := prepareReleaseFiles(inv, files, goos); err != nil {
		return err
	}
	restartAfterFailure := func(profile *installstate.Profile, cause error) error {
		return restartServiceAfterFailure(profile, cause, deps.manage, deps.wait)
	}
	managedService, err := stopServiceForSelfUpdate(ctx, inv, deps)
	if err != nil {
		return restartAfterFailure(managedService, err)
	}
	if goos == "windows" {
		scheduleErr := runSelfUpdateAction(deps.progress, "Scheduling Windows file replacement", func() error {
			return scheduleWindowsUpdate(windowsUpdateScheduleOptions{inventory: inv, files: files, tag: tag, profile: managedService, out: out, jsonOutput: jsonOutput, managedUpdateAuthorization: deps.managedUpdateAuthorization})
		})
		if scheduleErr != nil {
			return restartAfterFailure(managedService, scheduleErr)
		}
		return nil
	}
	inv, applied, err := replaceInstalledFiles(deps.progress, installDir, updateSnapshot, files)
	if err != nil {
		if applied.rollback != nil {
			return rollbackInstalledUpdate(rollbackUpdateOptions{progress: deps.progress, dir: installDir, rollback: applied.rollback, profile: profileValue(managedService), cause: err, manage: deps.manage, wait: deps.wait})
		}
		return restartAfterFailure(managedService, err)
	}
	if err := verifyAndCommitUpdatedInstallation(updatedInstallationOptions{ctx: ctx, installDir: installDir, goos: goos, tag: tag, applied: applied, managedService: managedService, deps: deps}); err != nil {
		return err
	}
	filesUpdated := make([]string, 0, len(inv.Files))
	for _, f := range inv.Files {
		filesUpdated = append(filesUpdated, f.Name)
	}
	deps.progress.stop(selfUpdateProgressUpdateSucceeded)
	return writeSelfUpdateResult(out, jsonOutput, selfUpdateResult{State: "updated", PreviousVersion: currentVersion, UpdatedVersion: tag, Files: filesUpdated}, color)
}

func stopServiceForSelfUpdate(ctx context.Context, inv installstate.Inventory, deps selfUpdateDeps) (*installstate.Profile, error) {
	managedService, err := findServiceProfile(inv.Profiles)
	if errors.Is(err, errMultipleServiceProfiles) {
		return nil, errors.New("installation has multiple service profiles; self-update cannot select one safely")
	}
	if err != nil {
		return nil, err
	}
	if managedService != nil {
		if err := runSelfUpdateAction(deps.progress, "Stopping the managed agent service", func() error {
			return deps.manage("stop", profileServiceConfig(*managedService))
		}); err != nil {
			return managedService, fmt.Errorf("stop installed service before update: %w", err)
		}
		if err := runSelfUpdateAction(deps.progress, "Waiting for the stopped agent to release its locks", func() error {
			return waitForProfileStopped(ctx, *managedService)
		}); err != nil {
			return managedService, fmt.Errorf("wait for installed service to stop: %w", err)
		}
	}
	if err := runSelfUpdateAction(deps.progress, "Checking that agent profiles are stopped", func() error {
		return checkInactiveNonServiceProfiles(inv.Profiles, func(dir string, lockErr error) error {
			if errors.Is(lockErr, local.ErrBusy) {
				return selfUpdateProfileLockError(lockErr)
			}
			return diagnostic.Wrap(fmt.Errorf("cannot verify whether agent profile directory %s is stopped: %w", dir, lockErr))
		})
	}); err != nil {
		return managedService, err
	}
	return managedService, nil
}

type updatedInstallationOptions struct {
	ctx            context.Context
	installDir     string
	goos           string
	tag            string
	applied        appliedUpdate
	managedService *installstate.Profile
	deps           selfUpdateDeps
}

func verifyAndCommitUpdatedInstallation(options updatedInstallationOptions) error {
	ctx, installDir, goos, tag, applied, managedService, deps := options.ctx, options.installDir, options.goos, options.tag, options.applied, options.managedService, options.deps
	rollback, commit := applied.rollback, applied.commit
	if managedService != nil {
		profile := *managedService
		err := startAndWaitForUpdatedService(
			func() error {
				return runSelfUpdateAction(deps.progress, "Starting the updated agent service", func() error {
					return deps.manage("start", profileServiceConfig(profile))
				})
			},
			func() error {
				return runSelfUpdateAction(deps.progress, "Waiting for the updated service to become ready", func() error {
					return deps.wait(ctx, profile.RuntimeDir)
				})
			},
			func() error { return deps.manage("stop", profileServiceConfig(profile)) },
			"restart updated service",
			"updated service did not become ready",
		)
		if err != nil {
			if rollbackMustWaitForRecovery(err) {
				return err
			}
			return rollbackInstalledUpdate(rollbackUpdateOptions{progress: deps.progress, dir: installDir, rollback: rollback, profile: profile, cause: err, manage: deps.manage, wait: deps.wait})
		}
	} else if err := runSelfUpdateAction(deps.progress, "Verifying the updated agent binary", func() error {
		return deps.verify(ctx, filepath.Join(installDir, binaryNameFor(goos)), tag)
	}); err != nil {
		return rollbackInstalledUpdate(rollbackUpdateOptions{progress: deps.progress, dir: installDir, rollback: rollback, cause: err, manage: deps.manage, wait: deps.wait})
	}
	if err := runSelfUpdateAction(deps.progress, "Finalizing update and removing rollback backup", func() error {
		return commit()
	}); err != nil {
		return fmt.Errorf("update succeeded but backup cleanup needs attention: %w", err)
	}
	return nil
}

func checkReleaseAndConfirmUpdate(ctx context.Context, out io.Writer, jsonOutput bool, currentVersion string, deps selfUpdateDeps) (string, bool, error) {
	latestTag, err := runSelfUpdateStep(deps.progress, "Checking the latest stable release", func() (string, error) {
		return deps.latest(ctx)
	})
	if err != nil {
		return "", false, err
	}
	latest, latestOK := parseReleaseVersion(latestTag)
	current, currentOK := parseReleaseVersion(currentVersion)
	if !latestOK || !currentOK && !deps.allowUnknownCurrent {
		deps.progress.stop()
		return "", false, fmt.Errorf("cannot compare agent version %q with release %q", currentVersion, latestTag)
	}
	color := deps.resultColor
	upToDate := currentOK && compareVersion(latest, current) <= 0
	if upToDate {
		deps.progress.stop(selfUpdateProgressUpToDate)
	} else {
		deps.progress.stop(selfUpdateProgressUpdateAvailable)
	}
	if !jsonOutput {
		currentLabel := currentVersion
		if !currentOK {
			currentLabel = "unknown"
		}
		versions := fmt.Sprintf("Current version: %s\nLatest version: %s\n", selfUpdateYellow(currentLabel, color), selfUpdateGreen(latestTag, color))
		if _, err := fmt.Fprint(out, versions); err != nil {
			return "", false, err
		}
	}
	if upToDate {
		return "", true, writeSelfUpdateResult(out, jsonOutput, selfUpdateResult{State: "up_to_date", PreviousVersion: currentVersion, UpdatedVersion: latestTag}, color)
	}
	if !deps.yes {
		if deps.confirm == nil {
			return "", false, errors.New("self-update confirmation is unavailable; rerun with --yes")
		}
		confirmed, err := deps.confirm(currentVersion, latestTag)
		if err != nil {
			return "", false, err
		}
		if !confirmed {
			return "", true, writeSelfUpdateResult(out, jsonOutput, selfUpdateResult{State: "cancelled", PreviousVersion: currentVersion, UpdatedVersion: latestTag}, color)
		}
	}
	return latestTag, false, nil
}

func prepareReleaseFiles(inv installstate.Inventory, files map[string][]byte, goos string) error {
	aliasName := commandAliasNameFor(goos)
	aliasOwned := false
	for _, owned := range inv.Files {
		if owned.Name == aliasName {
			aliasOwned = true
		}
		if _, ok := files[owned.Name]; !ok {
			return fmt.Errorf("release package is missing inventoried program file %q", owned.Name)
		}
	}
	if aliasOwned {
		aliasContents := files[aliasName]
		files[aliasName] = aliasContents
	} else {
		delete(files, aliasName)
	}
	if goos == "windows" {
		// WireGuardNT and Wintun are independently pinned, Authenticode-verified
		// runtime dependencies. Do not change them as part of an agent-only update.
		for _, owned := range inv.Files {
			if owned.Name != "wireguard.dll" && owned.Name != "wintun.dll" {
				continue
			}
			old, err := os.ReadFile(installstate.ResourcePath(inv, owned))
			if err != nil {
				return err
			}
			if !bytes.Equal(old, files[owned.Name]) {
				return fmt.Errorf("release contains a different %s; install it through the verified installer", owned.Name)
			}
		}
	}
	return nil
}

func selfUpdateProfileLockError(err error) error {
	if errors.Is(err, local.ErrBusy) {
		return diagnostic.Wrap(fmt.Errorf("an agent process started while the release was being fetched; retry self-update: %w", err))
	}
	return diagnostic.Wrap(fmt.Errorf("cannot verify whether an agent profile is stopped: %w", err))
}

func sameUpdateSnapshot(a, b installstate.Inventory) bool {
	return snapshotUpdateInventory(a).matches(b)
}

func replaceInstalledFiles(progress *selfUpdateProgress, installDir string, snapshot installstate.Inventory, files map[string][]byte) (installstate.Inventory, appliedUpdate, error) {
	lock, err := runSelfUpdateStep(progress, "Locking installation for replacement", func() (io.Closer, error) {
		return installstate.Lock(installDir)
	})
	if err != nil {
		return installstate.Inventory{}, appliedUpdate{}, err
	}

	inventory, err := runSelfUpdateStep(progress, "Rechecking installation inventory", func() (installstate.Inventory, error) {
		return installstate.Load(installDir)
	})
	if err != nil {
		_ = lock.Close()
		return installstate.Inventory{}, appliedUpdate{}, err
	}
	if inventory.Removing {
		_ = lock.Close()
		return installstate.Inventory{}, appliedUpdate{}, errors.New("this installation is being removed")
	}
	if !sameUpdateSnapshot(snapshot, inventory) {
		_ = lock.Close()
		return installstate.Inventory{}, appliedUpdate{}, errors.New("installation profiles or files changed while the release was being fetched; retry self-update")
	}
	for _, profile := range inventory.Profiles {
		for _, dir := range []string{profile.StateDir, profile.RuntimeDir} {
			guard, guardErr := local.TryAcquireExisting(dir)
			if guardErr != nil {
				_ = lock.Close()
				return installstate.Inventory{}, appliedUpdate{}, selfUpdateProfileLockError(guardErr)
			}
			if guard != nil {
				_ = guard.Close()
			}
		}
	}
	if err := verifyInstalledFiles(inventory); err != nil {
		_ = lock.Close()
		return installstate.Inventory{}, appliedUpdate{}, err
	}

	applied, err := runSelfUpdateStep(progress, "Replacing inventoried program files", func() (appliedUpdate, error) {
		hashes, rollback, commit, err := selfupdate.Apply(inventory, files)
		var rollbackComplete *selfupdate.RollbackCompleteError
		if errors.As(err, &rollbackComplete) {
			return appliedUpdate{}, &selfUpdateRolledBackError{cause: err}
		}
		return appliedUpdate{hashes: hashes, rollback: rollback, commit: commit}, err
	})
	if err != nil {
		_ = lock.Close()
		return installstate.Inventory{}, appliedUpdate{}, err
	}
	if err := runSelfUpdateAction(progress, "Recording updated program file checksums", func() error {
		return installstate.UpdateProgramHashesLocked(inventory, applied.hashes)
	}); err != nil {
		restoreErr := applied.rollback()
		closeErr := lock.Close()
		cause := errors.Join(fmt.Errorf("record updated program hashes: %w", err), closeErr)
		return installstate.Inventory{}, appliedUpdate{}, classifyUpdateRollback(cause, restoreErr)
	}
	if err := lock.Close(); err != nil {
		return inventory, applied, err
	}
	return inventory, applied, nil
}

func networkProfileSubdirs(baseDir string) ([]string, error) {
	if baseDir == "" {
		return nil, nil
	}
	networksDir := filepath.Join(baseDir, "networks")
	entries, err := os.ReadDir(networksDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	dirs := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() && config.ValidIdentifier(entry.Name()) {
			dirs = append(dirs, filepath.Join(networksDir, entry.Name()))
		}
	}
	return dirs, nil
}

func waitForProfileStopped(parent context.Context, profile installstate.Profile) error {
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		dirs := []string{profile.StateDir, profile.RuntimeDir}
		for _, base := range []string{profile.StateDir, profile.RuntimeDir} {
			subdirs, err := networkProfileSubdirs(base)
			if err != nil {
				return fmt.Errorf("cannot inspect stopped agent profile: %w", err)
			}
			dirs = append(dirs, subdirs...)
		}
		busy := false
		for _, dir := range dirs {
			guard, err := local.TryAcquireExisting(dir)
			if errors.Is(err, local.ErrBusy) {
				busy = true
				continue
			}
			if err != nil {
				return fmt.Errorf("cannot inspect stopped agent profile: %w", err)
			}
			if guard != nil {
				if err := guard.Close(); err != nil {
					return fmt.Errorf("release stopped agent profile lock: %w", err)
				}
			}
		}
		if !busy {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("stopped service still owns an agent profile lock: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

type updateInventorySnapshot struct {
	ID, InstallDir, DataDir, DocDir, LockDir string
	Files                                    []installstate.File
	Profiles                                 []installstate.Profile
}

func snapshotUpdateInventory(inv installstate.Inventory) updateInventorySnapshot {
	return updateInventorySnapshot{
		ID: inv.ID, InstallDir: inv.InstallDir, DataDir: inv.DataDir, DocDir: inv.DocDir, LockDir: inv.LockDir,
		Files: slices.Clone(inv.Files), Profiles: slices.Clone(inv.Profiles),
	}
}

func (s updateInventorySnapshot) matches(inv installstate.Inventory) bool {
	return s.ID == inv.ID && s.InstallDir == inv.InstallDir && s.DataDir == inv.DataDir && s.DocDir == inv.DocDir && s.LockDir == inv.LockDir && slices.Equal(s.Files, inv.Files) && slices.Equal(s.Profiles, inv.Profiles)
}

func recoverInterruptedUpdate(installDir string, inv installstate.Inventory, goos string) (bool, error) {
	_, found, err := selfupdate.FindJournal(inv)
	if err != nil {
		return false, err
	}
	if !found {
		return false, nil
	}
	if goos == "windows" {
		return true, scheduleWindowsRecovery(inv)
	}
	profile, err := findServiceProfile(inv.Profiles)
	if errors.Is(err, errMultipleServiceProfiles) {
		return false, errors.New("multiple service profiles prevent safe update recovery")
	}
	if err != nil {
		return false, err
	}
	if profile != nil {
		if err := service.Manage("stop", profileServiceConfig(*profile)); err != nil {
			return false, fmt.Errorf("stop service before update recovery: %w", err)
		}
		if err := waitForProfileStopped(context.Background(), *profile); err != nil {
			return false, restartServiceAfterFailure(profile, fmt.Errorf("wait for service before update recovery: %w", err), service.Manage, waitForService)
		}
	}
	if err := checkInactiveNonServiceProfiles(inv.Profiles, func(dir string, lockErr error) error {
		for _, candidate := range inv.Profiles {
			if candidate.StateDir == dir {
				return fmt.Errorf("cannot safely update while an agent profile is active: %w", lockErr)
			}
		}
		return errors.New("stop active agent profiles before update recovery")
	}); err != nil {
		return false, restartServiceAfterFailure(profile, err, service.Manage, waitForService)
	}
	lock, err := installstate.Lock(installDir)
	if err != nil {
		return false, restartServiceAfterFailure(profile, err, service.Manage, waitForService)
	}
	current, err := installstate.Load(installDir)
	if err == nil {
		err = ensureNoActiveUpdateProfiles(current)
	}
	if err == nil {
		err = selfupdate.RecoverLocked(current)
	}
	err = errors.Join(err, lock.Close())
	err = restartServiceAfterFailure(profile, err, service.Manage, waitForService)
	return err == nil, err
}

func newUpdateHelperCommand(app *application) *cobra.Command {
	return &cobra.Command{
		Use:    "__update-helper <install-dir> <transaction-dir>",
		Short:  "Complete a Windows self-update file replacement",
		Hidden: true,
		Args:   cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			app.ran = true
			if runtime.GOOS != "windows" {
				return errors.New("update helper is only available on Windows")
			}
			return runWindowsUpdateHelper(cmd.Context(), args)
		},
	}
}

func newManagedUpdateRunnerCommand(app *application) *cobra.Command {
	return &cobra.Command{
		Use:    "__managed-update-runner <receipt> <version> <sha256> <id>",
		Short:  "Run an OS-managed remote update job",
		Hidden: true,
		Args:   cobra.ExactArgs(4),
		RunE: func(cmd *cobra.Command, args []string) error {
			app.ran = true
			if !serviceapi.SupportsRemoteAgentUpdate(runtime.GOOS, runtime.GOARCH) {
				return errors.New("managed update helper is unavailable on this platform")
			}
			return runManagedUpdateRunner(cmd.Context(), args)
		},
	}
}

func newUpdateRecoveryHelperCommand(app *application) *cobra.Command {
	return &cobra.Command{
		Use:    "__recover-helper <install-dir> <helper-dir>",
		Short:  "Recover an interrupted Windows self-update",
		Hidden: true,
		Args:   cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			app.ran = true
			if runtime.GOOS != "windows" {
				return errors.New("update recovery helper is only available on Windows")
			}
			return runWindowsRecoveryHelper(cmd.Context(), args)
		},
	}
}

func binaryNameFor(goos string) string {
	if goos == "windows" {
		return "peerimeter-agent.exe"
	}
	return "peerimeter-agent"
}

func commandAliasNameFor(goos string) string {
	if goos == "windows" {
		return "pma.cmd"
	}
	return "pma"
}

func verifyInstalledFiles(inv installstate.Inventory) error {
	for _, owned := range inv.Files {
		path := installstate.ResourcePath(inv, owned)
		digest, err := installstate.Hash(path)
		if err != nil {
			return fmt.Errorf("verify installed %s: %w", owned.Name, err)
		}
		if digest != owned.SHA256 {
			return fmt.Errorf("installed %s was modified; refusing self-update", owned.Name)
		}
	}
	return nil
}

func startManagedService(p installstate.Profile) error {
	return service.Manage("start", profileServiceConfig(p))
}

func profileServiceConfig(profile installstate.Profile) service.Config {
	return service.Config{ConfigDirectory: profile.ConfigDir, StateDirectory: profile.StateDir, RuntimeDirectory: profile.RuntimeDir}
}

func restartServiceAfterFailure(profile *installstate.Profile, cause error, manage updateServiceManager, wait updateServiceWaiter) error {
	if profile == nil {
		return cause
	}
	if err := manage("start", profileServiceConfig(*profile)); err != nil {
		return errors.Join(cause, fmt.Errorf("restart installed service after update failure: %w", err))
	}
	if err := wait(context.Background(), profile.RuntimeDir); err != nil {
		return errors.Join(cause, fmt.Errorf("verify service after update failure: %w", err))
	}
	return cause
}

func restartManagedServiceAfterFailure(profile *installstate.Profile, cause error) error {
	return restartServiceAfterFailure(profile, cause, service.Manage, waitForService)
}

func serviceRuntimeReady(ctx context.Context, runtimeDir string) bool {
	if local.Request(ctx, runtimeDir, "status", io.Discard) == nil {
		return true
	}
	subdirs, err := networkProfileSubdirs(runtimeDir)
	if err != nil {
		return false
	}
	for _, dir := range subdirs {
		if local.Request(ctx, dir, "status", io.Discard) == nil {
			return true
		}
	}
	return false
}

func waitForService(parent context.Context, runtimeDir string) error {
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		if serviceRuntimeReady(ctx, runtimeDir) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func verifyUpdatedBinary(ctx context.Context, path, expectedVersion string) error {
	check, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	output, err := exec.CommandContext(check, path, "version", "--json").Output()
	if err != nil {
		return fmt.Errorf("updated binary did not start: %w", err)
	}
	var result struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(output, &result); err != nil || result.Version != expectedVersion {
		return errors.New("updated binary returned an unexpected version")
	}
	return nil
}

type rollbackUpdateOptions struct {
	progress *selfUpdateProgress
	dir      string
	rollback func() error
	profile  installstate.Profile
	cause    error
	manage   updateServiceManager
	wait     updateServiceWaiter
}

func rollbackInstalledUpdate(options rollbackUpdateOptions) error {
	progress, dir, rollback, p, cause, manage, wait := options.progress, options.dir, options.rollback, options.profile, options.cause, options.manage, options.wait
	rollbackErr := restoreUpdateFiles(progress, dir, rollback)
	if p.Service {
		rollbackErr = errors.Join(rollbackErr, runSelfUpdateAction(progress, "Restarting the previous service version", func() error {
			return errors.Join(manage("start", profileServiceConfig(p)), wait(context.Background(), p.RuntimeDir))
		}))
	}
	if rollbackErr != nil {
		return errors.Join(cause, rollbackErr)
	}
	return &selfUpdateRolledBackError{cause: cause}
}

func ensureNoActiveUpdateProfiles(inv installstate.Inventory) error {
	for _, profile := range inv.Profiles {
		for _, dir := range []string{profile.StateDir, profile.RuntimeDir} {
			guard, err := local.TryAcquireExisting(dir)
			if err != nil {
				return fmt.Errorf("cannot safely update while an agent profile is active: %w", err)
			}
			if guard != nil {
				_ = guard.Close()
			}
		}
	}
	return nil
}

var errMultipleServiceProfiles = errors.New("multiple service profiles")

func findServiceProfile(profiles []installstate.Profile) (*installstate.Profile, error) {
	var serviceProfile *installstate.Profile
	for i := range profiles {
		profile := &profiles[i]
		if !profile.Service {
			continue
		}
		if serviceProfile != nil {
			return nil, errMultipleServiceProfiles
		}
		serviceProfile = profile
	}
	return serviceProfile, nil
}

func checkInactiveNonServiceProfiles(profiles []installstate.Profile, mapErr func(string, error) error) error {
	for i := range profiles {
		profile := &profiles[i]
		if profile.Service {
			continue
		}
		for _, dir := range []string{profile.StateDir, profile.RuntimeDir} {
			guard, err := local.TryAcquireExisting(dir)
			if err != nil {
				return mapErr(dir, err)
			}
			if guard != nil {
				_ = guard.Close()
			}
		}
	}
	return nil
}

func findAndCheckActiveProfiles(profiles []installstate.Profile, mapErr func(string, error) error) (*installstate.Profile, error) {
	serviceProfile, err := findServiceProfile(profiles)
	if err != nil {
		return nil, err
	}
	if err := checkInactiveNonServiceProfiles(profiles, mapErr); err != nil {
		return nil, err
	}
	return serviceProfile, nil
}

func writeSelfUpdateResult(out io.Writer, jsonOutput bool, result selfUpdateResult, color bool) error {
	if jsonOutput {
		return json.NewEncoder(out).Encode(result)
	}
	switch result.State {
	case "up_to_date":
		message := fmt.Sprintf("✓ Peerimeter Agent is already up to date (%s).", result.PreviousVersion)
		_, err := fmt.Fprintln(out, selfUpdateGreen(message, color))
		return err
	case "cancelled":
		_, err := fmt.Fprintln(out, "Update cancelled.")
		return err
	case "scheduled":
		_, err := fmt.Fprintf(out, "Windows update helper started for %s. It will finish replacing the agent in the background.\n", result.UpdatedVersion)
		return err
	case "recovered":
		_, err := fmt.Fprintln(out, "Recovered the previous installation after an interrupted update. Run `peerimeter-agent self-update` again to retry.")
		return err
	case "recovery_scheduled":
		_, err := fmt.Fprintln(out, "Windows recovery helper started. It will restore the previous installation after this command exits.")
		return err
	default:
		message := fmt.Sprintf("✓ Updated Peerimeter Agent %s → %s.", result.PreviousVersion, result.UpdatedVersion)
		_, err := fmt.Fprintln(out, selfUpdateGreen(message, color))
		return err
	}
}
