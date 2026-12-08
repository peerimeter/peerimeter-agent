package cli

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/installstate"
	"github.com/peerimeter/peerimeter-agent/internal/revocation"
	"github.com/peerimeter/peerimeter-agent/internal/serviceapi"
)

type managedUpdateAPIFake struct {
	reports []serviceapi.AgentUpdateReport
	err     error
}

func (fake *managedUpdateAPIFake) ClaimAgentUpdate(context.Context, string, string, string, string, ed25519.PrivateKey) (*serviceapi.AgentUpdateJob, error) {
	return nil, nil
}

func (fake *managedUpdateAPIFake) ReportAgentUpdate(_ context.Context, _, _ string, report serviceapi.AgentUpdateReport, _ ed25519.PrivateKey) error {
	fake.reports = append(fake.reports, report)
	return fake.err
}

func TestManagedUpdateClaimLockPreventsDuplicateHelpers(t *testing.T) {
	stateDir := t.TempDir()
	managedDir := filepath.Join(stateDir, "managed")
	if err := os.Mkdir(managedDir, 0700); err != nil {
		t.Fatal(err)
	}
	fixture := newSelfUpdateFixture(t, false)
	worker := &managedUpdateWorker{stateDir: stateDir, installDir: fixture.install}
	firstRelease, err := worker.acquireClaimLock()
	if err != nil {
		t.Fatal(err)
	}
	defer firstRelease()
	if _, err := worker.acquireClaimLock(); !errors.Is(err, errManagedUpdateClaimLocked) {
		t.Fatalf("second claim lock error = %v, want locked", err)
	}
}

func TestManagedUpdateStatusAdvancesThroughServiceStates(t *testing.T) {
	receipt := managedUpdateReceipt{State: "downloading"}
	var reported []string
	err := advanceManagedUpdateStatus(context.Background(), &receipt, "succeeded", "", "v1.2.3", func(_ context.Context, state, _, resultVersion string) error {
		reported = append(reported, state)
		if state == "succeeded" && resultVersion != "v1.2.3" {
			t.Fatalf("success result_version = %q", resultVersion)
		}
		return nil
	}, func(updated managedUpdateReceipt) error {
		if updated.State != receipt.State {
			t.Fatalf("persisted state = %q, in-memory state = %q", updated.State, receipt.State)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"verifying", "installing", "restarting", "succeeded"}
	if !reflect.DeepEqual(reported, want) {
		t.Fatalf("reported state sequence = %v, want %v", reported, want)
	}
	if receipt.State != "succeeded" {
		t.Fatalf("terminal receipt state = %q", receipt.State)
	}
}

func TestManagedUpdateRunnerLockDetectsDuplicateHelpers(t *testing.T) {
	stateDir := t.TempDir()
	managedDir := filepath.Join(stateDir, "managed")
	if err := os.Mkdir(managedDir, 0700); err != nil {
		t.Fatal(err)
	}
	const helperID = "0123456789abcdef01234567"
	lock, err := installstate.LockNamed(managedDir, ".agent-update-runner-"+helperID+".lock", false)
	if err != nil {
		t.Fatal(err)
	}
	active, err := managedUpdateHelperActive(filepath.Join(managedDir, "net-a.update-job.json"), helperID)
	if err != nil || !active {
		t.Fatalf("managedUpdateHelperActive() = %t, %v; want active", active, err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	active, err = managedUpdateHelperActive(filepath.Join(managedDir, "net-a.update-job.json"), helperID)
	if err != nil || active {
		t.Fatalf("managedUpdateHelperActive() = %t, %v; want inactive", active, err)
	}
}

func TestManagedUpdateClaimLockStaleReclaimIsExclusiveAndOwnerBound(t *testing.T) {
	stateDir := t.TempDir()
	managedDir := filepath.Join(stateDir, "managed")
	if err := os.Mkdir(managedDir, 0700); err != nil {
		t.Fatal(err)
	}
	fixture := newSelfUpdateFixture(t, false)
	worker := &managedUpdateWorker{stateDir: stateDir, installDir: fixture.install}
	lockPath := filepath.Join(managedDir, managedUpdateClaimLockName)
	if err := os.WriteFile(lockPath, []byte("stale-lock\n"), 0600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-6 * time.Minute)
	if err := os.Chtimes(lockPath, old, old); err != nil {
		t.Fatal(err)
	}
	releases := make(chan func(), 8)
	var successes int
	var mu sync.Mutex
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, err := worker.acquireClaimLock()
			if err == nil {
				mu.Lock()
				successes++
				mu.Unlock()
				releases <- release
			}
		}()
	}
	wg.Wait()
	close(releases)
	if successes != 1 {
		t.Fatalf("stale lock reclaimers = %d, want exactly one", successes)
	}
	var release func()
	for candidate := range releases {
		release = candidate
	}
	// Simulate the old owner returning after its stale lock was reclaimed.
	if err := os.Remove(lockPath); err != nil {
		t.Fatal(err)
	}
	secondRelease, err := worker.acquireClaimLock()
	if err != nil {
		t.Fatal(err)
	}
	release()
	if _, err := worker.acquireClaimLock(); !errors.Is(err, errManagedUpdateClaimLocked) {
		t.Fatalf("old owner removed replacement lock: %v", err)
	}
	secondRelease()
}

func TestManagedUpdateReservationSerializesNetworksUntilTerminalReport(t *testing.T) {
	fixture := newSelfUpdateFixture(t, false)
	firstState, secondState := t.TempDir(), t.TempDir()
	for _, stateDir := range []string{firstState, secondState} {
		if err := os.Mkdir(filepath.Join(stateDir, "managed"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	first := &managedUpdateWorker{networkID: "net-a", nodeID: "node-a", stateDir: firstState, installDir: fixture.install}
	second := &managedUpdateWorker{networkID: "net-b", nodeID: "node-b", stateDir: secondState, installDir: fixture.install}
	const ownerID = "0123456789abcdef01234567"
	reserved, err := first.reserveInstallationUpdate(ownerID)
	if err != nil || !reserved {
		t.Fatalf("first reservation = %t, %v", reserved, err)
	}
	job := serviceapi.AgentUpdateJob{ID: "job-a", Version: 1, Attempt: 1, NetworkID: "net-a", NodeID: "node-a", ExpiresAt: time.Now().Add(time.Hour)}
	if err := first.updateInstallationReservation(ownerID, job); err != nil {
		t.Fatal(err)
	}
	if reserved, err := second.reserveInstallationUpdate("fedcba9876543210fedcba98"); err != nil || reserved {
		t.Fatalf("second network reservation = %t, %v; want blocked", reserved, err)
	}
	receipt := managedUpdateReceipt{Job: job, ReservationID: ownerID}
	if err := first.releaseInstallationReservation(receipt); err != nil {
		t.Fatal(err)
	}
	if reserved, err := second.reserveInstallationUpdate("fedcba9876543210fedcba98"); err != nil || !reserved {
		t.Fatalf("second reservation after terminal report = %t, %v", reserved, err)
	}
	if err := second.removeInstallationReservation("fedcba9876543210fedcba98"); err != nil {
		t.Fatal(err)
	}
}

func TestManagedUpdateReceiptPublicationChecksReservationOwnerAndExpiry(t *testing.T) {
	fixture := newSelfUpdateFixture(t, false)
	stateDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(stateDir, "managed"), 0700); err != nil {
		t.Fatal(err)
	}
	worker := &managedUpdateWorker{networkID: "net-a", nodeID: "node-a", stateDir: stateDir, installDir: fixture.install}
	const ownerID = "0123456789abcdef01234567"
	reserved, err := worker.reserveInstallationUpdate(ownerID)
	if err != nil || !reserved {
		t.Fatalf("reserveInstallationUpdate() = %t, %v", reserved, err)
	}
	job := serviceapi.AgentUpdateJob{ID: "job-a", Version: 1, Attempt: 1, NetworkID: "net-a", NodeID: "node-a", ExpiresAt: time.Now().Add(-time.Minute)}
	if err := worker.updateInstallationReservation(ownerID, job); err != nil {
		t.Fatal(err)
	}
	receipt := managedUpdateReceipt{Version: 1, Job: job, State: "downloading", CreatedAt: time.Now(), HelperID: ownerID, ReservationID: ownerID}
	if err := worker.publishManagedUpdateReceipt(ownerID, receipt); err == nil {
		t.Fatal("expired reservation published an update receipt")
	}
	if _, err := os.Lstat(worker.receiptPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("receipt exists after expired reservation: %v", err)
	}
}

func TestValidWindowsTaskDate(t *testing.T) {
	for _, value := range []string{"12/06/2026", "06.12.2026", "2026-12-06"} {
		if !validWindowsTaskDate(value) {
			t.Errorf("validWindowsTaskDate(%q) = false", value)
		}
	}
	for _, value := range []string{"", "2026-12-06; Remove-Item", "12:06:2026"} {
		if validWindowsTaskDate(value) {
			t.Errorf("validWindowsTaskDate(%q) = true", value)
		}
	}
}

func TestManagedAgentUpdateCapabilityRequiresNativeService(t *testing.T) {
	if managedAgentUpdateCapability(false) {
		t.Fatal("foreground or static agent advertised managed update support")
	}
}

func TestManagedUpdateReceiptRecoveryReportsFailureAfterHelperExit(t *testing.T) {
	stateDir := t.TempDir()
	managedDir := filepath.Join(stateDir, "managed")
	if err := os.Mkdir(managedDir, 0700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(managedDir, "net-a.revoke")
	if _, err := revocation.LoadOrCreatePrivateKey(keyPath); err != nil {
		t.Fatal(err)
	}
	fake := &managedUpdateAPIFake{}
	fixture := newSelfUpdateFixture(t, false)
	clients := &managedUpdateClientSlot{}
	clients.store(fake)
	worker := &managedUpdateWorker{clients: clients, networkID: "net-a", nodeID: "node-a", stateDir: stateDir, keyPath: keyPath, installDir: fixture.install}
	receipt := managedUpdateReceipt{
		Version: 1,
		Job: serviceapi.AgentUpdateJob{
			ID: "job-1", Version: 1, Attempt: 1, NetworkID: "net-a", NodeID: "node-a", ReleaseTag: "v1.2.3",
			OS: runtime.GOOS, Arch: runtime.GOARCH, ArtifactSHA256: "sha256:" + "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
			State: "downloading", ExpiresAt: time.Now().Add(time.Hour), QueuedAt: time.Now(), ClaimedAt: time.Now(), UpdatedAt: time.Now(),
		},
		State: "installing", CreatedAt: time.Now(), HelperFinished: true, HelperError: "update_failed", HelperID: "0123456789abcdef01234567", ReservationID: "0123456789abcdef01234567",
	}
	if err := worker.writeReceipt(receipt); err != nil {
		t.Fatal(err)
	}
	if err := worker.recoverReceipt(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(fake.reports) != 1 || fake.reports[0].State != "failed" || fake.reports[0].SafeError != "update_failed" {
		t.Fatalf("recovery reports = %#v", fake.reports)
	}
	if _, err := os.Lstat(worker.receiptPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("receipt still exists after successful terminal report: %v", err)
	}
}

func TestManagedUpdateReceiptRecoveryReportsSuccessfulRollback(t *testing.T) {
	stateDir := t.TempDir()
	managedDir := filepath.Join(stateDir, "managed")
	if err := os.Mkdir(managedDir, 0700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(managedDir, "net-a.revoke")
	if _, err := revocation.LoadOrCreatePrivateKey(keyPath); err != nil {
		t.Fatal(err)
	}
	fake := &managedUpdateAPIFake{}
	fixture := newSelfUpdateFixture(t, false)
	clients := &managedUpdateClientSlot{}
	clients.store(fake)
	worker := &managedUpdateWorker{clients: clients, networkID: "net-a", nodeID: "node-a", stateDir: stateDir, keyPath: keyPath, installDir: fixture.install}
	receipt := managedUpdateReceipt{
		Version: 1,
		Job: serviceapi.AgentUpdateJob{
			ID: "job-rollback", Version: 1, Attempt: 1, NetworkID: "net-a", NodeID: "node-a", ReleaseTag: "v1.2.3",
			OS: runtime.GOOS, Arch: runtime.GOARCH, ArtifactSHA256: "sha256:" + "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
			State: "downloading", ExpiresAt: time.Now().Add(time.Hour), QueuedAt: time.Now(), ClaimedAt: time.Now(), UpdatedAt: time.Now(),
		},
		State: "installing", CreatedAt: time.Now(), HelperFinished: true, HelperError: "rolled_back",
		HelperID: "0123456789abcdef01234567", ReservationID: "0123456789abcdef01234567",
	}
	if err := worker.writeReceipt(receipt); err != nil {
		t.Fatal(err)
	}
	if err := worker.recoverReceipt(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(fake.reports) != 1 || fake.reports[0].State != "rolled_back" || fake.reports[0].SafeError != "" {
		t.Fatalf("rollback report = %#v, want a distinct rolled_back state", fake.reports)
	}
}

func TestManagedUpdateReceiptSurvivesReservationCleanupFailure(t *testing.T) {
	stateDir := t.TempDir()
	managedDir := filepath.Join(stateDir, "managed")
	if err := os.Mkdir(managedDir, 0700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(managedDir, "net-a.revoke")
	if _, err := revocation.LoadOrCreatePrivateKey(keyPath); err != nil {
		t.Fatal(err)
	}
	fake := &managedUpdateAPIFake{}
	fixture := newSelfUpdateFixture(t, false)
	clients := &managedUpdateClientSlot{}
	clients.store(fake)
	worker := &managedUpdateWorker{clients: clients, networkID: "net-a", nodeID: "node-a", stateDir: stateDir, keyPath: keyPath, installDir: fixture.install}
	const ownerID = "0123456789abcdef01234567"
	job := serviceapi.AgentUpdateJob{
		ID: "job-1", Version: 1, Attempt: 1, NetworkID: "net-a", NodeID: "node-a", ReleaseTag: "v1.2.3",
		OS: runtime.GOOS, Arch: runtime.GOARCH, ArtifactSHA256: "sha256:" + "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
		State: "downloading", ExpiresAt: time.Now().Add(time.Hour), QueuedAt: time.Now(), ClaimedAt: time.Now(), UpdatedAt: time.Now(),
	}
	receipt := managedUpdateReceipt{Version: 1, Job: job, State: "installing", CreatedAt: time.Now(), HelperFinished: true, HelperError: "update_failed", HelperID: ownerID, ReservationID: ownerID}
	if err := worker.writeReceipt(receipt); err != nil {
		t.Fatal(err)
	}
	inv, err := installstate.Load(fixture.install)
	if err != nil {
		t.Fatal(err)
	}
	reservationPath := filepath.Join(inv.LockDir, managedUpdateReservationName)
	if err := installstate.WritePrivate(reservationPath, []byte("invalid\n")); err != nil {
		t.Fatal(err)
	}
	if err := worker.recoverReceipt(context.Background()); err == nil {
		t.Fatal("recovery succeeded despite malformed reservation")
	}
	if len(fake.reports) != 1 || fake.reports[0].State != "failed" {
		t.Fatalf("initial terminal reports = %#v", fake.reports)
	}
	if _, err := os.Stat(worker.receiptPath()); err != nil {
		t.Fatalf("receipt was deleted before reservation cleanup: %v", err)
	}
	reservation := managedUpdateReservation{Version: 1, OwnerID: ownerID, NetworkID: job.NetworkID, NodeID: job.NodeID, StateDir: stateDir, JobID: job.ID, CreatedAt: time.Now(), ExpiresAt: job.ExpiresAt}
	data, err := json.Marshal(reservation)
	if err != nil {
		t.Fatal(err)
	}
	if err := installstate.WritePrivate(reservationPath, append(data, '\n')); err != nil {
		t.Fatal(err)
	}
	if err := worker.recoverReceipt(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(fake.reports) != 1 {
		t.Fatalf("terminal status was resent after persisted state: %#v", fake.reports)
	}
	if _, err := os.Stat(worker.receiptPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("receipt remains after reservation cleanup: %v", err)
	}
}

func TestManagedUpdateHelperReceiptBindsPathTagDigestAndID(t *testing.T) {
	stateDir := t.TempDir()
	managedDir := filepath.Join(stateDir, "managed")
	if err := os.Mkdir(managedDir, 0700); err != nil {
		t.Fatal(err)
	}
	const digest = "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	const helperID = "0123456789abcdef01234567"
	receipt := managedUpdateReceipt{
		Version: 1, HelperID: helperID, ReservationID: helperID, State: "installing", CreatedAt: time.Now(),
		Job: serviceapi.AgentUpdateJob{ID: "job-1", Version: 1, Attempt: 1, NetworkID: "net-a", NodeID: "node-a", ReleaseTag: "v1.2.3", OS: runtime.GOOS, Arch: runtime.GOARCH, ArtifactSHA256: digest, State: "downloading", ExpiresAt: time.Now().Add(time.Hour), QueuedAt: time.Now(), ClaimedAt: time.Now(), UpdatedAt: time.Now()},
	}
	worker := &managedUpdateWorker{stateDir: stateDir, networkID: "net-a", nodeID: "node-a"}
	if err := worker.writeReceipt(receipt); err != nil {
		t.Fatal(err)
	}
	path := worker.receiptPath()
	if _, err := loadManagedUpdateReceipt(path, helperID, "v1.2.3", digest); err != nil {
		t.Fatalf("valid helper receipt rejected: %v", err)
	}
	for _, test := range []struct {
		name, path, id, tag, digest string
	}{
		{name: "wrong helper id", path: path, id: "fedcba9876543210fedcba98", tag: "v1.2.3", digest: digest},
		{name: "wrong version", path: path, id: helperID, tag: "v1.2.4", digest: digest},
		{name: "wrong digest", path: path, id: helperID, tag: "v1.2.3", digest: "sha256:" + string(make([]byte, 64))},
		{name: "outside managed directory", path: filepath.Join(stateDir, "receipt.json"), id: helperID, tag: "v1.2.3", digest: digest},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := loadManagedUpdateReceipt(test.path, test.id, test.tag, test.digest); err == nil {
				t.Fatal("invalid helper receipt was accepted")
			}
		})
	}
}

func TestManagedUpdateReceiptCleanupPreservesReplacementJob(t *testing.T) {
	stateDir := t.TempDir()
	managedDir := filepath.Join(stateDir, "managed")
	if err := os.Mkdir(managedDir, 0700); err != nil {
		t.Fatal(err)
	}
	fixture := newSelfUpdateFixture(t, false)
	worker := &managedUpdateWorker{stateDir: stateDir, networkID: "net-a", nodeID: "node-a", installDir: fixture.install}
	first := testManagedUpdateReceipt("job-first")
	second := testManagedUpdateReceipt("job-second")
	if err := worker.writeReceipt(first); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(second)
	if err != nil {
		t.Fatal(err)
	}
	if err := installstate.WritePrivate(worker.receiptPath(), append(data, '\n')); err != nil {
		t.Fatal(err)
	}
	if err := worker.removeManagedUpdateReceipt(worker.receiptPath(), first.Job.ID); err != nil {
		t.Fatal(err)
	}
	current, err := loadManagedUpdateReceipt(worker.receiptPath(), second.HelperID, "v1.2.3", second.Job.ArtifactSHA256)
	if err != nil || current.Job.ID != second.Job.ID {
		t.Fatalf("replacement receipt = %+v, %v; want %s", current, err, second.Job.ID)
	}
}

func TestManagedUpdateClaimBindingFailureRetainsReportReceipt(t *testing.T) {
	stateDir := t.TempDir()
	managedDir := filepath.Join(stateDir, "managed")
	if err := os.Mkdir(managedDir, 0700); err != nil {
		t.Fatal(err)
	}
	fixture := newSelfUpdateFixture(t, false)
	worker := &managedUpdateWorker{stateDir: stateDir, networkID: "net-a", nodeID: "node-a", installDir: fixture.install}
	const ownerID = "0123456789abcdef01234567"
	job := testManagedUpdateReceipt("job-claimed").Job
	job.Attempt = 2
	if reserved, err := worker.reserveInstallationUpdate(ownerID); err != nil || !reserved {
		t.Fatalf("reserve update = %t, %v", reserved, err)
	}
	lock, err := installstate.Lock(fixture.install)
	if err != nil {
		t.Fatal(err)
	}
	fake := &managedUpdateAPIFake{err: errors.New("report temporarily unavailable")}
	if err := worker.bindClaimedUpdateWithin(context.Background(), ownerID, job, fake, ed25519.PrivateKey{}, 20*time.Millisecond); err == nil {
		t.Fatal("claim binding unexpectedly succeeded under a held inventory lock")
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	if len(fake.reports) != 1 || fake.reports[0].State != "failed" || fake.reports[0].Attempt != job.Attempt {
		t.Fatalf("fallback failure report = %#v", fake.reports)
	}
	data, err := os.ReadFile(worker.receiptPath())
	if err != nil {
		t.Fatalf("claimed job receipt was not retained: %v", err)
	}
	var receipt managedUpdateReceipt
	if err := json.Unmarshal(data, &receipt); err != nil || receipt.Job.ID != job.ID || receipt.HelperError != "update_handoff_failed" {
		t.Fatalf("retained claim receipt = %+v, %v", receipt, err)
	}
}

func testManagedUpdateReceipt(jobID string) managedUpdateReceipt {
	const helperID = "0123456789abcdef01234567"
	return managedUpdateReceipt{
		Version: 1, HelperID: helperID, ReservationID: helperID, State: "downloading", CreatedAt: time.Now(),
		Job: serviceapi.AgentUpdateJob{ID: jobID, Version: 1, Attempt: 1, NetworkID: "net-a", NodeID: "node-a", ReleaseTag: "v1.2.3", OS: runtime.GOOS, Arch: runtime.GOARCH, ArtifactSHA256: "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789", State: "downloading", ExpiresAt: time.Now().Add(time.Hour), QueuedAt: time.Now(), ClaimedAt: time.Now(), UpdatedAt: time.Now()},
	}
}

func TestWaitForWindowsManagedUpdateRequiresCommittedResult(t *testing.T) {
	fixture := newSelfUpdateFixture(t, false)
	inv, err := installstate.Load(fixture.install)
	if err != nil {
		t.Fatal(err)
	}
	resultPath := filepath.Join(inv.LockDir, "managed-update.result.json")
	writeResult := func(result windowsUpdateResult) {
		t.Helper()
		data, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		if err := installstate.WritePrivate(resultPath, append(data, '\n')); err != nil {
			t.Fatal(err)
		}
	}
	writeResult(windowsUpdateResult{State: "pending", HelperReady: true})
	done := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	go func() { done <- waitForWindowsManagedUpdate(ctx, fixture.install, resultPath, "v1.2.3") }()
	time.Sleep(150 * time.Millisecond)
	writeResult(windowsUpdateResult{State: "updated", UpdatedVersion: "v1.2.3"})
	if err := <-done; err != nil {
		t.Fatalf("committed update was rejected: %v", err)
	}
	writeResult(windowsUpdateResult{State: "pending", Message: "recovery pending"})
	if err := waitForWindowsManagedUpdate(context.Background(), fixture.install, resultPath, "v1.2.3"); err == nil {
		t.Fatal("accepted a Windows update with rollback recovery pending")
	}
}

func TestQuoteWindowsCommandArgPreservesWhitespaceAndQuotes(t *testing.T) {
	for _, value := range []string{`C:\Program Files\Peerimeter\peerimeter-agent.exe`, `C:\path with space\`, `C:\some\"quoted"\path`} {
		quoted := quoteWindowsCommandArg(value)
		if len(quoted) < 2 || quoted[0] != '"' || quoted[len(quoted)-1] != '"' {
			t.Errorf("quoteWindowsCommandArg(%q) = %q", value, quoted)
		}
	}
}
