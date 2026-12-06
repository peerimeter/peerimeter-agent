package cli

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/installstate"
	"github.com/peerimeter/peerimeter-agent/internal/revocation"
	"github.com/peerimeter/peerimeter-agent/internal/serviceapi"
)

type managedUpdateAPIFake struct {
	reports []serviceapi.AgentUpdateReport
}

func (fake *managedUpdateAPIFake) ClaimAgentUpdate(context.Context, string, string, string, string, ed25519.PrivateKey) (*serviceapi.AgentUpdateJob, error) {
	return nil, nil
}

func (fake *managedUpdateAPIFake) ReportAgentUpdate(_ context.Context, _, _ string, report serviceapi.AgentUpdateReport, _ ed25519.PrivateKey) error {
	fake.reports = append(fake.reports, report)
	return nil
}

func TestManagedUpdateClaimLockPreventsDuplicateHelpers(t *testing.T) {
	stateDir := t.TempDir()
	managedDir := filepath.Join(stateDir, "managed")
	if err := os.Mkdir(managedDir, 0700); err != nil {
		t.Fatal(err)
	}
	worker := &managedUpdateWorker{stateDir: stateDir}
	firstRelease, err := worker.acquireClaimLock()
	if err != nil {
		t.Fatal(err)
	}
	defer firstRelease()
	if _, err := worker.acquireClaimLock(); !errors.Is(err, errManagedUpdateClaimLocked) {
		t.Fatalf("second claim lock error = %v, want locked", err)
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
	worker := &managedUpdateWorker{client: fake, networkID: "net-a", nodeID: "node-a", stateDir: stateDir, keyPath: keyPath}
	receipt := managedUpdateReceipt{
		Version: 1,
		Job: serviceapi.AgentUpdateJob{
			ID: "job-1", Version: 1, NetworkID: "net-a", NodeID: "node-a", ReleaseTag: "v1.2.3",
			OS: runtime.GOOS, Arch: runtime.GOARCH, ArtifactSHA256: "sha256:" + "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
			State: "downloading", ExpiresAt: time.Now().Add(time.Hour), QueuedAt: time.Now(), ClaimedAt: time.Now(), UpdatedAt: time.Now(),
		},
		State: "installing", CreatedAt: time.Now(), HelperFinished: true, HelperError: "update_failed", HelperID: "0123456789abcdef01234567",
	}
	if err := installstate.WritePrivate(worker.receiptPath(), []byte("{}\n")); err != nil {
		t.Fatal(err)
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

func TestManagedUpdateHelperReceiptBindsPathTagDigestAndID(t *testing.T) {
	stateDir := t.TempDir()
	managedDir := filepath.Join(stateDir, "managed")
	if err := os.Mkdir(managedDir, 0700); err != nil {
		t.Fatal(err)
	}
	const digest = "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	const helperID = "0123456789abcdef01234567"
	receipt := managedUpdateReceipt{
		Version: 1, HelperID: helperID, State: "installing", CreatedAt: time.Now(),
		Job: serviceapi.AgentUpdateJob{ID: "job-1", Version: 1, NetworkID: "net-a", NodeID: "node-a", ReleaseTag: "v1.2.3", OS: runtime.GOOS, Arch: runtime.GOARCH, ArtifactSHA256: digest, State: "downloading", ExpiresAt: time.Now().Add(time.Hour), QueuedAt: time.Now(), ClaimedAt: time.Now(), UpdatedAt: time.Now()},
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

func TestQuoteWindowsCommandArgPreservesWhitespaceAndQuotes(t *testing.T) {
	for _, value := range []string{`C:\Program Files\Peerimeter\peerimeter-agent.exe`, `C:\path with space\`, `C:\some\"quoted"\path`} {
		quoted := quoteWindowsCommandArg(value)
		if len(quoted) < 2 || quoted[0] != '"' || quoted[len(quoted)-1] != '"' {
			t.Errorf("quoteWindowsCommandArg(%q) = %q", value, quoted)
		}
	}
}
