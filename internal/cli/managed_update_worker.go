package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/installstate"
	"github.com/peerimeter/peerimeter-agent/internal/revocation"
	"github.com/peerimeter/peerimeter-agent/internal/serviceapi"
)

const managedUpdatePollInterval = 30 * time.Second
const managedUpdateClaimLockName = ".agent-update-claim.lock"

var errManagedUpdateClaimLocked = errors.New("managed update claim is already active")

var managedUpdateStableTag = regexp.MustCompile(`^v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$`)
var managedUpdateSafeError = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
var managedUpdateRunnerID = regexp.MustCompile(`^[0-9a-f]{24}$`)

func newManagedUpdateRunnerID() (string, error) {
	var id [12]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", errors.New("could not create managed update helper identity")
	}
	return hex.EncodeToString(id[:]), nil
}

type managedUpdateReceipt struct {
	Version        int                       `json:"version"`
	Job            serviceapi.AgentUpdateJob `json:"job"`
	State          string                    `json:"state"`
	CreatedAt      time.Time                 `json:"created_at"`
	HelperFinished bool                      `json:"helper_finished,omitempty"`
	HelperError    string                    `json:"helper_error,omitempty"`
	HelperID       string                    `json:"helper_id,omitempty"`
}

type managedUpdateAPI interface {
	ClaimAgentUpdate(context.Context, string, string, string, string, ed25519.PrivateKey) (*serviceapi.AgentUpdateJob, error)
	ReportAgentUpdate(context.Context, string, string, serviceapi.AgentUpdateReport, ed25519.PrivateKey) error
}

type managedUpdateWorker struct {
	client       managedUpdateAPI
	networkID    string
	nodeID       string
	stateDir     string
	keyPath      string
	installDir   string
	serviceMode  bool
	privateKey   ed25519.PrivateKey
	privateKeyOK bool
}

func (w *managedUpdateWorker) run(ctx context.Context) {
	if !managedAgentUpdateCapability(w.serviceMode) {
		return
	}
	if err := w.recoverReceipt(ctx); err != nil {
		slog.Warn("managed agent update recovery failed", "network_id", w.networkID, "error", err)
	}
	ticker := time.NewTicker(managedUpdatePollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := w.poll(ctx); err != nil && ctx.Err() == nil {
				slog.Warn("managed agent update poll failed", "network_id", w.networkID, "error", err)
			}
		}
	}
}

func (w *managedUpdateWorker) private() (ed25519.PrivateKey, error) {
	if w.privateKeyOK {
		return w.privateKey, nil
	}
	key, err := revocation.LoadPrivateKey(w.keyPath)
	if err != nil {
		return nil, errors.New("managed update signing key is unavailable")
	}
	w.privateKey, w.privateKeyOK = key, true
	return key, nil
}

func (w *managedUpdateWorker) poll(ctx context.Context) error {
	claimLock, err := w.acquireClaimLock()
	if err != nil {
		if errors.Is(err, errManagedUpdateClaimLocked) {
			return nil
		}
		return err
	}
	defer claimLock()
	if _, err := os.Lstat(w.receiptPath()); err == nil {
		return w.recoverReceipt(ctx)
	} else if !errors.Is(err, os.ErrNotExist) {
		return errors.New("cannot inspect pending managed update receipt")
	}
	key, err := w.private()
	if err != nil {
		return err
	}
	requestCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	job, err := w.client.ClaimAgentUpdate(requestCtx, w.networkID, w.nodeID, runtime.GOOS, runtime.GOARCH, key)
	cancel()
	if err != nil || job == nil {
		return err
	}
	// The receipt is durable before the OS runner is scheduled. A restarted
	// daemon can therefore reconcile the job even if scheduling kills this one.
	receipt := managedUpdateReceipt{Version: 1, Job: *job, State: "downloading", CreatedAt: time.Now().UTC()}
	if !w.validReceipt(receipt) {
		return errors.New("service returned an invalid managed update job")
	}
	if err := w.writeReceipt(receipt); err != nil {
		return err
	}
	if err := w.report(ctx, receipt, "installing", "", ""); err != nil {
		slog.Warn("managed agent update status report failed", "network_id", w.networkID, "state", "installing", "error", err)
	}
	receipt.State = "installing"
	if err := w.writeReceipt(receipt); err != nil {
		return err
	}
	id, err := newManagedUpdateRunnerID()
	if err != nil {
		return err
	}
	receipt.HelperID = id
	if err := w.writeReceipt(receipt); err != nil {
		return err
	}
	if err := scheduleManagedAgentUpdate(w.installDir, w.receiptPath(), job.ReleaseTag, job.ArtifactSHA256, id); err != nil {
		receipt.HelperFinished = true
		receipt.HelperError = "update_helper_unavailable"
		if writeErr := w.writeReceipt(receipt); writeErr != nil {
			return errors.Join(err, writeErr)
		}
		if reportErr := w.report(ctx, receipt, "failed", receipt.HelperError, ""); reportErr == nil {
			_ = os.Remove(w.receiptPath())
		} else {
			return errors.Join(err, reportErr)
		}
		return fmt.Errorf("schedule managed update helper: %w", err)
	}
	return nil
}

func (w *managedUpdateWorker) acquireClaimLock() (func(), error) {
	managedDir := filepath.Join(w.stateDir, "managed")
	if err := installstate.CheckDirectory(managedDir); err != nil {
		return nil, errors.New("managed update state directory is unsafe")
	}
	path := filepath.Join(managedDir, managedUpdateClaimLockName)
	for attempt := 0; attempt < 2; attempt++ {
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err == nil {
			_, writeErr := fmt.Fprintf(file, "%d %s\n", os.Getpid(), time.Now().UTC().Format(time.RFC3339Nano))
			syncErr := file.Sync()
			closeErr := file.Close()
			if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
				_ = os.Remove(path)
				return nil, errors.New("cannot persist managed update claim lock")
			}
			return func() { _ = os.Remove(path) }, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, errors.New("cannot acquire managed update claim lock")
		}
		info, statErr := os.Stat(path)
		if statErr != nil || time.Since(info.ModTime()) < 5*time.Minute {
			return nil, errManagedUpdateClaimLocked
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("cannot clear stale managed update claim lock")
		}
	}
	return nil, errManagedUpdateClaimLocked
}

func (w *managedUpdateWorker) recoverReceipt(ctx context.Context) error {
	path := w.receiptPath()
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return errors.New("cannot inspect pending managed update receipt")
	}
	if err := installstate.CheckPrivateFile(path); err != nil {
		return errors.New("pending managed update receipt is unsafe")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var receipt managedUpdateReceipt
	if err := json.Unmarshal(data, &receipt); err != nil || !w.validReceipt(receipt) {
		return errors.New("pending managed update receipt is invalid")
	}
	key, err := w.private()
	if err != nil {
		return err
	}
	if Version == receipt.Job.ReleaseTag {
		if err := w.report(ctx, receipt, "succeeded", "", Version); err != nil {
			return err
		}
		return os.Remove(path)
	}
	if receipt.HelperFinished {
		safeError := receipt.HelperError
		if !managedUpdateSafeError.MatchString(safeError) || safeError == "" {
			safeError = "update_failed"
		}
		if err := w.client.ReportAgentUpdate(ctx, w.networkID, w.nodeID, serviceapi.AgentUpdateReport{JobID: receipt.Job.ID, ReleaseTag: receipt.Job.ReleaseTag, State: "failed", SafeError: safeError}, key); err != nil {
			return err
		}
		return os.Remove(path)
	}
	if time.Now().Before(receipt.Job.ExpiresAt) {
		return nil
	}
	if err := w.client.ReportAgentUpdate(ctx, w.networkID, w.nodeID, serviceapi.AgentUpdateReport{JobID: receipt.Job.ID, ReleaseTag: receipt.Job.ReleaseTag, State: "failed", SafeError: "update_not_applied"}, key); err != nil {
		return err
	}
	return os.Remove(path)
}

func (w *managedUpdateWorker) validReceipt(receipt managedUpdateReceipt) bool {
	job := receipt.Job
	return receipt.Version == 1 && job.Version == 1 && job.NetworkID == w.networkID && job.NodeID == w.nodeID &&
		config.ValidIdentifier(job.ID) && managedUpdateStableTag.MatchString(job.ReleaseTag) && job.OS == runtime.GOOS && job.Arch == runtime.GOARCH && job.State == "downloading" &&
		validUpdateArtifactDigest(job.ArtifactSHA256) && !job.ExpiresAt.IsZero() && !job.QueuedAt.IsZero() && !job.ClaimedAt.IsZero() && !job.UpdatedAt.IsZero() &&
		(receipt.HelperError == "" || managedUpdateSafeError.MatchString(receipt.HelperError)) && (receipt.HelperID == "" || managedUpdateRunnerID.MatchString(receipt.HelperID))
}

func validUpdateArtifactDigest(value string) bool {
	if len(value) != len("sha256:")+hex.EncodedLen(32) || value[:len("sha256:")] != "sha256:" {
		return false
	}
	_, err := hex.DecodeString(value[len("sha256:"):])
	return err == nil
}

func (w *managedUpdateWorker) report(ctx context.Context, receipt managedUpdateReceipt, state, safeError, resultVersion string) error {
	key, err := w.private()
	if err != nil {
		return err
	}
	return w.client.ReportAgentUpdate(ctx, w.networkID, w.nodeID, serviceapi.AgentUpdateReport{
		JobID: receipt.Job.ID, ReleaseTag: receipt.Job.ReleaseTag, State: state,
		SafeError: safeError, ResultVersion: resultVersion,
	}, key)
}

func (w *managedUpdateWorker) receiptPath() string {
	return filepath.Join(w.stateDir, "managed", w.networkID+".update-job.json")
}

func (w *managedUpdateWorker) writeReceipt(receipt managedUpdateReceipt) error {
	data, err := json.Marshal(receipt)
	if err != nil {
		return errors.New("cannot encode managed update receipt")
	}
	if err := installstate.WritePrivate(w.receiptPath(), append(data, '\n')); err != nil {
		return errors.New("cannot securely save managed update receipt")
	}
	return nil
}
