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
	"strings"
	"sync"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
	"github.com/peerimeter/peerimeter-agent/internal/ifname"
	"github.com/peerimeter/peerimeter-agent/internal/installstate"
	"github.com/peerimeter/peerimeter-agent/internal/local"
	"github.com/peerimeter/peerimeter-agent/internal/maintenance"
	"github.com/peerimeter/peerimeter-agent/internal/paths"
	"github.com/peerimeter/peerimeter-agent/internal/revocation"
	"github.com/peerimeter/peerimeter-agent/internal/serviceapi"
)

const managedUpdatePollInterval = 30 * time.Second
const managedUpdateClaimLockName = ".agent-update-claim.lock"
const managedUpdateReceiptLockPrefix = ".agent-update-receipt-"
const managedUpdateReservationName = ".agent-update-reservation.json"
const managedUpdateAbandonedReservationTTL = 25 * time.Hour

var errManagedUpdateClaimLocked = errors.New("managed update claim is already active")
var errManagedUpdateReservationOwnershipChanged = errors.New("installation update reservation ownership changed")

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

type managedUpdateMaintenance struct {
	Mode                     string     `json:"mode,omitempty"`
	ConfigPath               string     `json:"config_path"`
	InterfaceName            string     `json:"interface_name"`
	MaintenanceIP            string     `json:"maintenance_ip,omitempty"`
	MainMeshIP               string     `json:"main_mesh_ip,omitempty"`
	BastionNodeID            string     `json:"bastion_node_id"`
	BastionMaintPublicKey    string     `json:"bastion_maint_public_key"`
	BastionMainPublicKey     string     `json:"bastion_main_public_key"`
	MainInterfaceName        string     `json:"main_interface_name"`
	RetainOnSuccess          bool       `json:"retain_on_success,omitempty"`
	MaintenanceLastHandshake *time.Time `json:"maintenance_last_handshake_at,omitempty"`
	MainLastHandshake        *time.Time `json:"main_last_handshake_at,omitempty"`
}

type managedUpdateReceipt struct {
	Version        int                       `json:"version"`
	Job            serviceapi.AgentUpdateJob `json:"job"`
	State          string                    `json:"state"`
	CreatedAt      time.Time                 `json:"created_at"`
	HelperFinished bool                      `json:"helper_finished,omitempty"`
	HelperError    string                    `json:"helper_error,omitempty"`
	HelperID       string                    `json:"helper_id,omitempty"`
	ReservationID  string                    `json:"reservation_id,omitempty"`
	Maintenance    *managedUpdateMaintenance `json:"maintenance,omitempty"`
}

type managedUpdateReservation struct {
	Version   int       `json:"version"`
	OwnerID   string    `json:"owner_id"`
	NetworkID string    `json:"network_id"`
	NodeID    string    `json:"node_id"`
	StateDir  string    `json:"state_dir"`
	JobID     string    `json:"job_id,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
	Terminal  bool      `json:"terminal,omitempty"`
}

type managedUpdateAPI interface {
	ClaimAgentUpdate(context.Context, string, string, string, string, ed25519.PrivateKey) (*serviceapi.AgentUpdateJob, error)
	ReportAgentUpdate(context.Context, string, string, serviceapi.AgentUpdateReport, ed25519.PrivateKey) error
}

type managedUpdateClientSlot struct {
	mu     sync.RWMutex
	client managedUpdateAPI
}

func (slot *managedUpdateClientSlot) load() managedUpdateAPI {
	if slot == nil {
		return nil
	}
	slot.mu.RLock()
	defer slot.mu.RUnlock()
	return slot.client
}

func (slot *managedUpdateClientSlot) store(client managedUpdateAPI) {
	slot.mu.Lock()
	slot.client = client
	slot.mu.Unlock()
}

type managedUpdateWorker struct {
	clients      *managedUpdateClientSlot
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
	if err := w.recoverStartupReceipt(ctx); err != nil {
		slog.Warn("could not recover the previous managed agent update; check service status before retrying", "network_id", w.networkID, "error", err)
	}
	ticker := time.NewTicker(managedUpdatePollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := w.poll(ctx); err != nil && ctx.Err() == nil {
				slog.Warn("could not check for managed agent updates; the agent will retry", "network_id", w.networkID, "error", err)
			}
		}
	}
}

func (w *managedUpdateWorker) recoverStartupReceipt(ctx context.Context) error {
	if _, err := os.Lstat(w.receiptPath()); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return errors.New("cannot inspect pending managed update receipt")
	}
	claimLock, err := w.acquireClaimLock()
	if errors.Is(err, errManagedUpdateClaimLocked) {
		return nil
	}
	if err != nil {
		return err
	}
	defer claimLock()
	return w.recoverReceipt(ctx)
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
	if err := w.recoverInstallationUpdate(ctx); err != nil {
		return err
	}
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
	ownerID, err := newManagedUpdateRunnerID()
	if err != nil {
		return err
	}
	reserved, err := w.reserveInstallationUpdate(ownerID)
	if err != nil || !reserved {
		return err
	}
	keepReservation := false
	defer func() {
		if !keepReservation {
			_ = w.removeInstallationReservation(ownerID)
		}
	}()
	key, err := w.private()
	if err != nil {
		return err
	}
	client := w.clients.load()
	if client == nil {
		return errors.New("managed update service client is unavailable")
	}
	requestCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	job, err := client.ClaimAgentUpdate(requestCtx, w.networkID, w.nodeID, runtime.GOOS, runtime.GOARCH, key)
	cancel()
	if err != nil || job == nil {
		return err
	}
	// The receipt is durable before the OS runner is scheduled. A restarted
	// daemon can therefore reconcile the job even if scheduling kills this one.
	receipt := managedUpdateReceipt{Version: 1, Job: *job, State: "downloading", CreatedAt: time.Now().UTC(), HelperID: ownerID, ReservationID: ownerID}
	if !w.validReceipt(receipt) {
		return errors.New("service returned an invalid managed update job")
	}
	if err := w.bindClaimedUpdate(ctx, ownerID, *job, client, key); err != nil {
		return err
	}
	keepReservation = true
	if job.ProtectionMode == "maintenance_tunnel" || job.ProtectionMode == "maintenance_ssh" {
		if err := w.prepareMaintenanceTunnel(ctx, client, key, &receipt); err != nil {
			keepReservation = false
			_ = w.releaseInstallationReservation(receipt)
			return err
		}
	}
	if err := w.publishManagedUpdateReceipt(ownerID, receipt); err != nil {
		receipt.HelperFinished = true
		receipt.HelperError = "update_handoff_failed"
		if writeErr := w.publishManagedUpdateFailureReceipt(ownerID, receipt); writeErr != nil {
			return errors.Join(err, writeErr)
		}
		finalCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		return errors.Join(err, w.finishManagedUpdateReceipt(finalCtx, w.receiptPath(), &receipt, "failed", receipt.HelperError, ""))
	}
	if err := scheduleManagedAgentUpdate(w.installDir, w.receiptPath(), job.ReleaseTag, job.ArtifactSHA256, ownerID); err != nil {
		receipt.HelperFinished = true
		receipt.HelperError = "update_helper_unavailable"
		if writeErr := w.writeReceipt(receipt); writeErr != nil {
			return errors.Join(err, writeErr)
		}
		finalCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if finishErr := w.finishManagedUpdateReceipt(finalCtx, w.receiptPath(), &receipt, "failed", receipt.HelperError, ""); finishErr != nil {
			return errors.Join(err, finishErr)
		}
		return fmt.Errorf("schedule managed update helper: %w", err)
	}
	return nil
}

func (w *managedUpdateWorker) bindClaimedUpdate(ctx context.Context, ownerID string, job serviceapi.AgentUpdateJob, client managedUpdateAPI, key ed25519.PrivateKey) error {
	return w.bindClaimedUpdateWithin(ctx, ownerID, job, client, key, 5*time.Second)
}

func (w *managedUpdateWorker) bindClaimedUpdateWithin(ctx context.Context, ownerID string, job serviceapi.AgentUpdateJob, client managedUpdateAPI, key ed25519.PrivateKey, retryFor time.Duration) error {
	deadline := time.Now().Add(retryFor)
	var bindErr error
	for {
		bindErr = w.updateInstallationReservation(ownerID, job)
		if bindErr == nil || !errors.Is(bindErr, installstate.ErrLockBusy) || time.Now().After(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	if bindErr == nil {
		return nil
	}
	// The service has consumed this attempt. Persist enough local state to retry
	// its failure report even if the service is temporarily unreachable.
	receipt := managedUpdateReceipt{Version: 1, Job: job, State: "downloading", CreatedAt: time.Now().UTC(), HelperFinished: true, HelperError: "update_handoff_failed", HelperID: ownerID, ReservationID: ownerID}
	if !w.validReceipt(receipt) {
		return errors.Join(errors.New("service returned an invalid managed update job"), bindErr)
	}
	if err := w.writeReceipt(receipt); err != nil {
		return errors.Join(bindErr, err)
	}
	reportCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := client.ReportAgentUpdate(reportCtx, w.networkID, w.nodeID, serviceapi.AgentUpdateReport{
		JobID: job.ID, Attempt: job.Attempt, ReleaseTag: job.ReleaseTag, State: "failed", SafeError: receipt.HelperError,
	}, key); err != nil {
		return errors.Join(bindErr, err)
	}
	return errors.Join(bindErr, w.removeManagedUpdateReceipt(w.receiptPath(), job.ID))
}

func (w *managedUpdateWorker) recoverInstallationUpdate(ctx context.Context) error {
	inv, err := installstate.Load(w.installDir)
	if err != nil {
		return err
	}
	reservationPath := filepath.Join(inv.LockDir, managedUpdateReservationName)
	if _, err := os.Lstat(reservationPath); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return errors.New("cannot inspect installation update reservation")
	}
	var reservation managedUpdateReservation
	err = w.withInstallationLock(func(_ installstate.Inventory, path string) error {
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			return nil
		} else if err != nil {
			return errors.New("cannot inspect installation update reservation")
		}
		var err error
		reservation, err = readManagedUpdateReservation(path)
		return err
	})
	if err != nil || reservation.OwnerID == "" || reservation.NetworkID == w.networkID {
		return err
	}
	receiptExists, err := managedUpdateReceiptExists(reservation.StateDir, reservation.NetworkID)
	if err != nil || !receiptExists {
		return err
	}
	stateDir := reservation.StateDir
	keyPath := filepath.Join(stateDir, "managed", reservation.NetworkID+".revoke")
	if _, keyErr := revocation.LoadPrivateKey(keyPath); keyErr != nil {
		return w.recoverOrphanedUpdateWithoutCredentials(reservation, keyErr, true)
	}
	client, err := managedServiceClient(serviceConfigOptions{networkID: reservation.NetworkID}, paths.Layout{StateDir: stateDir})
	if err != nil {
		return w.recoverOrphanedUpdateWithoutCredentials(reservation, err, false)
	}
	worker := &managedUpdateWorker{
		clients: &managedUpdateClientSlot{client: client}, networkID: reservation.NetworkID, nodeID: reservation.NodeID,
		stateDir: stateDir, keyPath: keyPath, installDir: w.installDir,
		serviceMode: true,
	}
	claimLock, err := worker.acquireClaimLock()
	if errors.Is(err, errManagedUpdateClaimLocked) {
		return nil
	}
	if err != nil {
		return err
	}
	defer claimLock()
	return worker.recoverReceipt(ctx)
}

func (w *managedUpdateWorker) recoverOrphanedUpdateWithoutCredentials(reservation managedUpdateReservation, credentialErr error, keyUnreadable bool) error {
	worker := &managedUpdateWorker{
		networkID: reservation.NetworkID, nodeID: reservation.NodeID, stateDir: reservation.StateDir, installDir: w.installDir,
	}
	claimLock, err := worker.acquireClaimLock()
	if errors.Is(err, errManagedUpdateClaimLocked) {
		return nil
	}
	if err != nil {
		return err
	}
	defer claimLock()
	if err := w.withInstallationLock(func(_ installstate.Inventory, path string) error {
		current, err := readManagedUpdateReservation(path)
		if errors.Is(err, os.ErrNotExist) {
			return errManagedUpdateReservationOwnershipChanged
		}
		if err != nil {
			return err
		}
		if current.OwnerID != reservation.OwnerID || current.NetworkID != reservation.NetworkID || current.JobID != reservation.JobID {
			return errManagedUpdateReservationOwnershipChanged
		}
		return nil
	}); err != nil {
		if errors.Is(err, errManagedUpdateReservationOwnershipChanged) {
			return nil
		}
		return err
	}
	receiptPath := filepath.Join(reservation.StateDir, "managed", reservation.NetworkID+".update-job.json")
	if err := installstate.CheckPrivateFile(receiptPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return w.releaseAbandonedReservation(reservation, false)
		}
		return err
	}
	data, err := os.ReadFile(receiptPath)
	if err != nil {
		return err
	}
	var receipt managedUpdateReceipt
	if err := json.Unmarshal(data, &receipt); err != nil || receipt.Version != 1 || receipt.Job.ID != reservation.JobID || receipt.Job.NetworkID != reservation.NetworkID || receipt.Job.NodeID != reservation.NodeID || receipt.ReservationID != reservation.OwnerID {
		return errors.New("orphaned managed update receipt does not match its reservation")
	}
	if !receipt.HelperFinished && time.Now().Before(receipt.Job.ExpiresAt) {
		slog.Warn("managed update recovery is waiting for the current job to finish or expire; no new update will start yet", "network_id", reservation.NetworkID, "credential_error", credentialErr)
		return nil
	}
	jobState := "finished or expired"
	if !receipt.HelperFinished {
		jobState = "expired"
	}
	if keyUnreadable {
		slog.Warn("cleaning up a managed update job because the local revocation signing key is unreadable; inspect or restore the revocation key, or leave --local-only and rejoin", "network_id", reservation.NetworkID, "job_state", jobState, "credential_error", credentialErr)
	} else {
		slog.Warn("cleaning up a managed update job because its credential is unavailable; reauthorize the network before its next update", "network_id", reservation.NetworkID, "job_state", jobState, "credential_error", credentialErr)
	}
	runnerLock, err := lockManagedUpdateRunner(receiptPath, receipt.HelperID)
	if errors.Is(err, installstate.ErrLockBusy) {
		return nil
	}
	if err != nil {
		return err
	}
	defer runnerLock.Close()
	latest, err := readManagedUpdateReceiptFile(receiptPath)
	if err != nil {
		return err
	}
	if !worker.validReceipt(latest) || latest.Job.ID != receipt.Job.ID || latest.HelperID != receipt.HelperID || latest.Job.ReleaseTag != receipt.Job.ReleaseTag || latest.Job.ArtifactSHA256 != receipt.Job.ArtifactSHA256 {
		return errors.New("orphaned managed update receipt changed during cleanup")
	}
	if !latest.HelperFinished && time.Now().Before(latest.Job.ExpiresAt) {
		return nil
	}
	if err := worker.removeManagedUpdateReceipt(receiptPath, latest.Job.ID); err != nil {
		return err
	}
	return w.releaseAbandonedReservation(reservation, latest.HelperFinished)
}

func (w *managedUpdateWorker) releaseAbandonedReservation(reservation managedUpdateReservation, terminal bool) error {
	return w.withInstallationLock(func(_ installstate.Inventory, path string) error {
		current, err := readManagedUpdateReservation(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if current.OwnerID != reservation.OwnerID || current.NetworkID != reservation.NetworkID || current.JobID != reservation.JobID {
			return nil
		}
		if !terminal && !current.Terminal && time.Now().Before(current.ExpiresAt) {
			return nil
		}
		return os.Remove(path)
	})
}

func (w *managedUpdateWorker) acquireClaimLock() (func(), error) {
	managedDir := filepath.Join(w.stateDir, "managed")
	if err := installstate.CheckDirectory(managedDir); err != nil {
		return nil, errors.New("managed update state directory is unsafe")
	}
	path := filepath.Join(managedDir, managedUpdateClaimLockName)
	ownerID, err := newManagedUpdateRunnerID()
	if err != nil {
		return nil, err
	}
	created := false
	err = w.withInstallationLock(func(_ installstate.Inventory, _ string) error {
		for attempt := 0; attempt < 2; attempt++ {
			_, err := os.Lstat(path)
			if errors.Is(err, os.ErrNotExist) {
				if err := installstate.WritePrivate(path, []byte(ownerID+"\n")); err != nil {
					return errors.New("cannot persist managed update claim lock")
				}
				created = true
				return nil
			}
			if err != nil {
				return errors.New("cannot acquire managed update claim lock")
			}
			if err := installstate.CheckPrivateFile(path); err != nil {
				return errors.New("managed update claim lock is unsafe")
			}
			info, statErr := os.Stat(path)
			if statErr != nil || time.Since(info.ModTime()) < 5*time.Minute {
				return errManagedUpdateClaimLocked
			}
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return errors.New("cannot clear stale managed update claim lock")
			}
		}
		return errManagedUpdateClaimLocked
	})
	if err != nil || !created {
		return nil, err
	}
	release := func() {
		_ = w.withInstallationLock(func(_ installstate.Inventory, _ string) error {
			if err := installstate.CheckPrivateFile(path); err != nil {
				return nil
			}
			data, err := os.ReadFile(path)
			if err == nil && strings.TrimSpace(string(data)) == ownerID {
				return os.Remove(path)
			}
			return nil
		})
	}
	return release, nil
}

func (w *managedUpdateWorker) reserveInstallationUpdate(ownerID string) (bool, error) {
	if !managedUpdateRunnerID.MatchString(ownerID) {
		return false, errors.New("managed update reservation identity is invalid")
	}
	reserved := false
	err := w.withInstallationLock(func(inv installstate.Inventory, path string) error {
		if _, err := os.Lstat(path); err == nil {
			reservation, readErr := readManagedUpdateReservation(path)
			if readErr != nil {
				return readErr
			}
			stale := reservation.Terminal
			if !stale {
				expiry := reservation.ExpiresAt
				if expiry.IsZero() {
					expiry = reservation.CreatedAt.Add(managedUpdateAbandonedReservationTTL)
				}
				if time.Now().After(expiry) {
					receiptExists, err := managedUpdateReceiptExists(reservation.StateDir, reservation.NetworkID)
					if err != nil {
						return errors.New("cannot inspect reservation receipt before reclaim")
					}
					stale = !receiptExists
				}
			}
			if !stale {
				return nil
			}
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return errors.New("cannot reclaim stale installation update reservation")
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return errors.New("cannot inspect installation update reservation")
		}
		stateDir, err := filepath.Abs(w.stateDir)
		if err != nil {
			return errors.New("cannot resolve managed update state directory")
		}
		reservation := managedUpdateReservation{Version: 1, OwnerID: ownerID, NetworkID: w.networkID, NodeID: w.nodeID, StateDir: stateDir, CreatedAt: time.Now().UTC()}
		data, err := json.Marshal(reservation)
		if err != nil {
			return errors.New("cannot encode installation update reservation")
		}
		if err := installstate.WritePrivate(path, append(data, '\n')); err != nil {
			return errors.New("cannot persist installation update reservation")
		}
		reserved = true
		return nil
	})
	return reserved, err
}

func (w *managedUpdateWorker) updateInstallationReservation(ownerID string, job serviceapi.AgentUpdateJob) error {
	return w.withInstallationLock(func(_ installstate.Inventory, path string) error {
		reservation, err := readManagedUpdateReservation(path)
		if err != nil {
			return err
		}
		if reservation.OwnerID != ownerID || reservation.NetworkID != w.networkID || reservation.NodeID != w.nodeID {
			return errors.New("installation update reservation ownership changed")
		}
		reservation.JobID = job.ID
		reservation.ExpiresAt = job.ExpiresAt
		data, err := json.Marshal(reservation)
		if err != nil {
			return errors.New("cannot encode installation update reservation")
		}
		if err := installstate.WritePrivate(path, append(data, '\n')); err != nil {
			return errors.New("cannot persist installation update reservation")
		}
		return nil
	})
}

func (w *managedUpdateWorker) publishManagedUpdateReceipt(ownerID string, receipt managedUpdateReceipt) error {
	return w.withInstallationLock(func(_ installstate.Inventory, path string) error {
		reservation, err := readManagedUpdateReservation(path)
		if err != nil {
			return err
		}
		if reservation.OwnerID != ownerID || reservation.NetworkID != w.networkID || reservation.NodeID != w.nodeID ||
			reservation.JobID != receipt.Job.ID || time.Now().After(reservation.ExpiresAt) {
			return errors.New("managed update claim expired before helper handoff")
		}
		return w.writeReceipt(receipt)
	})
}

func (w *managedUpdateWorker) publishManagedUpdateFailureReceipt(ownerID string, receipt managedUpdateReceipt) error {
	return w.withInstallationLock(func(_ installstate.Inventory, path string) error {
		reservation, err := readManagedUpdateReservation(path)
		if err != nil {
			return err
		}
		if reservation.OwnerID != ownerID || reservation.NetworkID != w.networkID || reservation.JobID != receipt.Job.ID {
			return errManagedUpdateReservationOwnershipChanged
		}
		return w.writeReceipt(receipt)
	})
}

func (w *managedUpdateWorker) removeInstallationReservation(ownerID string) error {
	return w.withInstallationLock(func(_ installstate.Inventory, path string) error {
		reservation, err := readManagedUpdateReservation(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if reservation.OwnerID != ownerID || reservation.NetworkID != w.networkID {
			return nil
		}
		if reservation.JobID != "" {
			return nil
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return errors.New("cannot release installation update reservation")
		}
		return nil
	})
}

func (w *managedUpdateWorker) releaseInstallationReservation(receipt managedUpdateReceipt) error {
	if !managedUpdateRunnerID.MatchString(receipt.ReservationID) {
		return errors.New("managed update receipt has no valid installation reservation identity")
	}
	return w.withInstallationLock(func(_ installstate.Inventory, path string) error {
		reservation, err := readManagedUpdateReservation(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if reservation.OwnerID != receipt.ReservationID || reservation.NetworkID != receipt.Job.NetworkID || reservation.JobID != receipt.Job.ID {
			return errManagedUpdateReservationOwnershipChanged
		}
		reservation.Terminal = true
		data, err := json.Marshal(reservation)
		if err != nil {
			return errors.New("cannot encode terminal installation update reservation")
		}
		if err := installstate.WritePrivate(path, append(data, '\n')); err != nil {
			return errors.New("cannot persist terminal installation update reservation")
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return errors.New("cannot release terminal installation update reservation")
		}
		return nil
	})
}

func (w *managedUpdateWorker) withInstallationLock(operation func(installstate.Inventory, string) error) error {
	inv, err := installstate.Load(w.installDir)
	if err != nil {
		return diagnostic.WithResource(errors.New("cannot load installation inventory for update reservation"), filepath.Join(w.installDir, installstate.Filename), "operation=read; reason=inventory_unavailable; cause="+err.Error())
	}
	if err := installstate.CheckDirectory(inv.LockDir); err != nil {
		return diagnostic.WithResource(errors.New("installation update lock directory is unsafe"), inv.LockDir, "operation=validate; reason=directory_unavailable")
	}
	lock, err := installstate.Lock(inv.InstallDir)
	if err != nil {
		return err
	}
	path := filepath.Join(inv.LockDir, managedUpdateReservationName)
	operationErr := operation(inv, path)
	return errors.Join(operationErr, lock.Close())
}

func readManagedUpdateReservation(path string) (managedUpdateReservation, error) {
	var reservation managedUpdateReservation
	if err := installstate.CheckPrivateFile(path); err != nil {
		return reservation, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return reservation, err
	}
	if err := json.Unmarshal(data, &reservation); err != nil || reservation.Version != 1 || !managedUpdateRunnerID.MatchString(reservation.OwnerID) ||
		!config.ValidIdentifier(reservation.NetworkID) || !config.ValidIdentifier(reservation.NodeID) || !filepath.IsAbs(reservation.StateDir) || reservation.CreatedAt.IsZero() {
		return managedUpdateReservation{}, errors.New("installation update reservation is invalid")
	}
	return reservation, nil
}

func managedUpdateReceiptExists(stateDir, networkID string) (bool, error) {
	_, err := os.Lstat(filepath.Join(stateDir, "managed", networkID+".update-job.json"))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func readManagedUpdateReceiptFile(path string) (managedUpdateReceipt, error) {
	var receipt managedUpdateReceipt
	if err := installstate.CheckPrivateFile(path); err != nil {
		return receipt, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return receipt, err
	}
	if err := json.Unmarshal(data, &receipt); err != nil {
		return managedUpdateReceipt{}, errors.New("managed update receipt is invalid")
	}
	if receipt.Job.Attempt == 0 {
		receipt.Job.Attempt = 1
		updated, err := json.Marshal(receipt)
		if err != nil || writeManagedUpdateReceipt(path, receipt.Job.ID, append(updated, '\n')) != nil {
			return managedUpdateReceipt{}, errors.New("cannot migrate legacy managed update receipt")
		}
	}
	return receipt, nil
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
	if err := json.Unmarshal(data, &receipt); err != nil {
		return errors.New("pending managed update receipt is invalid")
	}
	legacyAttempt := receipt.Job.Attempt == 0
	if legacyAttempt {
		receipt.Job.Attempt = 1
	}
	if !w.validReceipt(receipt) {
		return errors.New("pending managed update receipt is invalid")
	}
	if legacyAttempt {
		if err := w.writeReceipt(receipt); err != nil {
			return err
		}
	}
	switch receipt.State {
	case "succeeded":
		return w.finishOrAbandonExpiredReceipt(ctx, path, &receipt, "succeeded", "", receipt.Job.ReleaseTag)
	case "failed":
		safeError := receipt.HelperError
		if !managedUpdateSafeError.MatchString(safeError) || safeError == "" {
			safeError = "update_failed"
		}
		return w.finishOrAbandonExpiredReceipt(ctx, path, &receipt, "failed", safeError, "")
	case "rolled_back":
		return w.finishOrAbandonExpiredReceipt(ctx, path, &receipt, "rolled_back", "", "")
	case "maintenance_retained":
		safeError := receipt.HelperError
		if !managedUpdateSafeError.MatchString(safeError) {
			safeError = ""
		}
		return w.finishOrAbandonExpiredReceipt(ctx, path, &receipt, "maintenance_retained", safeError, "")
	}
	if Version == receipt.Job.ReleaseTag && receipt.HelperFinished && receipt.HelperError == "" {
		return w.finishOrAbandonExpiredReceipt(ctx, path, &receipt, "succeeded", "", Version)
	}
	if receipt.HelperFinished {
		state, safeError := managedUpdateHelperFailure(receipt)
		return w.finishOrAbandonExpiredReceipt(ctx, path, &receipt, state, safeError, "")
	}
	if time.Now().Before(receipt.Job.ExpiresAt) {
		return nil
	}
	runnerLock, err := lockManagedUpdateRunner(path, receipt.HelperID)
	if errors.Is(err, installstate.ErrLockBusy) {
		return nil
	}
	if err != nil {
		return err
	}
	defer runnerLock.Close()
	latest, err := readManagedUpdateReceiptFile(path)
	if err != nil {
		return err
	}
	if !w.validReceipt(latest) || latest.Job.ID != receipt.Job.ID || latest.HelperID != receipt.HelperID || latest.Job.ReleaseTag != receipt.Job.ReleaseTag || latest.Job.ArtifactSHA256 != receipt.Job.ArtifactSHA256 {
		return errors.New("managed update receipt changed during recovery")
	}
	receipt = latest
	if receipt.HelperFinished {
		if Version == receipt.Job.ReleaseTag && receipt.HelperError == "" {
			return w.finishOrAbandonExpiredReceipt(ctx, path, &receipt, "succeeded", "", Version)
		}
		state, safeError := managedUpdateHelperFailure(receipt)
		return w.finishOrAbandonExpiredReceipt(ctx, path, &receipt, state, safeError, "")
	}
	return w.finishOrAbandonExpiredReceipt(ctx, path, &receipt, "failed", "update_not_applied", "")
}

func managedUpdateHelperFailure(receipt managedUpdateReceipt) (string, string) {
	if receipt.Maintenance != nil && receipt.HelperError == "maintenance_retained_on_success" {
		return "maintenance_retained", ""
	}
	safeError := receipt.HelperError
	if !managedUpdateSafeError.MatchString(safeError) || safeError == "" {
		safeError = "update_failed"
	}
	if receipt.Maintenance != nil {
		return "maintenance_retained", safeError
	}
	if receipt.HelperError == "rolled_back" {
		return "rolled_back", ""
	}
	return "failed", safeError
}

func (w *managedUpdateWorker) finishOrAbandonExpiredReceipt(ctx context.Context, path string, receipt *managedUpdateReceipt, state, safeError, resultVersion string) error {
	if err := w.finishManagedUpdateReceipt(ctx, path, receipt, state, safeError, resultVersion); err == nil {
		return nil
	} else if time.Now().Before(receipt.Job.ExpiresAt.Add(managedUpdateAbandonedReservationTTL)) {
		return err
	} else {
		slog.Warn("managed update completion did not finish; local state or dashboard status may need recovery", "network_id", receipt.Job.NetworkID, "error", err)
	}
	if receipt.ReservationID != "" {
		if err := w.releaseInstallationReservation(*receipt); err != nil && !errors.Is(err, errManagedUpdateReservationOwnershipChanged) {
			return err
		}
	}
	return w.removeManagedUpdateReceipt(path, receipt.Job.ID)
}

func (w *managedUpdateWorker) finishManagedUpdateReceipt(ctx context.Context, path string, receipt *managedUpdateReceipt, state, safeError, resultVersion string) error {
	if receipt.State != state {
		if err := w.advanceReceiptStatus(ctx, receipt, state, safeError, resultVersion); err != nil {
			return err
		}
	}
	if receipt.ReservationID != "" {
		if err := w.releaseInstallationReservation(*receipt); err != nil && !errors.Is(err, errManagedUpdateReservationOwnershipChanged) {
			return err
		}
	}
	return w.removeManagedUpdateReceipt(path, receipt.Job.ID)
}

func (w *managedUpdateWorker) advanceReceiptStatus(ctx context.Context, receipt *managedUpdateReceipt, targetState, safeError, resultVersion string) error {
	return advanceManagedUpdateStatus(ctx, receipt, targetState, safeError, resultVersion, func(ctx context.Context, state, reportError, version string) error {
		return w.report(ctx, *receipt, state, reportError, version)
	}, w.writeReceipt)
}

func advanceManagedUpdateStatus(ctx context.Context, receipt *managedUpdateReceipt, targetState, safeError, resultVersion string, report func(context.Context, string, string, string) error, persist func(managedUpdateReceipt) error) error {
	if targetState == "failed" || targetState == "maintenance_retained" {
		if err := report(ctx, targetState, safeError, ""); err != nil {
			return err
		}
		receipt.State = targetState
		return persist(*receipt)
	}
	if targetState == "rolled_back" {
		if receipt.State != "installing" && receipt.State != "restarting" {
			return errors.New("managed update rollback transition is invalid")
		}
		if err := report(ctx, targetState, "", ""); err != nil {
			return err
		}
		receipt.State = targetState
		return persist(*receipt)
	}
	sequence := []string{"downloading", "verifying", "installing", "restarting", "succeeded"}
	if receipt.Maintenance != nil {
		if receipt.Maintenance.Mode == "ssh" {
			sequence = []string{
				"downloading", "maintenance_starting", "awaiting_maintenance_ssh",
				"verifying", "installing", "restarting", "awaiting_main_ssh", "succeeded",
			}
		} else {
			sequence = []string{
				"downloading", "maintenance_starting", "awaiting_maintenance_handshake",
				"verifying", "installing", "restarting", "awaiting_main_handshake", "succeeded",
			}
		}
	}
	current := -1
	for i, state := range sequence {
		if state == receipt.State {
			current = i
			break
		}
	}
	target := -1
	for i, state := range sequence {
		if state == targetState {
			target = i
			break
		}
	}
	if current < 0 || target < current || target < 0 {
		return errors.New("managed update status transition is invalid")
	}
	for _, state := range sequence[current+1 : target+1] {
		version := ""
		if state == "succeeded" {
			version = resultVersion
		}
		if err := report(ctx, state, "", version); err != nil {
			return err
		}
		receipt.State = state
		if err := persist(*receipt); err != nil {
			return err
		}
	}
	return nil
}

func reportManagedUpdateProgress(ctx context.Context, receiptPath, helperID, targetState string) error {
	receipt, err := loadManagedUpdateReceipt(receiptPath, helperID, "", "")
	if err != nil {
		return err
	}
	stateDir := filepath.Dir(filepath.Dir(receiptPath))
	key, err := revocation.LoadPrivateKey(filepath.Join(stateDir, "managed", receipt.Job.NetworkID+".revoke"))
	if err != nil {
		return errors.New("managed update signing key is unavailable")
	}
	reporter := func(reportCtx context.Context, state, safeError, resultVersion string) error {
		client, err := managedServiceClient(serviceConfigOptions{networkID: receipt.Job.NetworkID}, paths.Layout{StateDir: stateDir})
		if err != nil {
			return err
		}
		rep := serviceapi.AgentUpdateReport{
			JobID: receipt.Job.ID, Attempt: receipt.Job.Attempt, ReleaseTag: receipt.Job.ReleaseTag,
			State: state, SafeError: safeError, ResultVersion: resultVersion,
		}
		if receipt.Maintenance != nil {
			rep.MaintenanceLastHandshake = receipt.Maintenance.MaintenanceLastHandshake
			rep.MainLastHandshake = receipt.Maintenance.MainLastHandshake
		}
		return client.ReportAgentUpdate(reportCtx, receipt.Job.NetworkID, receipt.Job.NodeID, rep, key)
	}
	persist := func(updated managedUpdateReceipt) error {
		data, err := json.Marshal(updated)
		if err != nil {
			return errors.New("cannot encode managed update receipt")
		}
		if err := writeManagedUpdateReceipt(receiptPath, updated.Job.ID, append(data, '\n')); err != nil {
			return errors.New("cannot securely save managed update receipt")
		}
		return nil
	}
	return advanceManagedUpdateStatus(ctx, &receipt, targetState, "", "", reporter, persist)
}

func reportManagedUpdateAuthorization(ctx context.Context, receiptPath, helperID, state string) error {
	receipt, err := loadManagedUpdateReceipt(receiptPath, helperID, "", "")
	if err != nil {
		return err
	}
	stateDir := filepath.Dir(filepath.Dir(receiptPath))
	key, err := revocation.LoadPrivateKey(filepath.Join(stateDir, "managed", receipt.Job.NetworkID+".revoke"))
	if err != nil {
		return errors.New("managed update signing key is unavailable")
	}
	client, err := managedServiceClient(serviceConfigOptions{networkID: receipt.Job.NetworkID}, paths.Layout{StateDir: stateDir})
	if err != nil {
		return err
	}
	return client.ReportAgentUpdate(ctx, receipt.Job.NetworkID, receipt.Job.NodeID, serviceapi.AgentUpdateReport{
		JobID: receipt.Job.ID, Attempt: receipt.Job.Attempt, ReleaseTag: receipt.Job.ReleaseTag, State: state,
	}, key)
}

func (w *managedUpdateWorker) validReceipt(receipt managedUpdateReceipt) bool {
	job := receipt.Job
	return receipt.Version == 1 && job.Version == 1 && job.NetworkID == w.networkID && job.NodeID == w.nodeID &&
		config.ValidIdentifier(job.ID) && job.Attempt > 0 && managedUpdateStableTag.MatchString(job.ReleaseTag) && job.OS == runtime.GOOS && job.Arch == runtime.GOARCH && job.State == "downloading" &&
		validUpdateArtifactDigest(job.ArtifactSHA256) && !job.ExpiresAt.IsZero() && !job.QueuedAt.IsZero() && !job.ClaimedAt.IsZero() && !job.UpdatedAt.IsZero() &&
		(receipt.HelperError == "" || managedUpdateSafeError.MatchString(receipt.HelperError)) && (receipt.HelperID == "" || managedUpdateRunnerID.MatchString(receipt.HelperID)) &&
		(receipt.ReservationID == "" || receipt.ReservationID == receipt.HelperID)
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
	client := w.clients.load()
	if client == nil {
		return errors.New("managed update service client is unavailable")
	}
	rep := serviceapi.AgentUpdateReport{
		JobID: receipt.Job.ID, Attempt: receipt.Job.Attempt, ReleaseTag: receipt.Job.ReleaseTag, State: state,
		SafeError: safeError, ResultVersion: resultVersion,
	}
	if receipt.Maintenance != nil {
		rep.MaintenanceLastHandshake = receipt.Maintenance.MaintenanceLastHandshake
		rep.MainLastHandshake = receipt.Maintenance.MainLastHandshake
	}
	return client.ReportAgentUpdate(ctx, w.networkID, w.nodeID, rep, key)
}

func (w *managedUpdateWorker) prepareMaintenanceTunnel(ctx context.Context, client managedUpdateAPI, key ed25519.PrivateKey, receipt *managedUpdateReceipt) error {
	reportFail := func(code string) {
		reportCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if repErr := client.ReportAgentUpdate(reportCtx, w.networkID, w.nodeID, serviceapi.AgentUpdateReport{
			JobID: receipt.Job.ID, Attempt: receipt.Job.Attempt, ReleaseTag: receipt.Job.ReleaseTag,
			State: "failed", SafeError: code,
		}, key); repErr != nil {
			receipt.HelperFinished = true
			receipt.HelperError = code
			_ = w.writeReceipt(*receipt)
		}
	}

	_ = client.ReportAgentUpdate(ctx, w.networkID, w.nodeID, serviceapi.AgentUpdateReport{
		JobID: receipt.Job.ID, Attempt: receipt.Job.Attempt, ReleaseTag: receipt.Job.ReleaseTag,
		State: "maintenance_starting",
	}, key)
	receipt.State = "maintenance_starting"

	networkStateDir := filepath.Join(filepath.Dir(w.keyPath), w.networkID)
	maintConfigPath := filepath.Join(networkStateDir, maintenance.DefaultConfigFileName)
	if _, statErr := os.Stat(maintConfigPath); os.IsNotExist(statErr) {
		legacyPath := filepath.Join(networkStateDir, "wg-maint.conf")
		if _, lErr := os.Stat(legacyPath); lErr == nil {
			maintConfigPath = legacyPath
		}
	}
	cfg, err := maintenance.LoadConfig(maintConfigPath)
	if err != nil {
		reportFail("maintenance_preflight_failed")
		return fmt.Errorf("load maintenance config: %w", err)
	}
	if err := maintenance.ValidateConfig(cfg, maintenance.ValidationOptions{
		TargetOS:      runtime.GOOS,
		TermuxPackage: os.Getenv("TERMUX_APP__PACKAGE_NAME"),
	}); err != nil {
		reportFail("maintenance_preflight_failed")
		return fmt.Errorf("validate maintenance config: %w", err)
	}

	bastionMaintPubKey := ""
	if len(cfg.Peers) > 0 {
		bastionMaintPubKey = cfg.Peers[0].PublicKey
	}
	bastionMainPubKey := ""
	mainMeshIP := ""
	mainIface, chosen, choiceErr := local.ReadInterfaceChoice(w.stateDir, w.networkID)
	if choiceErr != nil || !chosen || mainIface == "" {
		mainIface, _ = ifname.Resolve(w.networkID, "", "")
	}
	if fullClient, ok := client.(*serviceapi.Client); ok {
		if mCfg, mErr := fullClient.GetMaintenanceConfig(ctx, w.networkID, w.nodeID); mErr == nil {
			for _, p := range mCfg.Peers {
				if p.NodeID == receipt.Job.BastionNodeID || (receipt.Job.BastionNodeID == "" && p.Bastion) {
					bastionMaintPubKey = p.PublicKey
					break
				}
			}
		}
		if peersResp, pErr := fullClient.PullNetworkPeers(ctx, w.networkID); pErr == nil {
			if raw, exists := peersResp.Peers[receipt.Job.BastionNodeID]; exists {
				var peerDoc struct {
					PublicKey string `json:"public_key"`
				}
				if json.Unmarshal(raw, &peerDoc) == nil {
					bastionMainPubKey = peerDoc.PublicKey
				}
			}
			if selfRaw, exists := peersResp.Peers[w.nodeID]; exists {
				var selfDoc struct {
					TunnelAddress string `json:"tunnel_address"`
				}
				if json.Unmarshal(selfRaw, &selfDoc) == nil {
					mainMeshIP = strings.TrimSpace(strings.Split(selfDoc.TunnelAddress, "/")[0])
				}
			}
		}
	}
	isSSHMode := receipt.Job.ProtectionMode == "maintenance_ssh"
	if isSSHMode && mainMeshIP == "" {
		reportFail("maintenance_preflight_failed")
		return errors.New("main mesh IP is unavailable for maintenance SSH confirmation")
	}
	if !isSSHMode && (bastionMaintPubKey == "" || mainIface == "" || bastionMainPubKey == "") {
		reportFail("maintenance_preflight_failed")
		return errors.New("maintenance bastion peer public key or main interface is unavailable")
	}

	tunnels := maintenance.NewTunnelManager()
	t0 := time.Now().UTC()
	startedHere := false
	status, statusErr := tunnels.Status(ctx, cfg)
	if statusErr != nil || !status.Active {
		if err := tunnels.Start(ctx, cfg); err != nil {
			reportFail("maintenance_start_failed")
			return fmt.Errorf("start maintenance tunnel: %w", err)
		}
		startedHere = true
		status, _ = tunnels.Status(ctx, cfg)
	}
	runtimeMaintIface := cfg.InterfaceName
	if status.Interface != "" {
		runtimeMaintIface = status.Interface
	}

	if isSSHMode {
		maintStateDir := filepath.Dir(maintConfigPath)
		maintStore := maintenance.NewStateStore(maintStateDir)
		pending := maintenance.PendingUpdate{
			Version:               maintenance.StateSchemaVersion,
			ID:                    receipt.Job.ID,
			Phase:                 maintenance.PhaseAwaitingMaintenanceSSH,
			TargetVersion:         receipt.Job.ReleaseTag,
			ExpectedSHA256:        receipt.Job.ArtifactSHA256,
			MaintenanceConfigPath: maintConfigPath,
			InterfaceName:         cfg.InterfaceName,
			InstallDir:            w.installDir,
			MaintenanceIP:         cfg.PrimaryIP(),
			MainMeshIP:            mainMeshIP,
		}
		if err := maintStore.Save(pending); err != nil {
			reportFail("maintenance_preflight_failed")
			return fmt.Errorf("save maintenance SSH gate state: %w", err)
		}
		_ = client.ReportAgentUpdate(ctx, w.networkID, w.nodeID, serviceapi.AgentUpdateReport{
			JobID: receipt.Job.ID, Attempt: receipt.Job.Attempt, ReleaseTag: receipt.Job.ReleaseTag,
			State: "awaiting_maintenance_ssh",
		}, key)
		receipt.State = "awaiting_maintenance_ssh"

		if err := waitForSSHGate(ctx, maintStore, pending.ID, maintenance.SSHChannelMaintenance, 10*time.Minute, 500*time.Millisecond); err != nil {
			if startedHere {
				stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
				stopErr := tunnels.Stop(stopCtx, cfg)
				cancel()
				if stopErr == nil {
					pending.Phase = maintenance.PhaseFailed
					pending.Error = "maintenance_ssh_timeout"
					_ = maintStore.Save(pending)
				}
			}
			reportFail("maintenance_ssh_timeout")
			return fmt.Errorf("maintenance SSH confirmation failed (main agent left running): %w", err)
		}
		receipt.Maintenance = &managedUpdateMaintenance{
			Mode:              "ssh",
			ConfigPath:        maintConfigPath,
			InterfaceName:     cfg.InterfaceName,
			MaintenanceIP:     cfg.PrimaryIP(),
			MainMeshIP:        mainMeshIP,
			MainInterfaceName: mainIface,
			RetainOnSuccess:   receipt.Job.RetainMaintenanceOnSuccess,
		}
		return nil
	}

	_ = client.ReportAgentUpdate(ctx, w.networkID, w.nodeID, serviceapi.AgentUpdateReport{
		JobID: receipt.Job.ID, Attempt: receipt.Job.Attempt, ReleaseTag: receipt.Job.ReleaseTag,
		State: "awaiting_maintenance_handshake",
	}, key)
	receipt.State = "awaiting_maintenance_handshake"

	hs, err := maintenance.WaitForFreshHandshake(ctx, maintenance.WgctrlHandshakeInspector{}, runtimeMaintIface, bastionMaintPubKey, t0, true, 45*time.Second, 500*time.Millisecond)
	if err != nil {
		if startedHere {
			stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			_ = tunnels.Stop(stopCtx, cfg)
			cancel()
		}
		reportFail("maintenance_handshake_timeout")
		return fmt.Errorf("maintenance handshake failed (main agent left running): %w", err)
	}

	hsTime := hs.LastHandshakeTime
	receipt.Maintenance = &managedUpdateMaintenance{
		Mode:                     "handshake",
		ConfigPath:               maintConfigPath,
		InterfaceName:            cfg.InterfaceName,
		BastionNodeID:            receipt.Job.BastionNodeID,
		BastionMaintPublicKey:    bastionMaintPubKey,
		BastionMainPublicKey:     bastionMainPubKey,
		MainInterfaceName:        mainIface,
		RetainOnSuccess:          receipt.Job.RetainMaintenanceOnSuccess,
		MaintenanceLastHandshake: &hsTime,
	}
	return nil
}

func waitForSSHGate(ctx context.Context, store *maintenance.StateStore, updateID string, channel maintenance.SSHChannel, timeout, pollInterval time.Duration) error {
	deadlineCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		st, ok, err := store.Load()
		if err == nil && ok && (updateID == "" || st.ID == updateID) {
			if channel == maintenance.SSHChannelMaintenance && st.MaintenanceSSHConfirmedAt != nil {
				return nil
			}
			if channel == maintenance.SSHChannelMain && st.MainSSHConfirmedAt != nil {
				return nil
			}
		}
		select {
		case <-deadlineCtx.Done():
			return deadlineCtx.Err()
		case <-ticker.C:
		}
	}
}

func (w *managedUpdateWorker) receiptPath() string {
	return filepath.Join(w.stateDir, "managed", w.networkID+".update-job.json")
}

func (w *managedUpdateWorker) writeReceipt(receipt managedUpdateReceipt) error {
	data, err := json.Marshal(receipt)
	if err != nil {
		return errors.New("cannot encode managed update receipt")
	}
	if err := writeManagedUpdateReceipt(w.receiptPath(), receipt.Job.ID, append(data, '\n')); err != nil {
		return errors.New("cannot securely save managed update receipt")
	}
	return nil
}

func managedUpdateReceiptLockName(receiptPath string) (string, error) {
	name := filepath.Base(receiptPath)
	networkID := strings.TrimSuffix(name, ".update-job.json")
	if name != networkID+".update-job.json" || !config.ValidIdentifier(networkID) {
		return "", errors.New("managed update receipt filename is invalid")
	}
	return managedUpdateReceiptLockPrefix + networkID + ".lock", nil
}

func withManagedUpdateReceiptLock(receiptPath string, operation func() error) error {
	dir := filepath.Dir(receiptPath)
	lockName, err := managedUpdateReceiptLockName(receiptPath)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		lock, err := installstate.LockNamed(dir, lockName, false)
		if err == nil {
			return errors.Join(operation(), lock.Close())
		}
		if !errors.Is(err, installstate.ErrLockBusy) || time.Now().After(deadline) {
			return err
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func writeManagedUpdateReceipt(receiptPath, expectedJobID string, data []byte) error {
	return withManagedUpdateReceiptLock(receiptPath, func() error {
		if expectedJobID != "" {
			if err := installstate.CheckPrivateFile(receiptPath); err == nil {
				var existing managedUpdateReceipt
				contents, readErr := os.ReadFile(receiptPath)
				if readErr != nil || json.Unmarshal(contents, &existing) != nil || existing.Job.ID != expectedJobID {
					return errors.New("managed update receipt ownership changed")
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		return installstate.WritePrivate(receiptPath, data)
	})
}

func (w *managedUpdateWorker) removeManagedUpdateReceipt(receiptPath, expectedJobID string) error {
	return withManagedUpdateReceiptLock(receiptPath, func() error {
		if err := installstate.CheckPrivateFile(receiptPath); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		data, err := os.ReadFile(receiptPath)
		if err != nil {
			return err
		}
		var current managedUpdateReceipt
		if json.Unmarshal(data, &current) != nil || current.Job.ID != expectedJobID {
			return nil
		}
		if err := os.Remove(receiptPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	})
}

func managedUpdateHelperActive(receiptPath, helperID string) (bool, error) {
	lock, err := lockManagedUpdateRunner(receiptPath, helperID)
	if errors.Is(err, installstate.ErrLockBusy) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return false, lock.Close()
}

func lockManagedUpdateRunner(receiptPath, helperID string) (interface{ Close() error }, error) {
	if helperID == "" {
		return managedUpdateNoopLock{}, nil
	}
	if !managedUpdateRunnerID.MatchString(helperID) {
		return nil, errors.New("managed update helper identity is invalid")
	}
	return installstate.LockNamed(filepath.Dir(receiptPath), ".agent-update-runner-"+helperID+".lock", false)
}

type managedUpdateNoopLock struct{}

func (managedUpdateNoopLock) Close() error { return nil }
