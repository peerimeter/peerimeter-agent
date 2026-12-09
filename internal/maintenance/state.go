package maintenance

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/gofrs/flock"
	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
)

const (
	// StateSchemaVersion is the current persisted maintenance state format version.
	StateSchemaVersion = 1
	pendingFileName    = "pending-update.json"
	stateLockFileName  = ".pending-update.lock"
	stateLockTimeout   = 5 * time.Second
)

// Phase represents the lifecycle state of a Phase 7.b maintenance-protected update.
type Phase string

const (
	PhasePreflight              Phase = "preflight"
	PhaseMaintenanceStarted     Phase = "maintenance_started"
	PhaseAwaitingMaintenanceSSH Phase = "awaiting_maintenance_ssh"
	PhaseUpdating               Phase = "updating"
	PhaseRollbackRetained       Phase = "rollback_retained"
	PhaseAwaitingMainSSH        Phase = "awaiting_main_ssh"
	PhaseCompleted              Phase = "completed"
	PhaseFailed                 Phase = "failed"
)

// PendingUpdate is the durable state of an in-flight or retained maintenance update.
type PendingUpdate struct {
	Version                   int        `json:"version"`
	ID                        string     `json:"id"`
	Phase                     Phase      `json:"phase"`
	TargetVersion             string     `json:"target_version,omitempty"`
	ExpectedSHA256            string     `json:"expected_sha256,omitempty"`
	MaintenanceConfigPath     string     `json:"maintenance_config_path"`
	InterfaceName             string     `json:"interface_name"`
	InstallDir                string     `json:"install_dir,omitempty"`
	MaintenanceIP             string     `json:"maintenance_ip"`
	MainMeshIP                string     `json:"main_mesh_ip,omitempty"`
	MaintenanceSSHConfirmedAt *time.Time `json:"maintenance_ssh_confirmed_at,omitempty"`
	MainSSHConfirmedAt        *time.Time `json:"main_ssh_confirmed_at,omitempty"`
	Error                     string     `json:"error,omitempty"`
	CreatedAt                 time.Time  `json:"created_at"`
	UpdatedAt                 time.Time  `json:"updated_at"`
}

// RetainsMaintenance reports whether the maintenance tunnel must remain active
// (e.g. during update, awaiting main-network SSH verification, rollback, or failure).
func (p PendingUpdate) RetainsMaintenance() bool {
	switch p.Phase {
	case PhaseMaintenanceStarted,
		PhaseAwaitingMaintenanceSSH,
		PhaseUpdating,
		PhaseRollbackRetained,
		PhaseAwaitingMainSSH,
		PhaseFailed:
		return true
	default:
		return false
	}
}

// StateStore persists PendingUpdate atomically in an independent state directory.
type StateStore struct {
	Dir string
}

// NewStateStore returns a StateStore for the given directory, normalized to an
// absolute path so detached OS services resolve the same location.
func NewStateStore(dir string) *StateStore {
	if dir == "" {
		dir = DefaultStateDir()
	}
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	return &StateStore{Dir: dir}
}

// Path returns the path to the pending update state file.
func (s *StateStore) Path() string {
	return filepath.Join(s.Dir, pendingFileName)
}

// WithLock serializes load-check-save state transactions across processes using
// an OS-managed file lock that is released automatically on process exit.
func (s *StateStore) WithLock(fn func() error) error {
	if s.Dir == "" {
		return errors.New("maintenance state directory is required")
	}
	if err := os.MkdirAll(s.Dir, 0700); err != nil {
		return diagnostic.WithResource(errors.New("create maintenance state directory"), s.Dir, err.Error())
	}
	lockPath := filepath.Join(s.Dir, stateLockFileName)
	fl := flock.New(lockPath)
	deadline := time.Now().Add(stateLockTimeout)
	for {
		locked, err := fl.TryLock()
		if err != nil {
			return diagnostic.WithResource(errors.New("acquire maintenance state lock"), lockPath, err.Error())
		}
		if locked {
			defer func() { _ = fl.Unlock() }()
			return fn()
		}
		if time.Now().After(deadline) {
			return diagnostic.WithResource(errors.New("timed out waiting for maintenance state lock"), lockPath, "")
		}
		time.Sleep(15 * time.Millisecond)
	}
}

// Load reads the persisted PendingUpdate if present.
func (s *StateStore) Load() (PendingUpdate, bool, error) {
	data, err := os.ReadFile(s.Path())
	if errors.Is(err, os.ErrNotExist) {
		return PendingUpdate{}, false, nil
	}
	if err != nil {
		return PendingUpdate{}, false, diagnostic.WithResource(errors.New("read maintenance state"), s.Path(), err.Error())
	}
	var state PendingUpdate
	if err := json.Unmarshal(data, &state); err != nil {
		return PendingUpdate{}, false, diagnostic.WithResource(errors.New("decode maintenance state"), s.Path(), err.Error())
	}
	if state.Version != StateSchemaVersion {
		return PendingUpdate{}, false, diagnostic.WithResource(fmt.Errorf("unsupported maintenance state version %d", state.Version), s.Path(), "")
	}
	return state, true, nil
}

// Save atomically writes the PendingUpdate to disk with 0600 permissions.
func (s *StateStore) Save(state PendingUpdate) error {
	if s.Dir == "" {
		return errors.New("maintenance state directory is required")
	}
	_, dirStatErr := os.Stat(s.Dir)
	createdDir := errors.Is(dirStatErr, os.ErrNotExist)
	if err := os.MkdirAll(s.Dir, 0700); err != nil {
		return diagnostic.WithResource(errors.New("create maintenance state directory"), s.Dir, err.Error())
	}
	if state.Version == 0 {
		state.Version = StateSchemaVersion
	}
	now := time.Now().UTC()
	if state.CreatedAt.IsZero() {
		state.CreatedAt = now
	}
	state.UpdatedAt = now
	payload, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	payload = append(payload, '\n')

	tmp, err := os.CreateTemp(s.Dir, ".pending-update-*.tmp")
	if err != nil {
		return diagnostic.WithResource(errors.New("create temporary maintenance state file"), s.Dir, err.Error())
	}
	tmpPath := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		cleanup()
		return diagnostic.WithResource(errors.New("set maintenance state file permissions"), tmpPath, err.Error())
	}
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		cleanup()
		return diagnostic.WithResource(errors.New("write maintenance state"), tmpPath, err.Error())
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return diagnostic.WithResource(errors.New("sync maintenance state"), tmpPath, err.Error())
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return diagnostic.WithResource(errors.New("close maintenance state"), tmpPath, err.Error())
	}
	if err := os.Rename(tmpPath, s.Path()); err != nil {
		cleanup()
		return diagnostic.WithResource(errors.New("commit maintenance state"), s.Path(), err.Error())
	}
	if err := syncDir(s.Dir); err != nil {
		return diagnostic.WithResource(errors.New("sync maintenance state directory"), s.Dir, err.Error())
	}
	if createdDir {
		if err := syncDir(filepath.Dir(s.Dir)); err != nil {
			return diagnostic.WithResource(errors.New("sync parent of maintenance state directory"), filepath.Dir(s.Dir), err.Error())
		}
	}
	return nil
}

// Clear removes the persisted pending update file if it exists.
func (s *StateStore) Clear() error {
	err := os.Remove(s.Path())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// NewUpdateID generates a random 16-hex-character identifier for an update run.
func NewUpdateID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
