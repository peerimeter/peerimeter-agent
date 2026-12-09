package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/peerimeter/peerimeter-agent/internal/installstate"
	"github.com/peerimeter/peerimeter-agent/internal/selfupdate"
)

func TestWindowsUpdateResultState(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{name: "updated", want: "updated"},
		{name: "failed", err: errors.New("replacement failed"), want: "failed"},
		{name: "successful rollback", err: &selfUpdateRolledBackError{cause: errors.New("replacement failed")}, want: "rolled_back"},
		{name: "replacement retry ended after transaction rollback", err: fmt.Errorf("%w: %w", errWindowsHelperReplacementFailed, &selfupdate.RollbackCompleteError{Cause: errors.New("replacement failed")}), want: "rolled_back"},
		{name: "checksum recording failed after successful rollback", err: classifyUpdateRollback(errors.New("record updated program hashes failed"), nil), want: "rolled_back"},
		{name: "recovery pending", err: fmt.Errorf("preserve details: %w", windowsHelperRecoveryPending(errors.New("restore failed"))), want: "pending"},
		{name: "transaction rollback with recovery pending", err: windowsHelperRecoveryPending(&selfupdate.RollbackCompleteError{Cause: errors.New("replacement failed")}), want: "pending"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := windowsUpdateResultState(test.err); got != test.want {
				t.Fatalf("windowsUpdateResultState() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestRestartAfterWindowsReplacementFailureJoinsRestartError(t *testing.T) {
	profile := &installstate.Profile{Service: true}
	replacementErr := fmt.Errorf("%w: file is busy", errWindowsHelperReplacementFailed)
	restartErr := errors.New("service restart failed")
	got, attempted := restartAfterWindowsReplacementFailure(replacementErr, profile, func(installstate.Profile) error {
		return restartErr
	})
	if !attempted || !errors.Is(got, errWindowsHelperReplacementFailed) || !errors.Is(got, restartErr) {
		t.Fatalf("restart result = %v, attempted %t; want both failures", got, attempted)
	}

	got, attempted = restartAfterWindowsReplacementFailure(replacementErr, profile, func(installstate.Profile) error {
		return nil
	})
	if !attempted || got.Error() != replacementErr.Error() {
		t.Fatalf("successful restart changed replacement error: %v, attempted %t", got, attempted)
	}
}

func TestRecoveryPendingSuppressesWindowsServiceRestart(t *testing.T) {
	called := false
	profile := &installstate.Profile{Service: true}
	cause := errors.New("journal recovery failed")
	pendingErr := windowsHelperRecoveryPending(cause)
	got, attempted := restartAfterWindowsReplacementFailure(pendingErr, profile, func(installstate.Profile) error {
		called = true
		return nil
	})
	if !attempted || called || !errors.Is(got, errWindowsHelperRecoveryPending) || !errors.Is(got, cause) {
		t.Fatalf("pending recovery result = %v, attempted %t, service start called %t", got, attempted, called)
	}
}

func TestReadWindowsUpdateResultRetainsStoppedProfile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "update.result.json")
	profile := &installstate.Profile{ID: "stopped-profile", Service: true, ConfigDir: filepath.Join(dir, "config"), StateDir: filepath.Join(dir, "state"), RuntimeDir: filepath.Join(dir, "runtime")}
	data, err := json.Marshal(windowsUpdateResult{State: "pending", StoppedProfile: profile})
	if err != nil {
		t.Fatal(err)
	}
	if err := installstate.WritePrivate(path, append(data, '\n')); err != nil {
		t.Fatal(err)
	}
	got, err := readWindowsUpdateResult(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.StoppedProfile == nil || got.StoppedProfile.ID != profile.ID || got.StoppedProfile.RuntimeDir != profile.RuntimeDir {
		t.Fatalf("readWindowsUpdateResult() stopped profile = %+v, want %+v", got.StoppedProfile, profile)
	}
}

func TestStoppedProfileForHelperDistinguishesExplicitNoneFromUnset(t *testing.T) {
	inv := installstate.Inventory{}
	if got := stoppedProfileForHelper(windowsUpdateResult{StoppedProfileSet: true}, inv); got != nil {
		t.Fatalf("explicitly empty stopped profile = %+v, want nil", got)
	}
	if got := stoppedProfileForHelper(windowsUpdateResult{}, inv); got != nil {
		t.Fatalf("unset stopped profile = %+v, want nil", got)
	}
}
