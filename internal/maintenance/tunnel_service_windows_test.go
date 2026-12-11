//go:build windows

package maintenance

import (
	"context"
	"errors"
	"testing"
)

type windowsServiceStopRunner struct {
	states        []string
	stopErrors    []error
	stopCallCount int
}

func (r *windowsServiceStopRunner) Run(_ context.Context, _ string, args ...string) ([]byte, error) {
	switch args[0] {
	case "query":
		if len(r.states) == 0 {
			return nil, errors.New("unexpected service query")
		}
		state := r.states[0]
		r.states = r.states[1:]
		return []byte(state), nil
	case "stop":
		r.stopCallCount++
		if len(r.stopErrors) == 0 {
			return nil, nil
		}
		err := r.stopErrors[0]
		r.stopErrors = r.stopErrors[1:]
		return []byte("[SC] ControlService FAILED 1061"), err
	default:
		return nil, errors.New("unexpected service command")
	}
}

func TestStopWindowsMaintenanceServiceRetriesAfterStartPending(t *testing.T) {
	runner := &windowsServiceStopRunner{
		states:     []string{"RUNNING", "START_PENDING", "RUNNING", "STOP_PENDING", "STOPPED"},
		stopErrors: []error{errors.New("service cannot accept control")},
	}
	if err := stopWindowsMaintenanceService(context.Background(), runner, "maintenance-test"); err != nil {
		t.Fatalf("stopWindowsMaintenanceService() error = %v", err)
	}
	if runner.stopCallCount != 2 {
		t.Fatalf("stop call count = %d, want 2", runner.stopCallCount)
	}
}

func TestStopWindowsMaintenanceServiceSkipsStopPendingControl(t *testing.T) {
	runner := &windowsServiceStopRunner{states: []string{"STOP_PENDING", "STOPPED"}}
	if err := stopWindowsMaintenanceService(context.Background(), runner, "maintenance-test"); err != nil {
		t.Fatalf("stopWindowsMaintenanceService() error = %v", err)
	}
	if runner.stopCallCount != 0 {
		t.Fatalf("stop call count = %d, want 0", runner.stopCallCount)
	}
}

func TestWindowsServiceCannotAcceptControl(t *testing.T) {
	if !windowsServiceCannotAcceptControl([]byte("FAILED 1061"), errors.New("command failed")) {
		t.Fatal("expected 1061 to be recognized")
	}
	if windowsServiceCannotAcceptControl([]byte("FAILED 1062"), errors.New("command failed")) {
		t.Fatal("did not expect 1062 to be recognized as cannot accept control")
	}
	if windowsServiceCannotAcceptControl([]byte("FAILED 1061"), nil) {
		t.Fatal("did not expect a successful command to be recognized as rejected")
	}
}
