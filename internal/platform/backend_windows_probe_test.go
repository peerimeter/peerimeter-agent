//go:build windows

package platform

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWindowsKernelSessionRequestsListenPortProbeFallback(t *testing.T) {
	var session windowsSession
	_, err := session.ProbeMappedAddress(context.Background(), "127.0.0.1:3478")
	if !errors.Is(err, ErrMappedEndpointProbeUnavailable) {
		t.Fatalf("kernel session active socket probe error = %v, want ErrMappedEndpointProbeUnavailable", err)
	}
}

func TestWindowsAdapterLockCloseIsIdempotent(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("Windows adapter lock test requires an elevated token")
	}
	t.Setenv("ProgramData", t.TempDir())
	networkID := "lock-close-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	first, acquired, err := acquireWindowsAdapterLock(networkID)
	if err != nil {
		t.Fatalf("acquire first adapter lock: %v", err)
	}
	if !acquired {
		t.Fatalf("acquire first adapter lock = %v, %v; want acquired", acquired, err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("close first adapter lock: %v", err)
	}
	second, acquired, err := acquireWindowsAdapterLock(networkID)
	if err != nil || !acquired {
		t.Fatalf("acquire second adapter lock = %v, %v; want acquired after first close", acquired, err)
	}
	defer second.Close()
	if err := first.Close(); err != nil {
		t.Fatalf("repeat first adapter lock close: %v", err)
	}
	third, acquired, err := acquireWindowsAdapterLock(networkID)
	if err != nil {
		t.Fatalf("probe third adapter lock: %v", err)
	}
	if acquired {
		_ = third.Close()
		t.Fatal("repeated close released a separately acquired adapter lock")
	}
}

func TestWindowsUserspaceStartReturnsCancellationAndCleansUp(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cleanedUp := false

	err := finishWindowsUserspaceStart(ctx, func() error {
		cancel()
		return nil
	}, func() error {
		cleanedUp = true
		return nil
	})

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("start error = %v, want context.Canceled", err)
	}
	if !cleanedUp {
		t.Fatal("canceled start did not clean up the userspace session")
	}
}

func TestWindowsUserspaceReconcileResolvesPendingRouteOnOwnedAdapter(t *testing.T) {
	route := netip.MustParsePrefix("198.18.0.0/24")
	t.Run("retained route is adopted for retry", func(t *testing.T) {
		pending := map[netip.Prefix]bool{route: true}
		installed := map[netip.Prefix]bool{}
		queried := false
		err := resolveWindowsPendingRoutes(pending, installed, func(got netip.Prefix) (bool, error) {
			queried = true
			if got != route {
				t.Fatalf("queried route %s, want %s", got, route)
			}
			return true, nil
		})
		if err != nil {
			t.Fatalf("resolve pending route: %v", err)
		}
		if !queried || !installed[route] || pending[route] {
			t.Fatalf("pending=%v installed=%v queried=%t, want route adopted and pending cleared", pending, installed, queried)
		}
	})

	t.Run("rolled back route is absent", func(t *testing.T) {
		pending := map[netip.Prefix]bool{route: true}
		installed := map[netip.Prefix]bool{route: true}
		err := resolveWindowsPendingRoutes(pending, installed, func(netip.Prefix) (bool, error) {
			return false, nil
		})
		if err != nil {
			t.Fatalf("resolve pending route: %v", err)
		}
		if installed[route] || pending[route] {
			t.Fatalf("pending=%v installed=%v, want absent route removed from bookkeeping", pending, installed)
		}
	})

	t.Run("inspection failure remains retryable", func(t *testing.T) {
		inspectionErr := errors.New("route table unavailable")
		pending := map[netip.Prefix]bool{route: true}
		installed := map[netip.Prefix]bool{}
		err := resolveWindowsPendingRoutes(pending, installed, func(netip.Prefix) (bool, error) {
			return false, inspectionErr
		})
		if !errors.Is(err, inspectionErr) {
			t.Fatalf("resolve error = %v, want wrapped inspection error", err)
		}
		if !pending[route] {
			t.Fatal("pending route was discarded after route-table inspection failed")
		}
	})
}

func TestWindowsUserspaceDeviceRecoveryStateSurvivesFailedRestore(t *testing.T) {
	recoveryNeeded := true
	restoreErr := errors.New("listen port is still occupied")
	if err := restoreWindowsUserspaceDeviceIfNeeded(&recoveryNeeded, func() error { return restoreErr }); !errors.Is(err, restoreErr) {
		t.Fatalf("restore error = %v, want wrapped restore error", err)
	}
	if !recoveryNeeded {
		t.Fatal("failed restore cleared the recovery requirement")
	}

	if err := restoreWindowsUserspaceDeviceIfNeeded(&recoveryNeeded, func() error { return nil }); err != nil {
		t.Fatalf("retry restore: %v", err)
	}
	if recoveryNeeded {
		t.Fatal("successful restore did not clear the recovery requirement")
	}
}
