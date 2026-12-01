//go:build windows

package platform

import (
	"context"
	"errors"
	"testing"
)

func TestWindowsKernelSessionRequestsListenPortProbeFallback(t *testing.T) {
	var session windowsSession
	_, err := session.ProbeMappedAddress(context.Background(), "127.0.0.1:3478")
	if !errors.Is(err, ErrMappedEndpointProbeUnavailable) {
		t.Fatalf("kernel session active socket probe error = %v, want ErrMappedEndpointProbeUnavailable", err)
	}
}
