//go:build linux || darwin

package local

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestRequestDistinguishesMissingAgentFromResponseFailure(t *testing.T) {
	root, err := os.MkdirTemp("/tmp", "pm-local-request-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	dir := filepath.Join(root, "runtime")
	listener, err := listen(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan struct{})
	release := make(chan struct{})
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(accepted)
		<-release
		w.WriteHeader(http.StatusOK)
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() {
		close(release)
		_ = server.Close()
	})

	ctx, cancel := context.WithCancel(context.Background())
	requestResult := make(chan error, 1)
	go func() { requestResult <- Request(ctx, dir, "stop", io.Discard) }()
	<-accepted
	cancel()
	err = <-requestResult
	if err == nil {
		t.Fatal("Request() unexpectedly succeeded after its response was interrupted")
	}
	if errors.Is(err, ErrNotReachable) {
		t.Fatalf("response failure was misclassified as an absent agent: %v", err)
	}
}

func TestRequestReportsMissingAgent(t *testing.T) {
	err := Request(context.Background(), filepath.Join(t.TempDir(), "missing"), "stop", io.Discard)
	if !errors.Is(err, ErrNotReachable) {
		t.Fatalf("Request() error = %v, want ErrNotReachable", err)
	}
}
