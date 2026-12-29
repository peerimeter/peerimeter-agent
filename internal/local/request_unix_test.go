//go:build linux || darwin

package local

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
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
	for _, name := range []string{"missing", strings.Repeat("x", 120)} {
		err := Request(t.Context(), filepath.Join(t.TempDir(), name), "stop", io.Discard)
		if !errors.Is(err, ErrNotReachable) {
			t.Fatalf("Request() error = %v, want ErrNotReachable", err)
		}
	}
}

func TestRequestStatusResponseFailures(t *testing.T) {
	const payload = "private-response-value"
	tests := []struct {
		name    string
		handler http.HandlerFunc
		message string
		detail  string
	}{
		{
			name: "invalid status JSON",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, `{"state": {"`+payload+`": true}}`)
			},
			message: "invalid status response",
			detail:  "invalid_response",
		},
		{
			name: "null snapshot",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, "null")
			},
			message: "invalid status response",
			detail:  "invalid_response",
		},
		{
			name: "truncated response body",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Length", "100")
				_, _ = io.WriteString(w, payload)
			},
			message: "closed the control connection early",
			detail:  "phase=read_response reason=interrupted",
		},
		{
			name: "unexpected server response",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				http.Error(w, `{"error":"`+payload+`"}`, http.StatusConflict)
			},
			message: "rejected the control request",
			detail:  "http_status=409",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir, err := os.MkdirTemp("/tmp", "pm-response-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			listener, err := listen(dir, "")
			if err != nil {
				t.Fatal(err)
			}
			server := &http.Server{Handler: test.handler}
			go func() { _ = server.Serve(listener) }()
			t.Cleanup(func() { _ = server.Close() })

			var output bytes.Buffer
			err = Request(t.Context(), dir, "status", &output)
			if err == nil || !strings.Contains(err.Error(), test.message) || output.Len() != 0 {
				t.Fatalf("Request() = %v, output bytes = %d, want %q and empty output", err, output.Len(), test.message)
			}
			resource, detail, ok := diagnostic.Resource(err)
			if !ok || resource != controlResourcePath(dir) || !strings.Contains(detail, test.detail) {
				t.Fatalf("diagnostic = %q, %q, want control endpoint and %q", resource, detail, test.detail)
			}
			if strings.Contains(err.Error()+detail, payload) {
				t.Fatal("response payload leaked in diagnostics")
			}
		})
	}
}
