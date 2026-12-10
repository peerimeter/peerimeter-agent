package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLastLogLinesReturnsMostRecentEntries(t *testing.T) {
	got := lastLogLines([]byte("first\nsecond\nthird\n"), 2)
	if got != "second\nthird\n" {
		t.Fatalf("lastLogLines() = %q, want %q", got, "second\nthird\n")
	}
}

func TestShowServiceLogsReadsRecentEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service.log")
	if err := os.WriteFile(path, []byte("first\nsecond\nthird\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := showServiceLogs(context.Background(), path, 2, false, &output); err != nil {
		t.Fatal(err)
	}
	if got, want := output.String(), "second\nthird\n"; got != want {
		t.Fatalf("service logs = %q, want %q", got, want)
	}
}

func TestShowServiceLogsReportsMissingFile(t *testing.T) {
	err := showServiceLogs(context.Background(), filepath.Join(t.TempDir(), "missing.log"), 10, false, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "no service logs found; start the service first") || !strings.Contains(err.Error(), "peerimeter-agent service status") {
		t.Fatalf("showServiceLogs() error = %v", err)
	}
}

func TestServiceLogAccessErrorGuidesPermissionAndReadFailures(t *testing.T) {
	permErr := serviceLogAccessError("open", "/var/log/peerimeter.log", os.ErrPermission)
	if !strings.Contains(permErr.Error(), "permission denied") || !strings.Contains(permErr.Error(), "elevated privileges") {
		t.Fatalf("permission error = %v", permErr)
	}
	readErr := serviceLogAccessError("read", "/var/log/peerimeter.log", errors.New("i/o error"))
	if !strings.Contains(readErr.Error(), "cannot read service logs") || !strings.Contains(readErr.Error(), "service status") {
		t.Fatalf("read error = %v", readErr)
	}
}

func TestServiceLogFollowerHandlesRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "service.log")
	if err := os.WriteFile(path, []byte("line1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	file, err := openServiceLog(path)
	if err != nil {
		t.Fatal(err)
	}
	follower := serviceLogFollower{file: file, offset: int64(len("line1\n"))}
	defer func() { _ = follower.file.Close() }()

	if err := os.Rename(path, filepath.Join(dir, "service.log.1")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("rotated-line\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := follower.writeNewData(path, &out); err != nil {
		t.Fatalf("writeNewData() after rotation = %v", err)
	}
	if got := out.String(); got != "rotated-line\n" {
		t.Fatalf("rotated output = %q, want %q", got, "rotated-line\n")
	}
}
