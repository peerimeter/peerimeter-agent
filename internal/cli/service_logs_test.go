package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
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
	if err == nil || err.Error() != "no service logs found; start the service first" {
		t.Fatalf("showServiceLogs() error = %v", err)
	}
}
