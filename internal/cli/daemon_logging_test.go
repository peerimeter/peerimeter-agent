package cli

import (
	"bytes"
	"errors"
	"testing"
)

type failedLogWriter struct{}

func (failedLogWriter) Write([]byte) (int, error) { return 0, errors.New("log file unavailable") }

func TestIndependentLogWriterKeepsStderrWhenFileFails(t *testing.T) {
	var stderr bytes.Buffer
	writer := independentLogWriter{failedLogWriter{}, &stderr}
	entry := []byte("runtime event\n")
	n, err := writer.Write(entry)
	if err == nil {
		t.Fatal("expected the file write failure to be returned")
	}
	if n != len(entry) || stderr.String() != string(entry) {
		t.Fatalf("write = %d, stderr = %q; want %d and %q", n, stderr.String(), len(entry), entry)
	}
}
