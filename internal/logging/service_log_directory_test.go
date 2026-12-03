//go:build !windows

package logging

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSecureServiceLogDirectoryRemovesGroupAndOtherAccess(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "logs")
	if err := os.Mkdir(directory, 0755); err != nil {
		t.Fatal(err)
	}
	if err := secureServiceLogDirectory(directory); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(directory)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0700 {
		t.Fatalf("directory permissions = %04o, want 0700", got)
	}
}
