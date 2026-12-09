//go:build windows

package helperprocess

import (
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenResultFileAllowsAtomicReplacement(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "result.json")
	replacement := filepath.Join(dir, "replacement.json")
	if err := os.WriteFile(path, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(replacement, []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	opened, err := openResultFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	if err := os.Rename(replacement, path); err != nil {
		t.Fatalf("replace result while readiness reader is open: %v", err)
	}
	oldData, err := io.ReadAll(opened)
	if err != nil || string(oldData) != "old" {
		t.Fatalf("open result contents = %q, %v; want old result", oldData, err)
	}
	newData, err := os.ReadFile(path)
	if err != nil || string(newData) != "new" {
		t.Fatalf("replacement result contents = %q, %v; want new result", newData, err)
	}
}
