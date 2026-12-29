//go:build windows

package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestScheduleWindowsManagedUpdateSupportsLongArguments(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("requires an elevated Windows process to register a SYSTEM task")
	}
	powershell, err := exec.LookPath("powershell.exe")
	if err != nil {
		t.Fatal(err)
	}
	identity := make([]byte, 12)
	if _, err := rand.Read(identity); err != nil {
		t.Fatal(err)
	}
	id := hex.EncodeToString(identity)
	taskName := "PeerimeterAgentUpdate-" + id
	defer func() {
		_ = exec.Command("schtasks.exe", "/Delete", "/TN", taskName, "/F").Run()
	}()

	marker := filepath.Join(t.TempDir(), "managed update helper.txt")
	script := "Set-Content -LiteralPath '" + strings.ReplaceAll(marker, "'", "''") + "' -Value 'ran'; # " + strings.Repeat("x", 300)
	args := []string{"-NoProfile", "-NonInteractive", "-Command", script}
	commandLine := quoteWindowsCommandArg(powershell)
	for _, arg := range args {
		commandLine += " " + quoteWindowsCommandArg(arg)
	}
	if len(commandLine) <= 261 {
		t.Fatalf("test command line length = %d, want more than schtasks' 261-character limit", len(commandLine))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := scheduleWindowsManagedUpdate(ctx, powershell, args, id); err != nil {
		t.Fatalf("schedule Windows managed update with %d-character command line: %v", len(commandLine), err)
	}

	deadline := time.Now().Add(15 * time.Second)
	var last []byte
	for time.Now().Before(deadline) {
		if data, err := os.ReadFile(marker); err == nil {
			last = data
			if strings.TrimSpace(string(data)) == "ran" {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if last != nil {
		t.Fatalf("task marker = %q, want %q", last, "ran")
	}
	t.Fatal("Task Scheduler did not run the managed update helper")
}
