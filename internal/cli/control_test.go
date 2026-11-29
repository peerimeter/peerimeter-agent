package cli

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/peerimeter/peerimeter-agent/internal/hostfile"
	"github.com/peerimeter/peerimeter-agent/internal/local"
)

func TestAllErrorsMatchChecksEveryJoinedError(t *testing.T) {
	missingAgent := fmt.Errorf("network A: %w", local.ErrNotReachable)
	missingRuntime := fmt.Errorf("network B: %w", errRuntimeUnavailable)
	if !allErrorsMatch(errors.Join(missingAgent, missingRuntime), local.ErrNotReachable, errRuntimeUnavailable) {
		t.Fatal("all expected per-network errors were not tolerated")
	}

	unexpected := errors.New("service rejected stop")
	if allErrorsMatch(errors.Join(missingAgent, unexpected), local.ErrNotReachable, errRuntimeUnavailable) {
		t.Fatal("joined error was tolerated despite a non-tolerated failure")
	}
}

func TestRemoveHostsAfterStopWithoutNetworkIDRemovesAllManagedEntries(t *testing.T) {
	path := t.TempDir() + "/hosts"
	if err := hostfile.SyncAt(path, "network-a", "mesh", []hostfile.Entry{{Name: "peer", Address: "10.0.0.2"}}); err != nil {
		t.Fatalf("write managed hosts entry: %v", err)
	}
	if err := removeHostsAfterStop(path, ""); err != nil {
		t.Fatalf("remove hosts entries after all-network stop: %v", err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read hosts file: %v", err)
	}
	if strings.Contains(string(content), "10.0.0.2") {
		t.Fatalf("managed hosts entry remains after stop: %s", content)
	}
}
