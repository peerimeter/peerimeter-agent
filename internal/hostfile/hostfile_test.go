package hostfile

import (
	"os"
	"strings"
	"testing"
)

func TestSyncReplacesOnlyNetworkOwnedRecords(t *testing.T) {
	path := t.TempDir() + "/hosts"
	if err := os.WriteFile(path, []byte("127.0.0.1 localhost\n192.0.2.5 existing # keep\n"), 0644); err != nil {
		t.Fatal(err)
	}
	entries := []Entry{{Name: "laptop", Address: "192.0.2.10"}, {Name: "bad", Address: "not-an-ip"}}
	if err := SyncAt(path, "net-a", "Home Network", entries); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "192.0.2.10") || !strings.Contains(string(data), "laptop.home-network # peerimeter:net-a") || !strings.Contains(string(data), "192.0.2.5") || !strings.Contains(string(data), "existing # keep") {
		t.Fatalf("hosts file lost an expected or unrelated entry:\n%s", data)
	}
	if err := SyncAt(path, "net-a", "Home Network", nil); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "peerimeter:net-a") || !strings.Contains(string(data), "existing # keep") {
		t.Fatalf("network refresh did not remove only its own entry:\n%s", data)
	}
}

func TestRemoveAllAtRemovesOnlyPeerimeterRecords(t *testing.T) {
	path := t.TempDir() + "/hosts"
	content := "127.0.0.1 localhost\n192.0.2.1 peer.home # peerimeter:net-a\n192.0.2.2 other # keep\n"
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	if err := RemoveAllAt(path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "peerimeter:") || !strings.Contains(string(data), "localhost") || !strings.Contains(string(data), "other # keep") {
		t.Fatalf("uninstall cleanup changed unrelated hosts data:\n%s", data)
	}
}

func TestSyncDoesNotTakeOverAnExistingHostname(t *testing.T) {
	path := t.TempDir() + "/hosts"
	if err := os.WriteFile(path, []byte("192.0.2.20 laptop.home-network # administrator\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := SyncAt(path, "net-a", "home-network", []Entry{{Name: "laptop", Address: "192.0.2.10"}}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "peerimeter:net-a") || !strings.Contains(string(data), "192.0.2.20") || !strings.Contains(string(data), "# administrator") {
		t.Fatalf("Sync took over a hostname already owned by another entry:\n%s", data)
	}
}
