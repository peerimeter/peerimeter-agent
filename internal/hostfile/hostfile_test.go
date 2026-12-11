package hostfile

import (
	"os"
	"path/filepath"
	"runtime"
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

func TestSyncCreatesExplicitHostsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "custom", "hosts")
	if err := os.Mkdir(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := SyncAt(path, "net-a", "home", []Entry{{Name: "peer", Address: "192.0.2.10"}}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "peer.home # peerimeter:net-a") {
		t.Fatalf("new custom hosts file lacks managed entry:\n%s", data)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm()&0o444 != 0o444 {
			t.Fatalf("new custom hosts file is not readable by resolvers: mode %#o", info.Mode().Perm())
		}
	}
}

func TestDefaultPathUsesNixOnDroidCustomHosts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Nix-on-Droid path detection applies to Unix platforms")
	}
	previous := os.Getenv("TERMUX_APP__PACKAGE_NAME")
	t.Cleanup(func() { _ = os.Setenv("TERMUX_APP__PACKAGE_NAME", previous) })
	if err := os.Setenv("TERMUX_APP__PACKAGE_NAME", "com.termux.nix"); err != nil {
		t.Fatal(err)
	}
	if got := DefaultPath(); got != "/etc/custom_hosts" {
		t.Fatalf("DefaultPath() = %q, want /etc/custom_hosts", got)
	}
}

func TestDefaultPathUsesOperatingSystemHostsOutsideNixOnDroid(t *testing.T) {
	previousPackage := os.Getenv("TERMUX_APP__PACKAGE_NAME")
	previousRoot := os.Getenv("SystemRoot")
	t.Cleanup(func() {
		_ = os.Setenv("TERMUX_APP__PACKAGE_NAME", previousPackage)
		_ = os.Setenv("SystemRoot", previousRoot)
	})
	if err := os.Unsetenv("TERMUX_APP__PACKAGE_NAME"); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		if err := os.Setenv("SystemRoot", `C:\Windows`); err != nil {
			t.Fatal(err)
		}
		if got, want := DefaultPath(), filepath.Join(`C:\Windows`, "System32", "drivers", "etc", "hosts"); got != want {
			t.Fatalf("DefaultPath() = %q, want %q", got, want)
		}
		return
	}
	if got := DefaultPath(); got != "/etc/hosts" {
		t.Fatalf("DefaultPath() = %q, want /etc/hosts", got)
	}
}

func TestRemoveNetworkAtMissingFileSucceeds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "not-created-hosts")
	if err := RemoveNetworkAt(path, "net-a"); err != nil {
		t.Fatalf("RemoveNetworkAt() on missing path = %v", err)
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

func TestSyncAcceptsLoopbackEndpoint(t *testing.T) {
	path := t.TempDir() + "/hosts"
	if err := os.WriteFile(path, []byte("127.0.0.1 localhost\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := SyncAt(path, "net-a", "home", []Entry{{Name: "peer", Address: "127.0.0.1"}}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "peer.home # peerimeter:net-a") {
		t.Fatalf("loopback endpoint was omitted:\n%s", data)
	}
}

func TestSyncReportsNormalizedPeerNameCollision(t *testing.T) {
	path := t.TempDir() + "/hosts"
	if err := os.WriteFile(path, []byte("127.0.0.1 localhost\n"), 0644); err != nil {
		t.Fatal(err)
	}
	err := SyncAt(path, "net-a", "home", []Entry{{Name: "Peer", Address: "192.0.2.1"}, {Name: "peer", Address: "192.0.2.2"}})
	if err == nil || !strings.Contains(err.Error(), "collide") {
		t.Fatalf("SyncAt collision error = %v", err)
	}
	data, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if strings.Contains(string(data), "peerimeter:") {
		t.Fatalf("collision partially changed hosts file:\n%s", data)
	}
}

func TestSyncReportsCollisionWithAnotherNetwork(t *testing.T) {
	path := t.TempDir() + "/hosts"
	if err := os.WriteFile(path, []byte("192.0.2.1 peer.home # peerimeter:net-a\n"), 0644); err != nil {
		t.Fatal(err)
	}
	err := SyncAt(path, "net-b", "home", []Entry{{Name: "peer", Address: "192.0.2.2"}})
	if err == nil || !strings.Contains(err.Error(), "another Peerimeter network") {
		t.Fatalf("cross-network host collision error = %v", err)
	}
}

func TestSyncSerializesIndependentHostfileCalls(t *testing.T) {
	path := t.TempDir() + "/hosts"
	if err := os.WriteFile(path, []byte("127.0.0.1 localhost\n"), 0644); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 2)
	for _, item := range []struct{ network, peer, address string }{
		{"net-a", "peer-a", "192.0.2.1"},
		{"net-b", "peer-b", "192.0.2.2"},
	} {
		go func(item struct{ network, peer, address string }) {
			done <- SyncAt(path, item.network, "home", []Entry{{Name: item.peer, Address: item.address}})
		}(item)
	}
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"peer-a.home # peerimeter:net-a", "peer-b.home # peerimeter:net-b"} {
		if !strings.Contains(string(data), expected) {
			t.Fatalf("serialized updates lost %q:\n%s", expected, data)
		}
	}
}

func TestSyncClearsObsoleteRecordsWithEmptyPeerSet(t *testing.T) {
	path := t.TempDir() + "/hosts"
	if err := os.WriteFile(path, []byte("127.0.0.1 localhost\n192.0.2.8 peer.home # peerimeter:net-a\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := SyncAt(path, "net-a", "home", nil); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "peerimeter:net-a") || !strings.Contains(string(data), "localhost") {
		t.Fatalf("empty synchronization did not remove stale network records:\n%s", data)
	}
}

func TestSyncPreservesHostsFileMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not expose Unix permission bits for hosts files")
	}
	path := t.TempDir() + "/hosts"
	if err := os.WriteFile(path, []byte("127.0.0.1 localhost\n"), 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0640); err != nil {
		t.Fatal(err)
	}
	if err := SyncAt(path, "net-a", "home", []Entry{{Name: "peer", Address: "192.0.2.1"}}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0640 {
		t.Fatalf("hosts file mode = %#o, want %#o", got, 0640)
	}
}

func TestSyncPreservesSymlinkedHostsTarget(t *testing.T) {
	directory := t.TempDir()
	target := directory + "/hosts.real"
	path := directory + "/hosts"
	if err := os.WriteFile(target, []byte("127.0.0.1 localhost\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := SyncAt(path, "net-a", "home", []Entry{{Name: "peer", Address: "192.0.2.1"}}); err != nil {
		t.Fatal(err)
	}
	link, err := os.Readlink(path)
	if err != nil || filepath.Clean(link) != filepath.Clean(target) {
		t.Fatalf("hosts symlink target = %q, %v; want %q", link, err, target)
	}
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "peer.home # peerimeter:net-a") {
		t.Fatalf("symlink target was not updated:\n%s", data)
	}
}

func TestHostLabelShortensLongLabelsDeterministically(t *testing.T) {
	long := strings.Repeat("a", 70)
	first := hostLabel(long, "stable-id", "network")
	if len(first) > 63 || first != hostLabel(long, "stable-id", "network") {
		t.Fatalf("hostLabel() = %q, want stable label <= 63 bytes", first)
	}
	if first == hostLabel(long, "different-id", "network") {
		t.Fatalf("long labels with distinct identities collided: %q", first)
	}
	if got := hostLabel("☃", "snowman", "peer"); !strings.HasPrefix(got, "peer-") {
		t.Fatalf("empty normalized labels should use a stable fallback, got %q", got)
	}
}

func TestHostfileExplainsStaleEntryAndPermissionRecovery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hosts")
	if err := SyncAt(path, "net-a", "home", []Entry{{Name: "peer", Address: "10.80.0.2"}}); err != nil {
		t.Fatal(err)
	}
	err := SyncAt(path, "net-b", "home", []Entry{{Name: "peer", Address: "10.80.0.3"}})
	if err == nil || !strings.Contains(err.Error(), "net-a") || !strings.Contains(err.Error(), "stop or leave that network") || !strings.Contains(err.Error(), "--manage-hosts=false") {
		t.Fatalf("stale/conflicting entry error = %v", err)
	}
	permErr := hostfileAccessError("save", path, true, os.ErrPermission)
	if !strings.Contains(permErr.Error(), "permission denied") || !strings.Contains(permErr.Error(), "--hosts-file") || !strings.Contains(permErr.Error(), "--manage-hosts=false") {
		t.Fatalf("sync permission error = %v", permErr)
	}
	cleanupPermErr := hostfileAccessError("save", path, false, os.ErrPermission)
	if !strings.Contains(cleanupPermErr.Error(), "permission denied") || !strings.Contains(cleanupPermErr.Error(), "--hosts-file") || strings.Contains(cleanupPermErr.Error(), "--manage-hosts=false") {
		t.Fatalf("cleanup permission error = %v", cleanupPermErr)
	}
}
