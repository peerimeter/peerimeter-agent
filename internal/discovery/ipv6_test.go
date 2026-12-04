package discovery

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDetectLinuxIPv6Status(t *testing.T) {
	root := t.TempDir()
	writeSysctl := func(dir, value string) {
		t.Helper()
		p := filepath.Join(root, dir)
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "disable_ipv6"), []byte(value+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	writeSysctl("all", "0")
	writeSysctl("wlp1s0", "0")
	got := detectLinuxIPv6Status(root, "wlp1s0")
	if !got.Global || !got.PrimaryInterface {
		t.Fatalf("got %+v, want global=true primary=true", got)
	}

	writeSysctl("wlp1s0", "1")
	got = detectLinuxIPv6Status(root, "wlp1s0")
	if !got.Global || got.PrimaryInterface {
		t.Fatalf("got %+v, want global=true primary=false", got)
	}

	writeSysctl("all", "1")
	writeSysctl("wlp1s0", "0")
	got = detectLinuxIPv6Status(root, "wlp1s0")
	if got.Global || got.PrimaryInterface {
		t.Fatalf("got %+v, want global=false primary=false", got)
	}
}
