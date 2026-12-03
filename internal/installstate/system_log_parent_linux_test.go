//go:build linux

package installstate

import "testing"

func TestTrustedSystemLogAncestorIsNarrowlyScoped(t *testing.T) {
	tests := []struct {
		name string
		path string
		uid  uint32
		gid  uint32
		mode uint32
		want bool
	}{
		{name: "root syslog group write", path: "/var/log", uid: 0, gid: 190, mode: 040775, want: true},
		{name: "other path", path: "/var/tmp", uid: 0, gid: 190, mode: 040775},
		{name: "user owner", path: "/var/log", uid: 1000, gid: 190, mode: 040775},
		{name: "wrong group", path: "/var/log", uid: 0, gid: 191, mode: 040775},
		{name: "world writable", path: "/var/log", uid: 0, gid: 190, mode: 040777},
		{name: "not group writable", path: "/var/log", uid: 0, gid: 190, mode: 040755},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := isTrustedSystemLogAncestor(test.path, test.uid, test.gid, test.mode, 190); got != test.want {
				t.Fatalf("isTrustedSystemLogAncestor() = %t, want %t", got, test.want)
			}
		})
	}
}
