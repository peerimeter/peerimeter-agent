//go:build linux || darwin

package installstate

import "testing"

func TestShouldRejectGroupWritableParent(t *testing.T) {
	previous := runTrustedUID.Swap(0)
	defer runTrustedUID.Store(previous)

	if shouldRejectGroupWritableParent(1000, 1000) {
		t.Fatal("non-root owner should be allowed for own group-writable parent")
	}
	if !shouldRejectGroupWritableParent(1000, 2000) {
		t.Fatal("non-root user must reject another user's group-writable parent")
	}
	if !shouldRejectGroupWritableParent(0, 0) {
		t.Fatal("root must reject root-owned group-writable parent")
	}
	if !shouldRejectGroupWritableParent(0, 1000) {
		t.Fatal("root without trusted sudo owner must reject user-owned group-writable parent")
	}

	runTrustedUID.Store(1001) // uid 1000 + 1
	if shouldRejectGroupWritableParent(0, 1000) {
		t.Fatal("root with trusted sudo owner should allow invoking sudo user's group-writable parent")
	}
	if !shouldRejectGroupWritableParent(0, 2000) {
		t.Fatal("root with trusted sudo owner must reject other user's group-writable parent")
	}
	if !shouldRejectGroupWritableParent(0, 0) {
		t.Fatal("root with trusted sudo owner must still reject root-owned group-writable parent")
	}
}
