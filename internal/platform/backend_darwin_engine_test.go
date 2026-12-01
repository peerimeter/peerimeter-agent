//go:build darwin

package platform

import "testing"

func TestMacOSEngineSelectionKeepsSTUNMultiplexingOptIn(t *testing.T) {
	auto, err := SelectEngine("auto", Native())
	if err != nil {
		t.Fatalf("select automatic macOS engine: %v", err)
	}
	if _, ok := auto.(nativeBackend); !ok {
		t.Fatalf("automatic macOS backend has type %T, want nativeBackend", auto)
	}

	userspace, err := SelectEngine("userspace", Native())
	if err != nil {
		t.Fatalf("select explicit macOS userspace engine: %v", err)
	}
	if _, ok := userspace.(darwinUserspaceBackend); !ok {
		t.Fatalf("explicit userspace backend has type %T, want darwinUserspaceBackend", userspace)
	}
}
