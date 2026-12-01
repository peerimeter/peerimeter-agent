package platform

import "testing"

func TestAndroidEndpointRecoveryRequiresUserspaceEngine(t *testing.T) {
	legacy, err := SelectEngine("auto", AndroidVPN())
	if err != nil {
		t.Fatalf("select legacy Android VPN engine: %v", err)
	}
	if SupportsEndpointRecovery(legacy) {
		t.Fatal("legacy Android GoBackend must not run endpoint recovery")
	}

	userspace, err := SelectEngine("userspace", AndroidVPN())
	if err != nil {
		t.Fatalf("select Android userspace engine: %v", err)
	}
	if !SupportsEndpointRecovery(userspace) {
		t.Fatal("Android userspace VPN should run endpoint recovery through its active socket")
	}
}
