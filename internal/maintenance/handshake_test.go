package maintenance

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type fakeHandshakeInspector struct {
	calls atomic.Int32
	fn    func(call int32) (PeerHandshake, error)
}

func (f *fakeHandshakeInspector) InspectPeer(_ context.Context, _, _ string) (PeerHandshake, error) {
	return f.fn(f.calls.Add(1))
}

func TestWaitForFreshHandshakeRequiresFreshTimestampAndRx(t *testing.T) {
	t0 := time.Now().UTC()
	inspector := &fakeHandshakeInspector{
		fn: func(call int32) (PeerHandshake, error) {
			switch call {
			case 1:
				// Stale handshake before t0.
				return PeerHandshake{LastHandshakeTime: t0.Add(-5 * time.Second), ReceiveBytes: 128}, nil
			case 2:
				// Fresh timestamp, but 0 rx bytes when requireRx is true.
				return PeerHandshake{LastHandshakeTime: t0.Add(time.Second), ReceiveBytes: 0}, nil
			default:
				return PeerHandshake{LastHandshakeTime: t0.Add(2 * time.Second), ReceiveBytes: 64}, nil
			}
		},
	}

	hs, err := WaitForFreshHandshake(context.Background(), inspector, "pm-support", "pub", t0, true, time.Second, 5*time.Millisecond)
	if err != nil {
		t.Fatalf("WaitForFreshHandshake() error = %v", err)
	}
	if !hs.LastHandshakeTime.After(t0) || hs.ReceiveBytes <= 0 {
		t.Fatalf("unexpected handshake result: %#v", hs)
	}
	if inspector.calls.Load() < 3 {
		t.Fatalf("expected at least 3 polls, got %d", inspector.calls.Load())
	}
}

func TestWaitForFreshHandshakeTimesOut(t *testing.T) {
	t0 := time.Now().UTC()
	inspector := &fakeHandshakeInspector{
		fn: func(_ int32) (PeerHandshake, error) {
			return PeerHandshake{LastHandshakeTime: t0.Add(-time.Minute), ReceiveBytes: 0}, nil
		},
	}

	_, err := WaitForFreshHandshake(context.Background(), inspector, "pm-support", "pub", t0, true, 30*time.Millisecond, 5*time.Millisecond)
	if err == nil {
		t.Fatal("expected timeout error when no fresh handshake arrives")
	}
}

func TestEnsureLocalKeypairAndWriteWGQuickConfig(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "maintenance.key")
	priv1, pub1, err := EnsureLocalKeypair(keyPath)
	if err != nil {
		t.Fatalf("EnsureLocalKeypair() error = %v", err)
	}
	priv2, pub2, err := EnsureLocalKeypair(keyPath)
	if err != nil {
		t.Fatalf("EnsureLocalKeypair() second call error = %v", err)
	}
	if priv1 != priv2 || pub1 != pub2 || priv1 == "" || pub1 == "" {
		t.Fatalf("keypair was not persisted consistently")
	}
	_, peerPublicKey, err := EnsureLocalKeypair(filepath.Join(dir, "peer.key"))
	if err != nil {
		t.Fatalf("EnsureLocalKeypair() peer key error = %v", err)
	}

	confPath := filepath.Join(dir, "pm-support.conf")
	err = WriteWGQuickConfig(confPath, priv1, "10.250.0.2", 51821, []WGQuickPeer{
		{PublicKey: peerPublicKey, AllowedIPs: []string{"10.250.0.1/32"}, Endpoint: "203.0.113.10:51821", PersistentKeepalive: 25},
	}, ValidationOptions{TargetOS: "linux"})
	if err != nil {
		t.Fatalf("WriteWGQuickConfig() error = %v", err)
	}
	raw, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "PersistentKeepalive = 25") || !strings.Contains(string(raw), "AllowedIPs = 10.250.0.1/32") {
		t.Fatalf("unexpected pm-support.conf content:\n%s", string(raw))
	}

	// Reject default route in AllowedIPs.
	err = WriteWGQuickConfig(confPath, priv1, "10.250.0.2", 51821, []WGQuickPeer{
		{PublicKey: peerPublicKey, AllowedIPs: []string{"0.0.0.0/0"}, Endpoint: "203.0.113.10:51821", PersistentKeepalive: 25},
	}, ValidationOptions{TargetOS: "linux"})
	if err == nil {
		t.Fatal("expected WriteWGQuickConfig to reject 0.0.0.0/0 AllowedIPs")
	}
}
