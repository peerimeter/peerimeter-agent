package maintenance

import (
	"context"
	"errors"
	"fmt"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"
)

const (
	defaultHandshakeWaitTimeout  = 45 * time.Second
	defaultHandshakePollInterval = 500 * time.Millisecond
)

// PeerHandshake describes the observed WireGuard handshake and traffic
// counters for a single peer on a local WireGuard interface.
type PeerHandshake struct {
	PublicKey         string
	LastHandshakeTime time.Time
	ReceiveBytes      int64
}

// HandshakeInspector queries live WireGuard peer handshake telemetry.
type HandshakeInspector interface {
	InspectPeer(ctx context.Context, iface, peerPublicKey string) (PeerHandshake, error)
}

// WgctrlHandshakeInspector reads live peer handshakes via wgctrl.
type WgctrlHandshakeInspector struct{}

// InspectPeer returns the latest handshake timestamp and received bytes for
// peerPublicKey on iface.
func (WgctrlHandshakeInspector) InspectPeer(_ context.Context, iface, peerPublicKey string) (PeerHandshake, error) {
	if iface == "" || peerPublicKey == "" {
		return PeerHandshake{}, errors.New("interface and peer public key are required")
	}
	client, err := wgctrl.New()
	if err != nil {
		return PeerHandshake{}, fmt.Errorf("open wgctrl client: %w", err)
	}
	defer func() { _ = client.Close() }()

	dev, err := client.Device(iface)
	if err != nil {
		return PeerHandshake{}, fmt.Errorf("inspect WireGuard device %s: %w", iface, err)
	}
	for _, peer := range dev.Peers {
		if peer.PublicKey.String() == peerPublicKey {
			return PeerHandshake{
				PublicKey:         peerPublicKey,
				LastHandshakeTime: peer.LastHandshakeTime.UTC(),
				ReceiveBytes:      peer.ReceiveBytes,
			}, nil
		}
	}
	return PeerHandshake{}, fmt.Errorf("peer %s not found on interface %s", peerPublicKey, iface)
}

// WaitForFreshHandshake polls inspector until a handshake strictly newer than
// since is observed (and ReceiveBytes > 0 when requireRx is true), or timeout
// / ctx expires.
func WaitForFreshHandshake(
	ctx context.Context,
	inspector HandshakeInspector,
	iface, peerPublicKey string,
	since time.Time,
	requireRx bool,
	timeout, pollInterval time.Duration,
) (PeerHandshake, error) {
	if inspector == nil {
		return PeerHandshake{}, errors.New("handshake inspector is unavailable")
	}
	if timeout <= 0 {
		timeout = defaultHandshakeWaitTimeout
	}
	if pollInterval <= 0 {
		pollInterval = defaultHandshakePollInterval
	}
	deadlineCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var lastErr error
	check := func() (PeerHandshake, bool) {
		type result struct {
			hs  PeerHandshake
			err error
		}
		ch := make(chan result, 1)
		go func() {
			hs, err := inspector.InspectPeer(deadlineCtx, iface, peerPublicKey)
			ch <- result{hs: hs, err: err}
		}()
		select {
		case <-deadlineCtx.Done():
			return PeerHandshake{}, false
		case res := <-ch:
			if res.err != nil {
				lastErr = res.err
				return PeerHandshake{}, false
			}
			if res.hs.LastHandshakeTime.After(since) && (!requireRx || res.hs.ReceiveBytes > 0) {
				return res.hs, true
			}
			return PeerHandshake{}, false
		}
	}

	if hs, ok := check(); ok {
		return hs, nil
	}
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-deadlineCtx.Done():
			if lastErr != nil && ctx.Err() == nil {
				return PeerHandshake{}, fmt.Errorf("fresh WireGuard handshake not observed within %s (%w)", timeout, lastErr)
			}
			return PeerHandshake{}, fmt.Errorf("fresh WireGuard handshake not observed within %s: %w", timeout, deadlineCtx.Err())
		case <-ticker.C:
			if hs, ok := check(); ok {
				return hs, nil
			}
		}
	}
}
