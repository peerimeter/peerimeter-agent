package agent

import (
	"context"
	"errors"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/hostfile"
	"github.com/peerimeter/peerimeter-agent/internal/platform"
)

type fake struct {
	started            chan struct{}
	closed             bool
	startErr, closeErr error
	refreshDone        <-chan struct{}
}

type forceStopBackend struct {
	state     string
	stopCalls int
	stopErr   error
}

func (backend *forceStopBackend) Start(context.Context, platform.Desired) (platform.Session, error) {
	return &forceStopSession{backend: backend}, nil
}
func (backend *forceStopBackend) Inspect(context.Context) (platform.Snapshot, error) {
	return platform.Snapshot{State: backend.state}, nil
}

type forceStopSession struct {
	backend      *forceStopBackend
	err          error
	forceStopErr error
	leaveActive  bool
}

func (*forceStopSession) Reconcile(context.Context, platform.Desired) error { return nil }
func (*forceStopSession) Snapshot(context.Context) (platform.Snapshot, error) {
	return platform.Snapshot{}, nil
}
func (session *forceStopSession) Close(context.Context) error {
	if session.err == nil && !session.leaveActive {
		session.backend.state = "disconnected"
	}
	return session.err
}
func (session *forceStopSession) ForceStop(context.Context) error {
	session.backend.stopCalls++
	if session.forceStopErr != nil {
		return session.forceStopErr
	}
	if session.backend.stopErr == nil {
		session.backend.state = "disconnected"
	}
	return session.backend.stopErr
}

func TestCloseSessionForcesStopWhenAndroidTunnelRemainsActive(t *testing.T) {
	backend := &forceStopBackend{state: "connected"}
	session := &forceStopSession{backend: backend, err: errors.New("graceful stop timed out")}
	if err := closeSessionWithFallback(context.Background(), backend, session, "home-test"); err != nil {
		t.Fatal(err)
	}
	if backend.stopCalls != 1 || backend.state != "disconnected" {
		t.Fatalf("force stop calls=%d state=%q", backend.stopCalls, backend.state)
	}
}

func TestCloseSessionDoesNotForceStopAfterGracefulStop(t *testing.T) {
	backend := &forceStopBackend{state: "connected"}
	session := &forceStopSession{backend: backend}
	if err := closeSessionWithFallback(context.Background(), backend, session, "home-test"); err != nil {
		t.Fatal(err)
	}
	if backend.stopCalls != 0 || backend.state != "disconnected" {
		t.Fatalf("force stop calls=%d state=%q", backend.stopCalls, backend.state)
	}
}

func TestCloseSessionDoesNotStopWithoutOwningSession(t *testing.T) {
	backend := &forceStopBackend{state: "connected"}
	if err := closeSessionWithFallback(context.Background(), backend, nil, "home-test"); err != nil {
		t.Fatal(err)
	}
	if backend.stopCalls != 0 || backend.state != "connected" {
		t.Fatalf("stop calls=%d state=%q without an owning session", backend.stopCalls, backend.state)
	}
}

func TestCloseSessionAcceptsReplacementWithoutStoppingIt(t *testing.T) {
	backend := &forceStopBackend{state: "connected"}
	session := &forceStopSession{
		backend: backend, forceStopErr: platform.ErrSessionReplaced, leaveActive: true,
	}
	if err := closeSessionWithFallback(context.Background(), backend, session, "home-test"); err != nil {
		t.Fatal(err)
	}
	if backend.stopCalls != 1 || backend.state != "connected" {
		t.Fatalf("force stop calls=%d replacement state=%q", backend.stopCalls, backend.state)
	}
}

func (f *fake) Start(context.Context, platform.Desired) (platform.Session, error) {
	if f.startErr != nil {
		return nil, f.startErr
	}
	close(f.started)
	return f, nil
}
func (f *fake) Inspect(context.Context) (platform.Snapshot, error)  { return platform.Snapshot{}, nil }
func (f *fake) Reconcile(context.Context, platform.Desired) error   { return nil }
func (f *fake) Snapshot(context.Context) (platform.Snapshot, error) { return platform.Snapshot{}, nil }
func (f *fake) Close(ctx context.Context) error {
	if ctx.Err() != nil {
		return errors.New("cleanup context already canceled")
	}
	if f.refreshDone != nil {
		select {
		case <-f.refreshDone:
		default:
			return errors.New("cleanup ran before refresh worker stopped")
		}
	}
	f.closed = true
	return f.closeErr
}

func TestManagedRefreshStopsBeforeSessionCleanup(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	refreshStarted := make(chan struct{})
	refreshDone := make(chan struct{})
	var startedOnce, doneOnce sync.Once
	f := &fake{started: make(chan struct{}), refreshDone: refreshDone}
	tempRoot := os.TempDir()
	if runtime.GOOS != "windows" {
		tempRoot = "/tmp"
	}
	dir, err := os.MkdirTemp(tempRoot, "pm-")
	if err != nil && tempRoot != os.TempDir() {
		dir, err = os.MkdirTemp(os.TempDir(), "pm-")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	result := make(chan error, 1)
	go func() {
		result <- RunManagedWithRefresh(ctx, ManagedOptions{Backend: f, Desired: platform.Desired{Config: config.Config{Network: config.Network{ID: "net-a"}}}, Directory: dir, Reload: func(refreshCtx context.Context) (platform.Desired, error) {
			startedOnce.Do(func() { close(refreshStarted) })
			<-refreshCtx.Done()
			doneOnce.Do(func() { close(refreshDone) })
			return platform.Desired{}, refreshCtx.Err()
		}, InstanceID: "instance", RefreshInterval: time.Millisecond})
	}()
	<-f.started
	select {
	case <-refreshStarted:
	case err := <-result:
		t.Fatalf("managed run ended before refresh started: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("refresh worker did not start")
	}
	cancel()
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	if !f.closed {
		t.Fatal("session was not closed")
	}
}
func TestCancellationCleansWithLiveContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := &fake{started: make(chan struct{})}
	done := make(chan error, 1)
	go func() { done <- Run(ctx, f, platform.Desired{}) }()
	<-f.started
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !f.closed {
		t.Fatal("missing cleanup")
	}
}
func TestErrorsPropagate(t *testing.T) {
	sentinel := errors.New("failure")
	for _, startup := range []bool{true, false} {
		ctx, cancel := context.WithCancel(context.Background())
		f := &fake{started: make(chan struct{})}
		if startup {
			f.startErr = sentinel
			if err := Run(ctx, f, platform.Desired{}); !errors.Is(err, sentinel) {
				t.Fatalf("startup error lost: %v", err)
			}
			cancel()
			continue
		} else {
			f.closeErr = sentinel
		}
		done := make(chan error, 1)
		go func() { done <- Run(ctx, f, platform.Desired{}) }()
		if !startup {
			<-f.started
		}
		cancel()
		err := <-done
		if !errors.Is(err, sentinel) {
			t.Fatalf("error lost: %v", err)
		}
	}
}

func TestHostEntriesUseWireGuardAddressesInsteadOfEndpoints(t *testing.T) {
	peerKey := "peer-public-key"
	entries := hostEntries(platform.Snapshot{Peers: []platform.PeerState{{
		PublicKey:  peerKey,
		Endpoint:   "89.134.15.229:51820",
		AllowedIPs: []string{"10.88.0.9/32"},
	}}}, []config.Peer{{PublicKey: peerKey, Name: "home-nucbox5"}})
	if len(entries) != 1 {
		t.Fatalf("hostEntries() returned %d entries, want 1", len(entries))
	}
	if entries[0] != (hostfile.Entry{Name: "home-nucbox5", Address: "10.88.0.9"}) {
		t.Fatalf("host entry = %+v, want the peer's WireGuard address", entries[0])
	}
}

func TestWireGuardHostAddressRequiresHostPrefix(t *testing.T) {
	address, ok := wireGuardHostAddress([]string{"10.88.0.0/24", "fd88::9/128"})
	if !ok || address != "fd88::9" {
		t.Fatalf("wireGuardHostAddress() = %q, %v; want fd88::9, true", address, ok)
	}
	if _, ok := wireGuardHostAddress([]string{"10.88.0.0/24"}); ok {
		t.Fatal("wireGuardHostAddress() accepted a network route instead of a host address")
	}
}
