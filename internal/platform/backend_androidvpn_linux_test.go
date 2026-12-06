package platform

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/config"
)

type androidVPNTestRequest struct {
	Version         int    `json:"version"`
	RequestID       string `json:"request_id"`
	Operation       string `json:"operation"`
	SessionID       string `json:"session_id"`
	NetworkID       string `json:"network_id"`
	NetworkName     string `json:"network_name"`
	InterfaceName   string `json:"interface_name"`
	WireGuardConfig string `json:"wireguard_config"`
	Engine          string `json:"engine"`
	MTU             int    `json:"mtu"`
}

func TestAndroidVPNBackendUsesMockedAppSocket(t *testing.T) {
	listener, err := net.Listen("unix", fmt.Sprintf("@peerimeter-vpn-test-%d", os.Getpid()))
	if err != nil {
		t.Fatalf("listen on mocked Android VPN socket: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	requests := serveMockAndroidVPN(t, listener, 4)
	backend := androidVPNBackend{socketName: listener.Addr().String()}
	desired := androidVPNTestDesired()

	session, err := backend.Start(context.Background(), desired)
	if err != nil {
		t.Fatalf("start Android VPN session: %v", err)
	}
	preflightRequest := receiveAndroidVPNTestRequest(t, requests)
	if preflightRequest.Operation != "STATUS" {
		t.Fatalf("preflight request = %+v, want STATUS", preflightRequest)
	}
	startRequest := receiveAndroidVPNTestRequest(t, requests)
	if startRequest.Operation != "START" || startRequest.NetworkID != desired.Config.Network.ID {
		t.Fatalf("start request = %+v", startRequest)
	}
	if startRequest.SessionID == "" {
		t.Fatal("START request has no session ID")
	}
	if startRequest.NetworkName != desired.Config.Network.Name || startRequest.InterfaceName != desired.InterfaceName {
		t.Fatalf("start identity = %+v", startRequest)
	}
	if !strings.Contains(startRequest.WireGuardConfig, "PrivateKey = "+base64.StdEncoding.EncodeToString(desired.PrivateKey[:])) ||
		!strings.Contains(startRequest.WireGuardConfig, "PublicKey = "+desired.Config.Peers[0].PublicKey) ||
		!strings.Contains(startRequest.WireGuardConfig, "Endpoint = "+desired.Config.Peers[0].Endpoint) {
		t.Fatalf("start request did not include the expected WireGuard configuration")
	}

	snapshot, err := session.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("inspect Android VPN session: %v", err)
	}
	statusRequest := receiveAndroidVPNTestRequest(t, requests)
	if statusRequest.Operation != "STATUS" || snapshot.NetworkID != desired.Config.Network.ID || snapshot.State != "connected" {
		t.Fatalf("snapshot = %+v, request = %+v", snapshot, statusRequest)
	}

	if err := session.Close(context.Background()); err != nil {
		t.Fatalf("stop Android VPN session: %v", err)
	}
	stopRequest := receiveAndroidVPNTestRequest(t, requests)
	if stopRequest.Operation != "STOP" || stopRequest.NetworkID != desired.Config.Network.ID {
		t.Fatalf("stop request = %+v", stopRequest)
	}
	if stopRequest.SessionID != startRequest.SessionID {
		t.Fatalf("STOP session ID = %q, want START session ID %q", stopRequest.SessionID, startRequest.SessionID)
	}
}

func TestAndroidVPNForceStopRetriesOwnedStopRequest(t *testing.T) {
	for index, test := range []struct {
		name             string
		active           uint64
		pendingSessionID string
		pendingStopID    string
		wantSessionID    string
	}{
		{name: "pending start with no active generation", active: 0, pendingSessionID: "pending-start", wantSessionID: "pending-start"},
		{name: "timed out stop retries the same session", active: 41, pendingStopID: "pending-stop", wantSessionID: "pending-stop"},
	} {
		t.Run(test.name, func(t *testing.T) {
			listener, err := net.Listen("unix", fmt.Sprintf("@peerimeter-vpn-force-test-%d-%d", os.Getpid(), index))
			if err != nil {
				t.Fatalf("listen on mocked Android VPN socket: %v", err)
			}
			t.Cleanup(func() { _ = listener.Close() })
			requests := serveMockAndroidVPNWithState(t, listener, 1, true)
			backend := androidVPNBackend{socketName: listener.Addr().String()}

			androidVPNSessionState.Lock()
			previousGeneration := androidVPNSessionState.generation
			previousActive := androidVPNSessionState.active
			previousNetworkID := androidVPNSessionState.networkID
			generation := uint64(41)
			androidVPNSessionState.generation = generation
			androidVPNSessionState.active = test.active
			androidVPNSessionState.networkID = "home-test"
			androidVPNSessionState.Unlock()
			t.Cleanup(func() {
				androidVPNSessionState.Lock()
				androidVPNSessionState.generation = previousGeneration
				androidVPNSessionState.active = previousActive
				androidVPNSessionState.networkID = previousNetworkID
				androidVPNSessionState.Unlock()
			})

			session := &androidVPNSession{
				backend:    backend,
				desired:    Desired{Config: config.Config{Network: config.Network{ID: "home-test"}}},
				generation: generation, sessionID: "current-session", pendingSessionID: test.pendingSessionID,
				pendingStopID: test.pendingStopID,
			}
			if err := session.ForceStop(context.Background()); err != nil {
				t.Fatalf("force stop owned Android session: %v", err)
			}
			request := receiveAndroidVPNTestRequest(t, requests)
			if request.Operation != "STOP" || request.SessionID != test.wantSessionID || request.NetworkID != "home-test" {
				t.Fatalf("session-bound stop request = %+v", request)
			}
		})
	}
}

func TestAndroidVPNForceStopDoesNotStopReplacementWithPendingStart(t *testing.T) {
	androidVPNSessionState.Lock()
	previousGeneration := androidVPNSessionState.generation
	previousActive := androidVPNSessionState.active
	previousNetworkID := androidVPNSessionState.networkID
	generation := previousGeneration + 1
	androidVPNSessionState.generation = generation + 1
	androidVPNSessionState.active = generation + 1
	androidVPNSessionState.networkID = "home-test"
	androidVPNSessionState.Unlock()
	t.Cleanup(func() {
		androidVPNSessionState.Lock()
		androidVPNSessionState.generation = previousGeneration
		androidVPNSessionState.active = previousActive
		androidVPNSessionState.networkID = previousNetworkID
		androidVPNSessionState.Unlock()
	})

	session := &androidVPNSession{
		backend:    androidVPNBackend{socketName: "invalid-socket"},
		desired:    Desired{Config: config.Config{Network: config.Network{ID: "home-test"}}},
		generation: generation, pendingSessionID: "stale-pending-start",
	}
	if err := session.ForceStop(context.Background()); !errors.Is(err, ErrSessionReplaced) {
		t.Fatalf("old session force stop = %v, want replaced-session result", err)
	}
	if session.pendingSessionID != "" || !session.closed {
		t.Fatal("superseded pending session was not discarded safely")
	}
	androidVPNSessionState.Lock()
	defer androidVPNSessionState.Unlock()
	if androidVPNSessionState.active != generation+1 || androidVPNSessionState.networkID != "home-test" {
		t.Fatal("old pending session force stop disturbed replacement generation")
	}
}

func TestAndroidUserspaceStartRequestsTunnelMTUFromCompanion(t *testing.T) {
	listener, err := net.Listen("unix", fmt.Sprintf("@peerimeter-vpn-mtu-test-%d", os.Getpid()))
	if err != nil {
		t.Fatalf("listen on mocked Android VPN socket: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	requests := serveMockAndroidVPN(t, listener, 1)
	backend := androidVPNBackend{userspace: true, socketName: listener.Addr().String()}
	if _, err := backend.send(context.Background(), "START", androidVPNTestDesired(), "session-test"); err != nil {
		t.Fatalf("send Android userspace START request: %v", err)
	}
	request := receiveAndroidVPNTestRequest(t, requests)
	if request.Operation != "START" || request.Engine != "userspace" || request.MTU != defaultTunnelMTU {
		t.Fatalf("userspace START tunnel settings = %+v, want engine=userspace and MTU=%d", request, defaultTunnelMTU)
	}
}

func TestSelectBackendDetectsNixOnDroid(t *testing.T) {
	backend, err := SelectBackend("", "com.termux.nix")
	if err != nil {
		t.Fatalf("select backend: %v", err)
	}
	if !IsAndroidVPN(backend) {
		t.Fatalf("selected backend = %T, want Android VPN", backend)
	}
}

func TestAndroidVPNStartDoesNotStopAnAlreadyActiveTunnel(t *testing.T) {
	listener, err := net.Listen("unix", fmt.Sprintf("@peerimeter-vpn-active-test-%d", os.Getpid()))
	if err != nil {
		t.Fatalf("listen on mocked Android VPN socket: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	requests := serveMockAndroidVPNWithState(t, listener, 1, true)
	backend := androidVPNBackend{socketName: listener.Addr().String()}
	if _, err := backend.Start(context.Background(), androidVPNTestDesired()); err == nil || !strings.Contains(err.Error(), "already active") {
		t.Fatalf("Start() with active tunnel error = %v", err)
	}
	if request := receiveAndroidVPNTestRequest(t, requests); request.Operation != "STATUS" {
		t.Fatalf("request for already-active tunnel = %+v, want STATUS only", request)
	}
	if len(requests) != 0 {
		t.Fatalf("unexpected follow-up request could stop the existing tunnel")
	}
}

func TestAndroidVPNRejectedStartDoesNotStopAnotherPendingStart(t *testing.T) {
	listener, err := net.Listen("unix", fmt.Sprintf("@peerimeter-vpn-reject-test-%d", os.Getpid()))
	if err != nil {
		t.Fatalf("listen on mocked Android VPN socket: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	requests := serveMockAndroidVPNWithOptions(t, listener, 2, false, true)
	backend := androidVPNBackend{socketName: listener.Addr().String()}
	if _, err := backend.Start(context.Background(), androidVPNTestDesired()); err == nil || !strings.Contains(err.Error(), "start already in progress") {
		t.Fatalf("Start() rejection error = %v", err)
	}
	for _, operation := range []string{"STATUS", "START"} {
		if request := receiveAndroidVPNTestRequest(t, requests); request.Operation != operation {
			t.Fatalf("rejected start request = %+v, want %s", request, operation)
		}
	}
	if len(requests) != 0 {
		t.Fatal("rejected start triggered STOP and could cancel another pending start")
	}
}

func TestAndroidVPNReconcileRestoresPreviousTunnelAfterRestartRejection(t *testing.T) {
	listener, err := net.Listen("unix", fmt.Sprintf("@peerimeter-vpn-restore-test-%d", os.Getpid()))
	if err != nil {
		t.Fatalf("listen on mocked Android VPN socket: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	requests := serveMockAndroidVPNWithStartRejection(t, listener, 4, true, false, "pm-next")
	backend := androidVPNBackend{socketName: listener.Addr().String()}
	previous := androidVPNTestDesired()
	next := cloneDesired(previous)
	next.InterfaceName = "pm-next"
	session := &androidVPNSession{
		backend: backend, desired: previous, generation: 42, sessionID: "previous-session", running: true,
	}
	androidVPNSessionState.Lock()
	androidVPNSessionState.active = session.generation
	androidVPNSessionState.networkID = previous.Config.Network.ID
	androidVPNSessionState.Unlock()
	t.Cleanup(func() {
		androidVPNSessionState.Lock()
		androidVPNSessionState.active = 0
		androidVPNSessionState.networkID = ""
		androidVPNSessionState.Unlock()
	})

	if err := session.Reconcile(context.Background(), next); err == nil || !strings.Contains(err.Error(), "restart Android VPN") {
		t.Fatalf("Reconcile() restart error = %v, want the rejected restart reported", err)
	}
	if !session.running || session.desired.InterfaceName != previous.InterfaceName || session.sessionID == "previous-session" {
		t.Fatalf("session after rejected restart = running %t, interface %q, session ID %q; previous tunnel was not restored", session.running, session.desired.InterfaceName, session.sessionID)
	}
	for _, expected := range []struct {
		operation, interfaceName string
	}{
		{operation: "STOP"},
		{operation: "START", interfaceName: next.InterfaceName},
		{operation: "START", interfaceName: previous.InterfaceName},
	} {
		request := receiveAndroidVPNTestRequest(t, requests)
		if request.Operation != expected.operation || expected.interfaceName != "" && request.InterfaceName != expected.interfaceName {
			t.Fatalf("restart recovery request = %+v, want %s for interface %q", request, expected.operation, expected.interfaceName)
		}
	}
	if err := session.Close(context.Background()); err != nil {
		t.Fatalf("close restored Android VPN session: %v", err)
	}
	if request := receiveAndroidVPNTestRequest(t, requests); request.Operation != "STOP" || request.SessionID != session.sessionID {
		t.Fatalf("restored session cleanup request = %+v, want STOP for session %q", request, session.sessionID)
	}
}

func TestAndroidVPNStaleSessionCloseDoesNotStopReplacementSession(t *testing.T) {
	listener, err := net.Listen("unix", fmt.Sprintf("@peerimeter-vpn-replace-test-%d", os.Getpid()))
	if err != nil {
		t.Fatalf("listen on mocked Android VPN socket: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	requests := serveMockAndroidVPN(t, listener, 7)
	backend := androidVPNBackend{socketName: listener.Addr().String()}
	desired := androidVPNTestDesired()

	first, err := backend.Start(context.Background(), desired)
	if err != nil {
		t.Fatalf("start first session: %v", err)
	}
	for _, operation := range []string{"STATUS", "START"} {
		if request := receiveAndroidVPNTestRequest(t, requests); request.Operation != operation {
			t.Fatalf("first session request = %+v, want %s", request, operation)
		}
	}
	if err := backend.Stop(context.Background(), desired.Config.Network.ID); err != nil {
		t.Fatalf("stop first session: %v", err)
	}
	if request := receiveAndroidVPNTestRequest(t, requests); request.Operation != "STATUS" {
		t.Fatalf("first session stop preflight request = %+v", request)
	}
	if request := receiveAndroidVPNTestRequest(t, requests); request.Operation != "STOP" {
		t.Fatalf("first session stop request = %+v", request)
	}

	second, err := backend.Start(context.Background(), desired)
	if err != nil {
		t.Fatalf("start replacement session: %v", err)
	}
	for _, operation := range []string{"STATUS", "START"} {
		if request := receiveAndroidVPNTestRequest(t, requests); request.Operation != operation {
			t.Fatalf("replacement session request = %+v, want %s", request, operation)
		}
	}
	if err := first.Close(context.Background()); err != nil {
		t.Fatalf("close stale first session: %v", err)
	}
	if len(requests) != 0 {
		t.Fatal("stale session close sent a request that could stop the replacement")
	}
	if err := second.Close(context.Background()); err != nil {
		t.Fatalf("close replacement session: %v", err)
	}
	if request := receiveAndroidVPNTestRequest(t, requests); request.Operation != "STOP" {
		t.Fatalf("replacement stop request = %+v", request)
	}
}

func TestAndroidVPNStopForAnotherNetworkPreservesActiveSession(t *testing.T) {
	listener, err := net.Listen("unix", fmt.Sprintf("@peerimeter-vpn-mismatch-stop-%d", os.Getpid()))
	if err != nil {
		t.Fatalf("listen on mocked Android VPN socket: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	requests := serveMockAndroidVPN(t, listener, 4)
	backend := androidVPNBackend{socketName: listener.Addr().String()}
	desired := androidVPNTestDesired()
	session, err := backend.Start(context.Background(), desired)
	if err != nil {
		t.Fatalf("start Android VPN session: %v", err)
	}
	for _, operation := range []string{"STATUS", "START"} {
		if request := receiveAndroidVPNTestRequest(t, requests); request.Operation != operation {
			t.Fatalf("start request = %+v, want %s", request, operation)
		}
	}
	if err := backend.Stop(context.Background(), "other-network"); err == nil || !strings.Contains(err.Error(), "refusing to stop") {
		t.Fatalf("mismatched stop error = %v", err)
	}
	if request := receiveAndroidVPNTestRequest(t, requests); request.Operation != "STATUS" {
		t.Fatalf("mismatched stop status request = %+v", request)
	}
	if err := session.Close(context.Background()); err != nil {
		t.Fatalf("close active session after mismatched stop: %v", err)
	}
	if request := receiveAndroidVPNTestRequest(t, requests); request.Operation != "STOP" || request.NetworkID != desired.Config.Network.ID {
		t.Fatalf("active session cleanup request = %+v", request)
	}
}

func androidVPNTestDesired() Desired {
	peerKey := make([]byte, 32)
	peerKey[0] = 2
	return Desired{
		PrivateKey:    [32]byte{1},
		InterfaceName: "pm-test",
		Config: config.Config{
			Version: 1,
			Mode:    "static",
			Network: config.Network{ID: "network-test", Name: "test"},
			Interface: config.Interface{
				Address:    []string{"10.23.0.1/32"},
				ListenPort: 51820,
			},
			Peers: []config.Peer{{
				PublicKey:  base64.StdEncoding.EncodeToString(peerKey),
				AllowedIPs: []string{"10.23.0.2/32"},
				Endpoint:   "192.0.2.2:51820",
			}},
		},
	}
}

func serveMockAndroidVPN(t *testing.T, listener net.Listener, requestCount int) <-chan androidVPNTestRequest {
	return serveMockAndroidVPNWithState(t, listener, requestCount, false)
}

func serveMockAndroidVPNWithState(t *testing.T, listener net.Listener, requestCount int, startedInitially bool) <-chan androidVPNTestRequest {
	return serveMockAndroidVPNWithOptions(t, listener, requestCount, startedInitially, false)
}

func serveMockAndroidVPNWithOptions(t *testing.T, listener net.Listener, requestCount int, startedInitially, rejectStart bool) <-chan androidVPNTestRequest {
	return serveMockAndroidVPNWithStartRejection(t, listener, requestCount, startedInitially, rejectStart, "")
}

func serveMockAndroidVPNWithStartRejection(t *testing.T, listener net.Listener, requestCount int, startedInitially, rejectStart bool, rejectedInterface string) <-chan androidVPNTestRequest {
	t.Helper()
	requests := make(chan androidVPNTestRequest, requestCount+8)
	serverErrors := make(chan error, 1)
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		started := startedInitially
		for {
			connection, err := listener.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				serverErrors <- err
				return
			}
			if err := serveMockAndroidVPNRequest(connection, requests, &started, rejectStart, rejectedInterface); err != nil {
				serverErrors <- err
				_ = connection.Close()
				return
			}
			_ = connection.Close()
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		<-serverDone
		select {
		case err := <-serverErrors:
			t.Errorf("mock Android VPN server: %v", err)
		default:
		}
	})
	return requests
}

func serveMockAndroidVPNRequest(connection net.Conn, requests chan<- androidVPNTestRequest, started *bool, rejectStart bool, rejectedInterface string) error {
	line, err := bufio.NewReader(connection).ReadBytes('\n')
	if err != nil {
		return fmt.Errorf("read request: %w", err)
	}
	var request androidVPNTestRequest
	if err := json.Unmarshal(line, &request); err != nil {
		return fmt.Errorf("decode request: %w", err)
	}
	requests <- request
	rejected := request.Operation == "START" && (rejectStart || request.InterfaceName == rejectedInterface && rejectedInterface != "")
	if request.Operation == "START" && !rejected {
		*started = true
	}
	if request.Operation == "STOP" {
		*started = false
	}
	response := map[string]any{
		"version": request.Version, "request_id": request.RequestID, "ok": true,
		"service_state": "connected",
	}
	if rejected {
		response["ok"] = false
		response["error"] = map[string]string{"code": "start_in_progress", "message": "start already in progress"}
	}
	if request.Operation == "STATUS" {
		state := "disconnected"
		if *started {
			state = "connected"
		}
		response["snapshot"] = Snapshot{NetworkID: "network-test", NetworkName: "test", InterfaceName: "pm-test", State: state, Peers: []PeerState{}}
	}
	return json.NewEncoder(connection).Encode(response)
}

func receiveAndroidVPNTestRequest(t *testing.T, requests <-chan androidVPNTestRequest) androidVPNTestRequest {
	t.Helper()
	select {
	case request := <-requests:
		if request.Version != 1 || request.RequestID == "" {
			t.Fatalf("request protocol identity = %+v", request)
		}
		return request
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Android VPN socket request")
		return androidVPNTestRequest{}
	}
}
