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
			if err := serveMockAndroidVPNRequest(connection, requests, &started, rejectStart); err != nil {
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

func serveMockAndroidVPNRequest(connection net.Conn, requests chan<- androidVPNTestRequest, started *bool, rejectStart bool) error {
	line, err := bufio.NewReader(connection).ReadBytes('\n')
	if err != nil {
		return fmt.Errorf("read request: %w", err)
	}
	var request androidVPNTestRequest
	if err := json.Unmarshal(line, &request); err != nil {
		return fmt.Errorf("decode request: %w", err)
	}
	requests <- request
	if request.Operation == "START" && !rejectStart {
		*started = true
	}
	if request.Operation == "STOP" {
		*started = false
	}
	response := map[string]any{
		"version": request.Version, "request_id": request.RequestID, "ok": true,
		"service_state": "connected",
	}
	if request.Operation == "START" && rejectStart {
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
