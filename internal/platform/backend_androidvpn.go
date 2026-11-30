package platform

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
)

const (
	androidVPNSocket       = "\x00peerimeter-vpn-v1"
	androidVPNSocketLabel  = "abstract Unix socket peerimeter-vpn-v1"
	androidVPNMessageLimit = 65_536
)

// AndroidVPN communicates with the Nix-on-Droid app over its private abstract socket.
func AndroidVPN() Backend               { return androidVPNBackend{socketName: androidVPNSocket} }
func IsAndroidVPN(backend Backend) bool { _, ok := backend.(androidVPNBackend); return ok }

func SelectBackend(backend, packageName string) (Backend, error) {
	switch backend {
	case "":
		if packageName == "com.termux.nix" {
			return AndroidVPN(), nil
		}
		return Native(), nil
	case "native":
		return Native(), nil
	case "android-vpn":
		return AndroidVPN(), nil
	default:
		return nil, fmt.Errorf("PEERIMETER_WG_BACKEND must be native or android-vpn; got %q", backend)
	}
}

type androidVPNBackend struct{ socketName string }
type androidVPNSession struct {
	backend          androidVPNBackend
	desired          Desired
	generation       uint64
	sessionID        string
	pendingSessionID string
	pendingStopID    string
	running          bool
	closed           bool
}

var androidVPNSessionState struct {
	sync.Mutex
	generation uint64
	active     uint64
	networkID  string
}

type androidVPNResponse struct {
	Version   int    `json:"version"`
	RequestID string `json:"request_id"`
	OK        bool   `json:"ok"`
	Error     *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
	ServiceState string   `json:"service_state"`
	Snapshot     Snapshot `json:"snapshot"`
}

type androidVPNServiceRejection struct{ message string }

func (rejection *androidVPNServiceRejection) Error() string { return rejection.message }

type androidVPNRequestError struct {
	err         error
	requestSent bool
}

func (requestError *androidVPNRequestError) Error() string { return requestError.err.Error() }
func (requestError *androidVPNRequestError) Unwrap() error { return requestError.err }

func (backend androidVPNBackend) Start(ctx context.Context, desired Desired) (Session, error) {
	androidVPNSessionState.Lock()
	defer androidVPNSessionState.Unlock()
	sessionID, err := newAndroidVPNSessionID()
	if err != nil {
		return nil, err
	}
	if err := validateAndroidVPNStatusSize(desired); err != nil {
		return nil, err
	}
	active, err := backend.Inspect(ctx)
	if err != nil {
		return nil, err
	}
	if active.State == "connected" || active.State == "up" {
		return nil, fmt.Errorf("Android VPN network %q is already active", active.NetworkID)
	}
	if err := backend.send(ctx, "START", desired, sessionID); err != nil {
		var requestError *androidVPNRequestError
		if errors.As(err, &requestError) && !requestError.requestSent {
			return nil, err
		}
		var rejected *androidVPNServiceRejection
		if errors.As(err, &rejected) {
			return nil, err
		}
		rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if rollbackErr := backend.stop(rollbackCtx, desired.Config.Network.ID, sessionID); rollbackErr != nil {
			return nil, errors.Join(err, fmt.Errorf("rollback Android VPN start: %w", rollbackErr))
		}
		return nil, err
	}
	androidVPNSessionState.generation++
	androidVPNSessionState.active = androidVPNSessionState.generation
	androidVPNSessionState.networkID = desired.Config.Network.ID
	return &androidVPNSession{backend: backend, desired: desired, generation: androidVPNSessionState.active, sessionID: sessionID, running: true}, nil
}

func newAndroidVPNSessionID() (string, error) {
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		return "", fmt.Errorf("cannot create Android VPN session ID: %w", err)
	}
	return hex.EncodeToString(value), nil
}

func (backend androidVPNBackend) Inspect(ctx context.Context) (Snapshot, error) {
	response, err := backend.request(ctx, "STATUS", nil)
	if err != nil {
		return Snapshot{}, err
	}
	snapshot := response.Snapshot
	if snapshot.State == "" {
		snapshot.State = response.ServiceState
	}
	return snapshot, nil
}

func (backend androidVPNBackend) Stop(ctx context.Context, networkID string) error {
	androidVPNSessionState.Lock()
	defer androidVPNSessionState.Unlock()
	if networkID != "" {
		active, err := backend.Inspect(ctx)
		if err != nil {
			return err
		}
		if active.State == "connected" || active.State == "up" {
			if active.NetworkID == "" || active.NetworkID != networkID {
				return fmt.Errorf("Android VPN network %q is active; refusing to stop it as network %q", active.NetworkID, networkID)
			}
		}
	}
	err := backend.stop(ctx, networkID, "")
	if err == nil && (networkID == "" || networkID == androidVPNSessionState.networkID) {
		androidVPNSessionState.active = 0
		androidVPNSessionState.networkID = ""
	}
	return err
}

func (backend androidVPNBackend) stop(ctx context.Context, networkID, sessionID string) error {
	_, err := backend.request(ctx, "STOP", map[string]any{"network_id": networkID, "session_id": sessionID})
	return err
}

func (backend androidVPNBackend) stopSession(ctx context.Context, networkID, sessionID string) error {
	if err := backend.stop(ctx, networkID, sessionID); err == nil {
		return nil
	} else {
		active, inspectErr := backend.Inspect(ctx)
		if inspectErr != nil {
			return errors.Join(err, fmt.Errorf("verify Android VPN state after stop: %w", inspectErr))
		}
		if active.State != "disconnected" && active.State != "stopped" && active.State != "down" {
			return err
		}
	}
	return nil
}

func (session *androidVPNSession) Reconcile(ctx context.Context, desired Desired) error {
	androidVPNSessionState.Lock()
	defer androidVPNSessionState.Unlock()
	if session.closed {
		return errors.New("Android VPN session is closed")
	}
	if desired.Config.Network.ID != session.desired.Config.Network.ID {
		return errors.New("Android VPN cannot change the active network identity")
	}
	if session.running && androidVPNSessionState.active != session.generation {
		return errors.New("Android VPN session no longer owns the active tunnel")
	}
	if !session.running && (session.pendingSessionID != "" || session.pendingStopID != "") && androidVPNSessionState.active != 0 && androidVPNSessionState.active != session.generation {
		return errors.New("Android VPN session no longer owns the active tunnel")
	}
	if session.running && desired.InterfaceName == session.desired.InterfaceName && desired.PrivateKey == session.desired.PrivateKey && reflect.DeepEqual(desired.Config, session.desired.Config) {
		return nil
	}
	if err := validateAndroidVPNStatusSize(desired); err != nil {
		return err
	}
	if session.pendingSessionID != "" {
		if err := session.backend.stopSession(ctx, session.desired.Config.Network.ID, session.pendingSessionID); err != nil {
			return fmt.Errorf("clean up uncertain Android VPN restart: %w", err)
		}
		session.pendingSessionID = ""
	}
	if session.pendingStopID != "" {
		if err := session.backend.stopSession(ctx, session.desired.Config.Network.ID, session.pendingStopID); err != nil {
			return fmt.Errorf("finish stopping Android VPN before applying configuration: %w", err)
		}
		session.pendingStopID = ""
		session.running = false
		if androidVPNSessionState.active == session.generation {
			androidVPNSessionState.active = 0
			androidVPNSessionState.networkID = ""
		}
	}
	if session.running {
		if err := session.backend.stop(ctx, session.desired.Config.Network.ID, session.sessionID); err != nil {
			session.pendingStopID = session.sessionID
			session.running = false
			return fmt.Errorf("stop Android VPN before applying configuration: %w", err)
		}
		session.running = false
		androidVPNSessionState.active = 0
		androidVPNSessionState.networkID = ""
	} else {
		active, err := session.backend.Inspect(ctx)
		if err != nil {
			return err
		}
		if active.State == "connected" || active.State == "up" {
			return fmt.Errorf("Android VPN network %q is already active", active.NetworkID)
		}
	}
	sessionID, err := newAndroidVPNSessionID()
	if err != nil {
		return err
	}
	if err := session.backend.send(ctx, "START", desired, sessionID); err != nil {
		var requestError *androidVPNRequestError
		var rejected *androidVPNServiceRejection
		if errors.As(err, &rejected) || errors.As(err, &requestError) && !requestError.requestSent {
			return fmt.Errorf("restart Android VPN with refreshed configuration: %w", err)
		}
		rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if rollbackErr := session.backend.stop(rollbackCtx, desired.Config.Network.ID, sessionID); rollbackErr != nil {
			session.pendingSessionID = sessionID
			return errors.Join(fmt.Errorf("restart Android VPN with refreshed configuration: %w", err), fmt.Errorf("rollback uncertain Android VPN restart: %w", rollbackErr))
		}
		return fmt.Errorf("restart Android VPN with refreshed configuration: %w", err)
	}
	androidVPNSessionState.generation++
	session.generation = androidVPNSessionState.generation
	session.sessionID = sessionID
	session.desired = desired
	session.running = true
	androidVPNSessionState.active = session.generation
	androidVPNSessionState.networkID = desired.Config.Network.ID
	return nil
}

func (session *androidVPNSession) Snapshot(ctx context.Context) (Snapshot, error) {
	return session.backend.Inspect(ctx)
}

func (session *androidVPNSession) Close(ctx context.Context) error {
	androidVPNSessionState.Lock()
	defer androidVPNSessionState.Unlock()
	if session.closed {
		return nil
	}
	if !session.running {
		if (session.pendingSessionID != "" || session.pendingStopID != "") && androidVPNSessionState.active != 0 && androidVPNSessionState.active != session.generation {
			session.pendingSessionID = ""
			session.pendingStopID = ""
			session.closed = true
			return nil
		}
		if session.pendingSessionID != "" {
			if err := session.backend.stopSession(ctx, session.desired.Config.Network.ID, session.pendingSessionID); err != nil {
				return err
			}
			session.pendingSessionID = ""
		}
		if session.pendingStopID != "" {
			if err := session.backend.stopSession(ctx, session.desired.Config.Network.ID, session.pendingStopID); err != nil {
				return err
			}
			session.pendingStopID = ""
			if androidVPNSessionState.active == session.generation {
				androidVPNSessionState.active = 0
				androidVPNSessionState.networkID = ""
			}
		}
		session.closed = true
		return nil
	}
	if androidVPNSessionState.active != session.generation {
		session.closed = true
		return nil
	}
	if err := session.backend.stopSession(ctx, session.desired.Config.Network.ID, session.sessionID); err != nil {
		session.pendingStopID = session.sessionID
		session.running = false
		return err
	}
	androidVPNSessionState.active = 0
	androidVPNSessionState.networkID = ""
	session.running = false
	session.closed = true
	return nil
}

func validateAndroidVPNStatusSize(desired Desired) error {
	peers := make([]PeerState, 0, len(desired.Config.Peers))
	for _, peer := range desired.Config.Peers {
		peers = append(peers, PeerState{
			PublicKey:                  peer.PublicKey,
			AllowedIPs:                 peer.AllowedIPs,
			PersistentKeepaliveSeconds: peer.PersistentKeepaliveSeconds,
			Endpoint:                   peer.Endpoint,
			LastHandshake:              time.Date(9999, time.December, 31, 23, 59, 59, 999_999_999, time.UTC),
			ReceivedBytes:              ^uint64(0),
			SentBytes:                  ^uint64(0),
		})
	}
	publicKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	response := androidVPNResponse{
		Version: 1, RequestID: strings.Repeat("a", 32), OK: true, ServiceState: "connected",
		Snapshot: Snapshot{
			NetworkID: desired.Config.Network.ID, NetworkName: desired.Config.Network.Name,
			InterfaceName: desired.InterfaceName, PublicKey: publicKey,
			ListenPort: desired.Config.Interface.ListenPort, State: "connected", Peers: peers,
		},
	}
	encoded, err := json.Marshal(response)
	if err != nil {
		return errors.New("cannot estimate Android VPN status response size")
	}
	if len(encoded)+1 > androidVPNMessageLimit {
		return errors.New("Android VPN configuration would exceed the 64 KiB status response limit")
	}
	return nil
}

func (backend androidVPNBackend) send(ctx context.Context, operation string, desired Desired, sessionID string) error {
	key := base64.StdEncoding.EncodeToString(desired.PrivateKey[:])
	var config strings.Builder
	config.WriteString("[Interface]\nPrivateKey = ")
	config.WriteString(key)
	config.WriteString("\n")
	for _, address := range desired.Config.Interface.Address {
		fmt.Fprintf(&config, "Address = %s\n", address)
	}
	fmt.Fprintf(&config, "ListenPort = %d\n", desired.Config.Interface.ListenPort)
	for _, peer := range desired.Config.Peers {
		config.WriteString("\n[Peer]\n")
		fmt.Fprintf(&config, "PublicKey = %s\n", peer.PublicKey)
		fmt.Fprintf(&config, "Endpoint = %s\n", peer.Endpoint)
		fmt.Fprintf(&config, "AllowedIPs = %s\n", strings.Join(peer.AllowedIPs, ", "))
		if peer.PersistentKeepaliveSeconds > 0 {
			fmt.Fprintf(&config, "PersistentKeepalive = %d\n", peer.PersistentKeepaliveSeconds)
		}
	}
	_, err := backend.request(ctx, operation, map[string]any{
		"network_id":       desired.Config.Network.ID,
		"session_id":       sessionID,
		"network_name":     desired.Config.Network.Name,
		"interface_name":   desired.InterfaceName,
		"wireguard_config": config.String(),
	})
	return err
}

func (backend androidVPNBackend) request(ctx context.Context, operation string, payload map[string]any) (androidVPNResponse, error) {
	var response androidVPNResponse
	requestIDBytes := make([]byte, 16)
	if _, err := rand.Read(requestIDBytes); err != nil {
		return response, androidVPNRequestFailure(errors.New("cannot create Android VPN request ID"), operation, false)
	}
	request := map[string]any{"version": 1, "request_id": hex.EncodeToString(requestIDBytes), "operation": operation}
	for key, value := range payload {
		request[key] = value
	}
	data, err := json.Marshal(request)
	if err != nil {
		return response, androidVPNRequestFailure(errors.New("cannot encode Android VPN request"), operation, false)
	}
	if len(data) > androidVPNMessageLimit {
		return response, androidVPNRequestFailure(errors.New("Android VPN request exceeds 64 KiB"), operation, false)
	}
	dialer := net.Dialer{Timeout: 5 * time.Second}
	socketName := backend.socketName
	if socketName == "" {
		socketName = androidVPNSocket
	}
	conn, err := dialer.DialContext(ctx, "unix", socketName)
	if err != nil {
		return response, androidVPNRequestFailure(fmt.Errorf("cannot connect to Nix-on-Droid VPN service; check that the app is installed and running: %w", err), operation, false)
	}
	defer conn.Close()
	stopCancellation := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopCancellation()
	if err := verifyAndroidVPNService(conn); err != nil {
		return response, androidVPNRequestFailure(err, operation, false)
	}
	requestTimeout := 10 * time.Second
	if operation == "START" {
		requestTimeout = 130 * time.Second
	}
	deadline := time.Now().Add(requestTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	requestLine := append(data, '\n')
	written, err := io.Copy(conn, bytes.NewReader(requestLine))
	if err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return response, androidVPNRequestFailure(fmt.Errorf("failed to send request to Nix-on-Droid VPN service: %w", err), operation, written == int64(len(requestLine)))
	}
	line, err := bufio.NewReader(io.LimitReader(conn, androidVPNMessageLimit+1)).ReadBytes('\n')
	if err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return response, androidVPNRequestFailure(fmt.Errorf("Nix-on-Droid VPN service returned an incomplete response: %w", err), operation, true)
	}
	if len(line) > androidVPNMessageLimit {
		return response, androidVPNResourceError(errors.New("Nix-on-Droid VPN service response exceeds 64 KiB"), operation)
	}
	if err := json.Unmarshal(line, &response); err != nil {
		return response, androidVPNResourceError(errors.New("Nix-on-Droid VPN service returned invalid JSON"), operation)
	}
	if response.Version != 1 {
		return response, androidVPNResourceError(fmt.Errorf("Nix-on-Droid VPN service protocol version %d is unsupported", response.Version), operation)
	}
	if response.RequestID != request["request_id"] {
		return response, androidVPNResourceError(errors.New("Nix-on-Droid VPN service returned a mismatched request ID"), operation)
	}
	if !response.OK {
		if response.Error != nil && response.Error.Message != "" {
			return response, androidVPNResourceError(&androidVPNServiceRejection{message: response.Error.Message}, operation)
		}
		return response, androidVPNResourceError(&androidVPNServiceRejection{message: "Nix-on-Droid VPN service rejected the request"}, operation)
	}
	return response, nil
}

func androidVPNResourceError(err error, operation string) error {
	return diagnostic.WithResource(err, androidVPNSocketLabel, "operation="+operation)
}

func androidVPNRequestFailure(err error, operation string, requestSent bool) error {
	return androidVPNResourceError(&androidVPNRequestError{err: err, requestSent: requestSent}, operation)
}
