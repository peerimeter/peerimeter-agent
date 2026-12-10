package platform

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
	"github.com/peerimeter/peerimeter-agent/internal/stunbind"
	"golang.zx2c4.com/wireguard/device"
)

const (
	androidVPNSocket       = "\x00peerimeter-vpn-v1"
	androidVPNSocketLabel  = "abstract Unix socket peerimeter-vpn-v1"
	androidVPNMessageLimit = 65_536
	androidVPNStartRetry   = 3 * time.Second
	androidVPNRetryPoll    = 100 * time.Millisecond
)

// AndroidVPN communicates with the Nix-on-Droid app over its private abstract socket.
func AndroidVPN() Backend               { return androidVPNBackend{socketName: androidVPNSocket} }
func IsAndroidVPN(backend Backend) bool { _, ok := backend.(androidVPNBackend); return ok }

func SupportsEndpointRecovery(backend Backend) bool {
	if androidBackend, ok := backend.(androidVPNBackend); ok {
		return androidBackend.userspace
	}
	return true
}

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

func SelectEngine(engine string, selected Backend) (Backend, error) {
	switch engine {
	case "", "auto":
		if runtime.GOOS == "android" && !IsAndroidVPN(selected) {
			return nil, errors.New("Android requires the android-vpn backend; set PEERIMETER_WG_BACKEND=android-vpn")
		}
		return selected, nil
	case "userspace":
		if runtime.GOOS == "android" && !IsAndroidVPN(selected) {
			return nil, errors.New("Android userspace WireGuard requires the android-vpn backend; set PEERIMETER_WG_BACKEND=android-vpn")
		}
		if androidBackend, ok := selected.(androidVPNBackend); ok {
			androidBackend.userspace = true
			return androidBackend, nil
		}
		return Userspace(), nil
	case "kernel":
		if runtime.GOOS == "android" {
			return nil, errors.New("kernel WireGuard is unavailable on Android; use PEERIMETER_WG_ENGINE=userspace with the android-vpn backend")
		}
		if IsAndroidVPN(selected) {
			return nil, errors.New("kernel WireGuard is unavailable for the Android VPN backend")
		}
		if !KernelSupported() {
			return nil, errors.New("kernel WireGuard is unavailable on this platform; use PEERIMETER_WG_ENGINE=userspace")
		}
		return Native(), nil
	default:
		return nil, fmt.Errorf("PEERIMETER_WG_ENGINE must be auto, kernel, or userspace; got %q", engine)
	}
}

type androidVPNBackend struct {
	socketName string
	userspace  bool
}

func (backend androidVPNBackend) RuntimeDescription() BackendDescription {
	if backend.userspace {
		return BackendDescription{Name: "android-vpn-wireguard-go", WireGuardEngine: "userspace", STUNSocket: "shared-wireguard-socket"}
	}
	return BackendDescription{Name: "android-vpn-app-gobackend", WireGuardEngine: "userspace", STUNSocket: "unavailable"}
}

type androidVPNSession struct {
	mu               sync.Mutex
	backend          androidVPNBackend
	desired          Desired
	generation       uint64
	sessionID        string
	pendingSessionID string
	pendingStopID    string
	restoreOnRestart bool
	running          bool
	closed           bool
	device           *device.Device
	bind             *stunbind.Bind
	deviceFailure    error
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
	receivedFD   int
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
		return nil, fmt.Errorf("Android VPN network %q is already active; stop it before starting another network", active.NetworkID)
	}
	var startedDevice *device.Device
	response, err := backend.send(ctx, "START", desired, sessionID)
	if err == nil && !backend.userspace {
		androidVPNSessionState.generation++
		androidVPNSessionState.active = androidVPNSessionState.generation
		androidVPNSessionState.networkID = desired.Config.Network.ID
		return &androidVPNSession{backend: backend, desired: desired, generation: androidVPNSessionState.active, sessionID: sessionID, running: true}, nil
	}
	if err == nil {
		var startedBind *stunbind.Bind
		startedDevice, startedBind, err = startAndroidUserspaceDevice(ctx, backend, desired, sessionID, &response)
		if err != nil && response.receivedFD >= 0 {
			closeAndroidVPNFD(response.receivedFD)
			response.receivedFD = -1
		}
		if err == nil {
			androidVPNSessionState.generation++
			androidVPNSessionState.active = androidVPNSessionState.generation
			androidVPNSessionState.networkID = desired.Config.Network.ID
			return &androidVPNSession{backend: backend, desired: desired, generation: androidVPNSessionState.active, sessionID: sessionID, running: true, device: startedDevice, bind: startedBind}, nil
		}
	}
	if err != nil {
		if startedDevice != nil {
			startedDevice.Close()
		}
		if response.receivedFD >= 0 {
			closeAndroidVPNFD(response.receivedFD)
		}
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
	return nil, errors.New("Android userspace tunnel initialization completed without a device")
}

func newAndroidVPNSessionID() (string, error) {
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		return "", fmt.Errorf("cannot create Android VPN session ID: %w", err)
	}
	return hex.EncodeToString(value), nil
}

func startAndroidUserspaceDevice(ctx context.Context, backend androidVPNBackend, desired Desired, sessionID string, response *androidVPNResponse) (*device.Device, *stunbind.Bind, error) {
	if response.receivedFD < 0 {
		return nil, nil, errors.New("Nix-on-Droid companion app must be updated to provide the userspace VPN TUN descriptor")
	}
	fd := response.receivedFD
	response.receivedFD = -1
	tunnel, err := createAndroidTunnel(fd)
	if err != nil {
		return nil, nil, err
	}
	serviceContext := context.WithoutCancel(ctx)
	bind := stunbind.New(func(fd uintptr) error {
		return backend.protectSocket(serviceContext, desired.Config.Network.ID, sessionID, int(fd))
	})
	wgDevice := device.NewDevice(tunnel, bind, device.NewLogger(device.LogLevelSilent, ""))
	if err := wgDevice.IpcSet(userspaceIPC(Desired{}, desired)); err != nil {
		wgDevice.Close()
		return nil, nil, errors.New("configure Android userspace WireGuard device")
	}
	if err := wgDevice.Up(); err != nil {
		wgDevice.Close()
		return nil, nil, fmt.Errorf("start Android userspace WireGuard device: %w", err)
	}
	return wgDevice, bind, nil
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

func (backend androidVPNBackend) startAfterActiveVPNRejection(ctx context.Context, desired Desired, sessionID string) (androidVPNResponse, error) {
	response, err := backend.send(ctx, "START", desired, sessionID)
	if !isAndroidVPNActiveRejection(err) {
		return response, err
	}
	if response.receivedFD >= 0 {
		closeAndroidVPNFD(response.receivedFD)
		response.receivedFD = -1
	}

	retryDeadline := time.Now().Add(androidVPNStartRetry)
	for {
		remaining := time.Until(retryDeadline)
		if remaining <= 0 {
			return response, err
		}
		wait := min(androidVPNRetryPoll, remaining)
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return response, err
		case <-timer.C:
		}
		response, err = backend.send(ctx, "START", desired, sessionID)
		if !isAndroidVPNActiveRejection(err) {
			return response, err
		}
		if response.receivedFD >= 0 {
			closeAndroidVPNFD(response.receivedFD)
			response.receivedFD = -1
		}
	}
}

func isAndroidVPNActiveRejection(err error) bool {
	var rejection *androidVPNServiceRejection
	return errors.As(err, &rejection) && strings.Contains(strings.ToLower(rejection.message), "another vpn is active")
}

func (session *androidVPNSession) Reconcile(ctx context.Context, desired Desired) error {
	androidVPNSessionState.Lock()
	defer androidVPNSessionState.Unlock()
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.closed {
		return errors.New("Android VPN session is closed")
	}
	if desired.Config.Network.ID != session.desired.Config.Network.ID {
		return errors.New("Android VPN cannot change the active network identity")
	}
	if session.running && androidVPNSessionState.active != session.generation {
		return errors.New("Android VPN session no longer owns the active tunnel")
	}
	previouslyRunning := session.running || session.restoreOnRestart
	if !session.running && (session.pendingSessionID != "" || session.pendingStopID != "") && androidVPNSessionState.active != 0 && androidVPNSessionState.active != session.generation {
		return errors.New("Android VPN session no longer owns the active tunnel")
	}
	if session.running && session.deviceFailure == nil && desired.InterfaceName == session.desired.InterfaceName && desired.PrivateKey == session.desired.PrivateKey && reflect.DeepEqual(desired.Config, session.desired.Config) {
		return nil
	}
	if err := validateAndroidVPNStatusSize(desired); err != nil {
		return err
	}
	if session.device != nil && session.running && !androidUserspaceSessionRequiresRestart(session.desired, desired) {
		if session.deviceFailure != nil {
			if err := session.device.IpcSet(userspaceFullIPC(session.desired)); err != nil {
				return errors.Join(errors.New("restore Android userspace WireGuard configuration"), err)
			}
			session.deviceFailure = nil
		}
		update := userspaceIPC(session.desired, desired)
		if update != "" {
			rollback, err := userspaceRollbackIPC(session.device, session.desired, desired)
			if err != nil {
				return err
			}
			if err := session.device.IpcSet(update); err != nil {
				rollbackErr := session.device.IpcSet(rollback)
				if rollbackErr != nil {
					session.deviceFailure = errors.Join(err, rollbackErr)
				}
				return androidUserspaceUpdateFailure(desired.Config.Interface.ListenPort, err, rollbackErr)
			}
		}
		session.desired = cloneDesired(desired)
		return nil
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
		if err := session.backend.stopSession(ctx, session.desired.Config.Network.ID, session.sessionID); err != nil {
			session.pendingStopID = session.sessionID
			session.restoreOnRestart = true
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
			return fmt.Errorf("Android VPN network %q is already active; stop it before switching networks", active.NetworkID)
		}
	}
	session.restoreOnRestart = previouslyRunning
	if session.device != nil {
		session.device.Close()
		session.device = nil
		session.bind = nil
	}
	sessionID, err := newAndroidVPNSessionID()
	if err != nil {
		return err
	}
	response, err := session.backend.startAfterActiveVPNRejection(ctx, desired, sessionID)
	if err != nil {
		if response.receivedFD >= 0 {
			closeAndroidVPNFD(response.receivedFD)
		}
		var requestError *androidVPNRequestError
		var rejected *androidVPNServiceRejection
		if errors.As(err, &rejected) || errors.As(err, &requestError) && !requestError.requestSent {
			return session.restoreAndroidVPNAfterFailedRestart(ctx, fmt.Errorf("restart Android VPN with refreshed configuration: %w", err), previouslyRunning)
		}
		rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if rollbackErr := session.backend.stop(rollbackCtx, desired.Config.Network.ID, sessionID); rollbackErr != nil {
			session.pendingSessionID = sessionID
			return errors.Join(fmt.Errorf("restart Android VPN with refreshed configuration: %w", err), fmt.Errorf("rollback uncertain Android VPN restart: %w", rollbackErr))
		}
		return session.restoreAndroidVPNAfterFailedRestart(ctx, fmt.Errorf("restart Android VPN with refreshed configuration: %w", err), previouslyRunning)
	}
	var startedDevice *device.Device
	var startedBind *stunbind.Bind
	if session.backend.userspace {
		startedDevice, startedBind, err = startAndroidUserspaceDevice(ctx, session.backend, desired, sessionID, &response)
	}
	if err != nil {
		rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if rollbackErr := session.backend.stop(rollbackCtx, desired.Config.Network.ID, sessionID); rollbackErr != nil {
			session.pendingSessionID = sessionID
			return errors.Join(fmt.Errorf("initialize restarted Android userspace tunnel: %w", err), fmt.Errorf("rollback Android VPN restart: %w", rollbackErr))
		}
		return session.restoreAndroidVPNAfterFailedRestart(ctx, fmt.Errorf("initialize restarted Android userspace tunnel: %w", err), previouslyRunning)
	}
	androidVPNSessionState.generation++
	session.generation = androidVPNSessionState.generation
	session.sessionID = sessionID
	session.desired = desired
	session.running = true
	session.device = startedDevice
	session.bind = startedBind
	session.deviceFailure = nil
	session.restoreOnRestart = false
	androidVPNSessionState.active = session.generation
	androidVPNSessionState.networkID = desired.Config.Network.ID
	return nil
}

func (session *androidVPNSession) restoreAndroidVPNAfterFailedRestart(ctx context.Context, cause error, restore bool) error {
	if !restore {
		return cause
	}

	restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	previous := cloneDesired(session.desired)
	sessionID, err := newAndroidVPNSessionID()
	if err != nil {
		return errors.Join(cause, fmt.Errorf("restore previous Android VPN session: %w", err))
	}
	response, err := session.backend.startAfterActiveVPNRejection(restoreCtx, previous, sessionID)
	if err != nil {
		if response.receivedFD >= 0 {
			closeAndroidVPNFD(response.receivedFD)
		}
		if cleanupErr := session.cleanupFailedAndroidVPNStart(restoreCtx, previous.Config.Network.ID, sessionID, err); cleanupErr != nil {
			return errors.Join(cause, fmt.Errorf("restore previous Android VPN session: %w", err), cleanupErr)
		}
		if sameAndroidVPNRejection(cause, err) {
			return errors.Join(cause, errors.New("restore previous Android VPN session failed with the same rejection"))
		}
		return errors.Join(cause, fmt.Errorf("restore previous Android VPN session: %w", err))
	}

	var restoredDevice *device.Device
	var restoredBind *stunbind.Bind
	if session.backend.userspace {
		restoredDevice, restoredBind, err = startAndroidUserspaceDevice(restoreCtx, session.backend, previous, sessionID, &response)
	}
	if err != nil {
		cleanupErr := session.cleanupAcceptedAndroidVPNStart(restoreCtx, previous.Config.Network.ID, sessionID)
		return errors.Join(cause, fmt.Errorf("restore previous Android VPN session: %w", err), cleanupErr)
	}

	androidVPNSessionState.generation++
	session.generation = androidVPNSessionState.generation
	session.sessionID = sessionID
	session.desired = previous
	session.running = true
	session.device = restoredDevice
	session.bind = restoredBind
	session.deviceFailure = nil
	session.restoreOnRestart = false
	androidVPNSessionState.active = session.generation
	androidVPNSessionState.networkID = previous.Config.Network.ID
	return cause
}

func sameAndroidVPNRejection(first, second error) bool {
	var firstRejection, secondRejection *androidVPNServiceRejection
	return errors.As(first, &firstRejection) &&
		errors.As(second, &secondRejection) &&
		firstRejection.message == secondRejection.message
}

func (session *androidVPNSession) cleanupAcceptedAndroidVPNStart(ctx context.Context, networkID, sessionID string) error {
	if err := session.backend.stopSession(ctx, networkID, sessionID); err != nil {
		session.pendingSessionID = sessionID
		return fmt.Errorf("stop Android VPN session after failed userspace initialization: %w", err)
	}
	return nil
}

func (session *androidVPNSession) cleanupFailedAndroidVPNStart(ctx context.Context, networkID, sessionID string, startErr error) error {
	var requestErr *androidVPNRequestError
	var rejection *androidVPNServiceRejection
	if errors.As(startErr, &rejection) || errors.As(startErr, &requestErr) && !requestErr.requestSent {
		return nil
	}
	if err := session.backend.stopSession(ctx, networkID, sessionID); err != nil {
		session.pendingSessionID = sessionID
		return fmt.Errorf("stop uncertain Android VPN session after failed restart: %w", err)
	}
	return nil
}

func androidVPNAllowedIPsChanged(previous, next config.Config) bool {
	previousPeers := make(map[string][]string, len(previous.Peers))
	for _, peer := range previous.Peers {
		previousPeers[peer.PublicKey] = peer.AllowedIPs
	}
	if len(previousPeers) != len(next.Peers) {
		return true
	}
	for _, peer := range next.Peers {
		previousIPs, exists := previousPeers[peer.PublicKey]
		if !exists || !reflect.DeepEqual(previousIPs, peer.AllowedIPs) {
			return true
		}
	}
	return false
}

func androidUserspaceSessionRequiresRestart(previous, next Desired) bool {
	return previous.InterfaceName != next.InterfaceName ||
		!reflect.DeepEqual(previous.Config.Interface.Address, next.Config.Interface.Address) ||
		androidVPNAllowedIPsChanged(previous.Config, next.Config)
}

func androidUserspaceUpdateFailure(listenPort int, updateErr, rollbackErr error) error {
	message := fmt.Sprintf("update Android userspace WireGuard configuration on listen port %d: WireGuard device rejected the update", listenPort)
	if errors.Is(updateErr, syscall.EADDRINUSE) {
		message = fmt.Sprintf("update Android userspace WireGuard configuration on listen port %d: listen port is already in use", listenPort)
	}
	detail := "update: " + updateErr.Error()
	if rollbackErr != nil {
		message += "; restoring previous configuration also failed"
		detail += "; rollback: " + rollbackErr.Error()
	}
	safeError := error(errors.New(message))
	if errors.Is(updateErr, syscall.EADDRINUSE) {
		safeError = fmt.Errorf("%s: %w", message, syscall.EADDRINUSE)
	}
	return diagnostic.WithResource(safeError, "Android userspace WireGuard device", detail)
}

func (session *androidVPNSession) Snapshot(ctx context.Context) (Snapshot, error) {
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.backend.userspace {
		if session.closed || !session.running || session.device == nil {
			return Snapshot{}, errors.New("Android userspace VPN session is not running")
		}
		companion, err := session.backend.Inspect(ctx)
		if err != nil {
			return Snapshot{}, fmt.Errorf("verify Android userspace VPN service state: %w", err)
		}
		if !androidVPNCompanionOwnsSession(companion, session.desired.Config.Network.ID) {
			return Snapshot{}, androidVPNCompanionOwnershipError(session.desired.Config.Network.ID, companion)
		}
		raw, err := session.device.IpcGet()
		if err != nil {
			return Snapshot{}, errors.New("read Android userspace WireGuard state")
		}
		peers, err := userspacePublicState(raw)
		if err != nil {
			return Snapshot{}, err
		}
		publicKey, listenPort, err := userspacePublicInterface(raw)
		if err != nil {
			return Snapshot{}, err
		}
		return Snapshot{NetworkID: session.desired.Config.Network.ID, NetworkName: session.desired.Config.Network.Name, InterfaceName: session.desired.InterfaceName, PublicKey: publicKey, ListenPort: listenPort, State: "connected", Peers: peers}, nil
	}
	return session.backend.Inspect(ctx)
}

func androidVPNCompanionOwnsSession(snapshot Snapshot, networkID string) bool {
	if snapshot.State != "connected" && snapshot.State != "up" {
		return false
	}
	return snapshot.NetworkID == "" || snapshot.NetworkID == networkID
}

func androidVPNCompanionOwnershipError(networkID string, snapshot Snapshot) error {
	detail := fmt.Sprintf("expected_network_id=%q observed_network_id=%q observed_state=%q", networkID, snapshot.NetworkID, snapshot.State)
	message := "the Android companion VPN session is disconnected; reopen the companion app and reconnect the VPN"
	if (snapshot.State == "connected" || snapshot.State == "up") && snapshot.NetworkID != "" && snapshot.NetworkID != networkID {
		message = "the Android companion VPN is active on another network; switch or disconnect that session before starting this network"
	}
	return diagnostic.WithResource(errors.New(message), "Android VPN companion session", detail)
}

func (session *androidVPNSession) ProbeMappedAddress(ctx context.Context, server string) (netip.AddrPort, error) {
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.closed {
		return netip.AddrPort{}, errors.New("Android userspace tunnel session is closed")
	}
	if session.bind == nil {
		return netip.AddrPort{}, ErrMappedEndpointProbeUnavailable
	}
	return session.bind.ProbeMappedAddress(ctx, server)
}

func (session *androidVPNSession) Close(ctx context.Context) error {
	androidVPNSessionState.Lock()
	defer androidVPNSessionState.Unlock()
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.closed {
		return nil
	}
	session.restoreOnRestart = false
	if session.device != nil {
		session.device.Close()
		session.device = nil
		session.bind = nil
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

func (session *androidVPNSession) ForceStop(ctx context.Context) error {
	androidVPNSessionState.Lock()
	defer androidVPNSessionState.Unlock()
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.device != nil {
		session.device.Close()
		session.device = nil
		session.bind = nil
	}
	if androidVPNSessionState.active != 0 && androidVPNSessionState.active != session.generation {
		session.pendingSessionID = ""
		session.pendingStopID = ""
		session.closed = true
		return ErrSessionReplaced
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
	session.pendingStopID = ""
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

func (backend androidVPNBackend) send(ctx context.Context, operation string, desired Desired, sessionID string) (androidVPNResponse, error) {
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
	payload := map[string]any{
		"network_id":       desired.Config.Network.ID,
		"session_id":       sessionID,
		"network_name":     desired.Config.Network.Name,
		"interface_name":   desired.InterfaceName,
		"wireguard_config": config.String(),
	}
	if backend.userspace {
		payload["engine"] = "userspace"
		payload["mtu"] = EffectiveMTU(desired.Config.Interface.MTU)
	}
	return backend.requestWithFD(ctx, operation, payload, nil)
}

func (backend androidVPNBackend) request(ctx context.Context, operation string, payload map[string]any) (androidVPNResponse, error) {
	response, err := backend.requestWithFD(ctx, operation, payload, nil)
	if response.receivedFD >= 0 {
		closeAndroidVPNFD(response.receivedFD)
		response.receivedFD = -1
	}
	return response, err
}

func (backend androidVPNBackend) requestWithFD(ctx context.Context, operation string, payload map[string]any, sendFD *int) (response androidVPNResponse, requestErr error) {
	response = androidVPNResponse{receivedFD: -1}
	defer func() {
		if requestErr != nil && response.receivedFD >= 0 {
			closeAndroidVPNFD(response.receivedFD)
			response.receivedFD = -1
		}
	}()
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
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return response, androidVPNRequestFailure(errors.New("Android VPN connection is not a Unix socket"), operation, false)
	}
	written, err := writeAndroidVPNRequest(unixConn, requestLine, sendFD)
	if err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return response, androidVPNRequestFailure(fmt.Errorf("failed to send request to Nix-on-Droid VPN service: %w", err), operation, written == len(requestLine))
	}
	line, descriptors, readErr := readAndroidVPNResponse(unixConn)
	if readErr != nil {
		if ctx.Err() != nil {
			readErr = ctx.Err()
		}
		return response, androidVPNRequestFailure(fmt.Errorf("Nix-on-Droid VPN service returned an incomplete response: %w", readErr), operation, true)
	}
	if len(descriptors) > 0 {
		response.receivedFD = descriptors[0]
		for _, fd := range descriptors[1:] {
			closeAndroidVPNFD(fd)
		}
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
	if operation != "START" && response.receivedFD >= 0 {
		closeAndroidVPNFD(response.receivedFD)
		response.receivedFD = -1
	}
	return response, nil
}

func (backend androidVPNBackend) protectSocket(ctx context.Context, networkID, sessionID string, fd int) error {
	_, err := backend.requestWithFD(ctx, "PROTECT_SOCKET", map[string]any{"network_id": networkID, "session_id": sessionID}, &fd)
	return err
}

func androidVPNResourceError(err error, operation string) error {
	return diagnostic.WithResource(err, androidVPNSocketLabel, "operation="+operation)
}

func androidVPNRequestFailure(err error, operation string, requestSent bool) error {
	return androidVPNResourceError(&androidVPNRequestError{err: err, requestSent: requestSent}, operation)
}
