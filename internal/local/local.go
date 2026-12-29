// Package local provides the protected, machine-local agent control channel.
// It never opens TCP listeners or stores private keys.
package local

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
	"github.com/peerimeter/peerimeter-agent/internal/ifname"
	"github.com/peerimeter/peerimeter-agent/internal/platform"
	"gopkg.in/yaml.v3"
)

func DefaultDirectory() string {
	switch runtime.GOOS {
	case "windows":
		base := os.Getenv("ProgramData")
		if base == "" {
			base = `C:\ProgramData`
		}
		return filepath.Join(base, "Peerimeter")
	case "darwin":
		return "/Library/Application Support/Peerimeter"
	default:
		return "/var/lib/peerimeter-agent"
	}
}

// ErrBusy distinguishes a live manager from unsafe paths or unsupported locks.
var ErrBusy = errors.New("agent coordination lock is busy")

// ErrNotReachable means no agent accepted a connection at the requested endpoint.
var ErrNotReachable = errors.New("no local agent is listening in the selected runtime directory; check 'peerimeter-agent service status' or start the foreground agent")

// Guard is an OS-held exclusive lock; the lock automatically releases on crash.
type Guard struct {
	f             *os.File
	dir           string
	mu            sync.Mutex
	refs          int
	ownerReleased bool
	fileClosed    bool
	closeErr      error
}

type interfaceChoiceState struct {
	NetworkID     string `yaml:"network_id"`
	InterfaceName string `yaml:"interface_name"`
}

func Acquire(dir string) (*Guard, error) {
	return acquire(dir, prepareStateDirectory, true)
}

// AcquireForService preserves an existing machine-owned Windows directory.
// Service installation validates its ACL before this lease is acquired; the
// foreground path continues to prepare user-owned state directories normally.
func AcquireForService(dir string) (*Guard, error) {
	return acquire(dir, prepareServiceDirectory, false)
}

func acquire(dir string, prepare func(string) error, allowSudoOwner bool) (*Guard, error) {
	if err := prepare(dir); err != nil {
		return nil, err
	}
	f, err := openStateLock(dir, false, allowSudoOwner)
	if err != nil {
		return nil, err
	}
	return &Guard{f: f, dir: dir, refs: 1}, nil
}

// TryAcquireExisting never creates/chmods a path. A nil guard means the state
// directory is absent, or Windows has no existing coordination file. A live
// manager holding the current protocol lock prevents acquisition.
func TryAcquireExisting(dir string) (*Guard, error) {
	if _, err := os.Lstat(dir); os.IsNotExist(err) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	f, err := openStateLock(dir, true, true)
	if err != nil {
		return nil, err
	}
	if f == nil {
		return nil, nil
	}
	return &Guard{f: f, dir: dir, refs: 1}, nil
}
func (g *Guard) Close() error {
	g.mu.Lock()
	if g.ownerReleased {
		err := g.closeErr
		g.mu.Unlock()
		return err
	}
	g.ownerReleased = true
	err := g.releaseLocked()
	g.mu.Unlock()
	return err
}

// Retain keeps the state lock held after the original owner closes it. The
// returned release function is idempotent and can be called after asynchronous
// shutdown work has drained.
func (g *Guard) Retain() func() error {
	g.mu.Lock()
	if !g.fileClosed {
		g.refs++
	}
	g.mu.Unlock()
	var once sync.Once
	var err error
	return func() error {
		once.Do(func() {
			g.mu.Lock()
			err = g.releaseLocked()
			g.mu.Unlock()
		})
		return err
	}
}

func (g *Guard) releaseLocked() error {
	if g.refs > 0 {
		g.refs--
	}
	if g.refs == 0 && !g.fileClosed {
		g.fileClosed = true
		g.closeErr = g.f.Close()
	}
	return g.closeErr
}

// PrepareDirectory validates or creates an owner-controlled agent directory.
func PrepareDirectory(dir string) error { return prepareDirectory(dir) }

// ReadInterfaceChoice returns a persisted Linux name without creating state.
func ReadInterfaceChoice(dir, id string) (string, bool, error) {
	path := filepath.Join(dir, "network.yaml")
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("cannot read persisted local interface selection %s: %w", path, err)
	}
	var choice interfaceChoiceState
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if dec.Decode(&choice) != nil || choice.NetworkID != id || ifname.Validate(choice.InterfaceName) != nil {
		return "", false, errors.New("state directory is associated with another or invalid network")
	}
	return choice.InterfaceName, true, nil
}

// InterfaceChoice persists the local Linux name independently of display names.
func (g *Guard) InterfaceChoice(id, display, override string) (string, error) {
	oldName, exists, err := ReadInterfaceChoice(g.dir, id)
	if err != nil {
		return "", err
	}
	if exists {
		if override != "" && override != oldName {
			return "", errors.New("persisted interface selection differs from override; explicit safe migration is required")
		}
		return oldName, nil
	}
	name, err := ifname.Resolve(id, display, override)
	if err != nil {
		return "", err
	}
	if err := persistInterfaceChoice(filepath.Join(g.dir, "network.yaml"), interfaceChoiceState{NetworkID: id, InterfaceName: name}); err != nil {
		return "", err
	}
	return name, nil
}

func persistInterfaceChoice(path string, choice any) error {
	data, err := yaml.Marshal(choice)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".new-*")
	if err != nil {
		return fmt.Errorf("cannot create local interface selection %s: %w", path, err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err = tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("cannot write local interface selection %s: %w", path, err)
	}
	if err = tmp.Sync(); err != nil {
		tmp.Close()
		return errors.New("cannot sync local interface selection")
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("cannot persist local interface selection %s: %w", path, err)
	}
	return nil
}

// ValidateOperator resolves a control-channel delegate without changing OS state.
func ValidateOperator(operator string) error {
	_, err := resolveOperator(operator)
	return err
}

type Operations struct {
	// Operator delegates local control only; private configuration remains protected.
	Operator             string
	InstanceID           string
	NetworkID            string
	ConfigPath           string
	PublicKey            string
	HostsFileManaged     *bool
	AgentUpdateSupported bool
	RuntimeDescription   platform.BackendDescription
	TermuxAppVersion     string
	Config               func() ([]byte, error)
	ApplyConfig          func(context.Context, []byte) error
	// BeforeListen claims runtime ownership under its exclusive guard before any
	// existing Unix socket can be removed. Windows calls it after exclusive pipe creation.
	BeforeListen func() error
	// BeforeServe runs only while the listener exclusively owns its runtime.
	BeforeServe func() error
	// OnClose releases only matching owned runtime metadata after the socket
	// closes and before the exclusive runtime guard is released.
	OnClose  func() error
	Snapshot func(context.Context) (platform.Snapshot, error)
	Reload   func(context.Context) error
	Stop     func()
}

func Serve(ctx context.Context, dir string, ops Operations) (func() error, error) {
	closeServer, _, err := ServeWithQuiesce(ctx, dir, ops)
	if err != nil {
		return nil, err
	}
	return func() error { return closeServer(context.Background(), false) }, nil
}

// ServeWithQuiesce starts the authenticated control server and returns a
// bounded quiesce function and a close function. Call close only after the
// managed resource has been stopped.
func ServeWithQuiesce(ctx context.Context, dir string, ops Operations) (func(context.Context, bool) error, func(context.Context) error, error) {
	listener, err := listenWithHooks(dir, ops.Operator, ops.BeforeListen, ops.OnClose)
	if err != nil {
		return nil, nil, err
	}
	if ops.BeforeServe != nil {
		if err := ops.BeforeServe(); err != nil {
			return nil, nil, errors.Join(err, listener.Close())
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, errors.Join(err, listener.Close())
	}
	var runtimeIDBytes [16]byte
	if _, err := rand.Read(runtimeIDBytes[:]); err != nil {
		return nil, nil, errors.Join(errors.New("cannot create local runtime identity"), listener.Close())
	}
	runtimeID := hex.EncodeToString(runtimeIDBytes[:])
	operationCtx, cancelOperations := context.WithCancel(ctx)
	control := &controlServer{runtimeID: runtimeID, ops: ops, ctx: operationCtx, cancelOperations: cancelOperations}
	server := &http.Server{Handler: control.handler(), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 4096}
	go func() { _ = server.Serve(listener) }()
	quiesce := control.stopOperations
	closeServer := func(shutdown context.Context, retainOwnership bool) error {
		quiesceErr := control.stopOperations(shutdown)
		retainer, canRetainOwnership := listener.(ownershipRetainer)
		retainOwnership = retainOwnership || quiesceErr != nil
		if retainOwnership && canRetainOwnership {
			retainer.retainOwnership()
		}
		// net/http ignores some listener Close errors. Explicit idempotent Close
		// retrieves the recorded callback/guard error instead of reporting success.
		shutdownErr := server.Shutdown(shutdown)
		if shutdownErr != nil {
			shutdownErr = errors.Join(shutdownErr, server.Close())
		}
		closeErr := listener.Close()
		if retainOwnership && canRetainOwnership {
			control.releaseOwnershipAfterOperations(retainer.releaseOwnership)
		}
		return errors.Join(quiesceErr, shutdownErr, closeErr)
	}
	return closeServer, quiesce, nil
}

type ownershipRetainer interface {
	retainOwnership()
	releaseOwnership() error
}

type controlServer struct {
	runtimeID        string
	ops              Operations
	applyMu          sync.Mutex
	applyStateMu     sync.Mutex
	operationWG      sync.WaitGroup
	operationCount   atomic.Int64
	applyStopping    bool
	ctx              context.Context
	cancelOperations context.CancelFunc
}

func (server *controlServer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/identity", server.identity)
	mux.HandleFunc("GET /v1/config", server.config)
	mux.HandleFunc("POST /v1/config/apply", server.applyConfig)
	mux.HandleFunc("GET /v1/status", server.status)
	mux.HandleFunc("GET /v1/peers", server.peers)
	mux.HandleFunc("POST /v1/reload", server.reload)
	mux.HandleFunc("POST /v1/stop", server.stop)
	return mux
}

func (server *controlServer) identity(w http.ResponseWriter, _ *http.Request) {
	ops := server.ops
	write(w, Identity{
		InstanceID:           ops.InstanceID,
		RuntimeID:            server.runtimeID,
		NetworkID:            ops.NetworkID,
		ConfigPath:           ops.ConfigPath,
		PublicKey:            ops.PublicKey,
		HostsFileManaged:     ops.HostsFileManaged,
		AgentUpdateSupported: ops.AgentUpdateSupported,
		WireGuardEngine:      ops.RuntimeDescription.WireGuardEngine,
		WireGuardBackend:     ops.RuntimeDescription.Name,
		STUNSocket:           ops.RuntimeDescription.STUNSocket,
		TermuxAppVersion:     ops.TermuxAppVersion,
	}, nil)
}

func (server *controlServer) config(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Peerimeter-Runtime-ID") != server.runtimeID || server.ops.Config == nil {
		write(w, nil, errors.New("running agent identity changed or config is unavailable"))
		return
	}
	if !server.beginOperation(w) {
		return
	}
	defer server.endOperation()
	data, err := server.ops.Config()
	if err != nil {
		write(w, nil, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(append(append([]byte(`{"config":`), data...), '}'))
}

func (server *controlServer) applyConfig(w http.ResponseWriter, r *http.Request) {
	var request struct {
		RuntimeID string `json:"runtime_id"`
		NetworkID string `json:"network_id"`
		Config    []byte `json:"config"`
	}
	decoder := json.NewDecoder(io.LimitReader(r.Body, (2<<20)+1))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil || decoder.Decode(new(any)) != io.EOF || request.RuntimeID != server.runtimeID || request.NetworkID != server.ops.NetworkID || server.ops.ApplyConfig == nil {
		write(w, nil, errors.New("running agent identity changed or config update is unavailable"))
		return
	}
	if !server.beginOperation(w) {
		return
	}
	defer server.endOperation()
	server.applyMu.Lock()
	defer server.applyMu.Unlock()
	applyCtx, cancelApply := context.WithTimeout(server.ctx, 10*time.Second)
	defer cancelApply()
	if err := applyCtx.Err(); err != nil {
		write(w, nil, errors.New("agent is stopping"))
		return
	}
	write(w, map[string]string{"state": "reconciled"}, server.ops.ApplyConfig(applyCtx, request.Config))
}

func (server *controlServer) status(w http.ResponseWriter, r *http.Request) {
	if !server.beginOperation(w) {
		return
	}
	defer server.endOperation()
	ctx, cancel := server.operationContext(r.Context())
	defer cancel()
	snapshot, err := server.ops.Snapshot(ctx)
	write(w, snapshot, err)
}

func (server *controlServer) peers(w http.ResponseWriter, r *http.Request) {
	if !server.beginOperation(w) {
		return
	}
	defer server.endOperation()
	ctx, cancel := server.operationContext(r.Context())
	defer cancel()
	snapshot, err := server.ops.Snapshot(ctx)
	write(w, snapshot.Peers, err)
}

func (server *controlServer) reload(w http.ResponseWriter, r *http.Request) {
	if !server.beginOperation(w) {
		return
	}
	defer server.endOperation()
	ctx, cancel := server.operationContext(r.Context())
	defer cancel()
	write(w, map[string]string{"state": "reconciled"}, server.ops.Reload(ctx))
}

func (server *controlServer) stop(w http.ResponseWriter, _ *http.Request) {
	write(w, map[string]string{"state": "stopping"}, nil)
	server.ops.Stop()
}

func (server *controlServer) beginOperation(w http.ResponseWriter) bool {
	server.applyStateMu.Lock()
	if server.applyStopping {
		server.applyStateMu.Unlock()
		write(w, nil, errors.New("agent is stopping"))
		return false
	}
	server.operationWG.Add(1)
	server.operationCount.Add(1)
	server.applyStateMu.Unlock()
	return true
}

func (server *controlServer) endOperation() {
	server.operationWG.Done()
	server.operationCount.Add(-1)
}

func (server *controlServer) operationContext(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(server.ctx, cancel)
	return ctx, func() {
		stop()
		cancel()
	}
}

func (server *controlServer) stopOperations(ctx context.Context) error {
	server.applyStateMu.Lock()
	server.applyStopping = true
	server.applyStateMu.Unlock()
	server.cancelOperations()
	drained := make(chan struct{})
	go func() {
		server.operationWG.Wait()
		close(drained)
	}()
	select {
	case <-drained:
		return nil
	case <-ctx.Done():
		if server.operationCount.Load() == 0 {
			return nil
		}
		return fmt.Errorf("control operations did not stop before shutdown deadline: %w", ctx.Err())
	}
}

func (server *controlServer) releaseOwnershipAfterOperations(release func() error) {
	go func() {
		server.operationWG.Wait()
		if err := release(); err != nil {
			slog.Error("release local runtime ownership after control operations failed", "error", err)
		}
	}()
}

type Identity struct {
	InstanceID           string `json:"instance_id"`
	RuntimeID            string `json:"runtime_id"`
	NetworkID            string `json:"network_id"`
	ConfigPath           string `json:"config_path"`
	PublicKey            string `json:"public_key"`
	HostsFileManaged     *bool  `json:"hosts_file_managed,omitempty"`
	AgentUpdateSupported bool   `json:"agent_update_supported"`
	WireGuardEngine      string `json:"wireguard_engine,omitempty"`
	WireGuardBackend     string `json:"wireguard_backend,omitempty"`
	STUNSocket           string `json:"stun_socket,omitempty"`
	TermuxAppVersion     string `json:"termux_app_version,omitempty"`
}

func GetIdentity(ctx context.Context, dir string) (Identity, error) {
	var identity Identity
	client, closeClient := newControlClient(dir, 15*time.Second)
	defer closeClient()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://local/v1/identity", nil)
	if err != nil {
		return identity, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return identity, controlIOError(err, "identity", controlResourcePath(dir), "request")
	}
	defer resp.Body.Close()
	resource := controlResourcePath(dir)
	data, err := readControlResponse(resp, "identity", resource, 1<<20)
	if err != nil {
		return Identity{}, err
	}
	if err := json.Unmarshal(data, &identity); err != nil || identity.RuntimeID == "" {
		return Identity{}, invalidControlResponse("identity", resource)
	}
	return identity, nil
}

func GetConfig(ctx context.Context, dir string, identity Identity) ([]byte, error) {
	client, closeClient := newControlClient(dir, 15*time.Second)
	defer closeClient()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://local/v1/config", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Peerimeter-Runtime-ID", identity.RuntimeID)
	resp, err := client.Do(req)
	if err != nil {
		return nil, controlIOError(err, "config", controlResourcePath(dir), "request")
	}
	defer resp.Body.Close()
	response, err := readControlResponse(resp, "config", controlResourcePath(dir), 2<<20)
	if err != nil {
		return nil, err
	}
	var result struct {
		Config json.RawMessage `json:"config"`
	}
	if err := json.Unmarshal(response, &result); err != nil || len(result.Config) == 0 || bytes.Equal(result.Config, []byte("null")) {
		return nil, invalidControlResponse("config", controlResourcePath(dir))
	}
	return result.Config, nil
}

func ApplyConfig(ctx context.Context, dir string, identity Identity, data []byte, out io.Writer) error {
	body, err := json.Marshal(struct {
		RuntimeID string `json:"runtime_id"`
		NetworkID string `json:"network_id"`
		Config    []byte `json:"config"`
	}{identity.RuntimeID, identity.NetworkID, data})
	if err != nil {
		return err
	}
	client, closeClient := newControlClient(dir, 30*time.Second)
	defer closeClient()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://local/v1/config/apply", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return controlIOError(err, "apply-config", controlResourcePath(dir), "request")
	}
	defer resp.Body.Close()
	response, err := readControlResponse(resp, "apply-config", controlResourcePath(dir), 1<<20)
	if err != nil {
		return err
	}
	_, err = out.Write(response)
	return err
}

func write(w http.ResponseWriter, value any, err error) {
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(value)
}

func newControlClient(dir string, timeout time.Duration) (*http.Client, func()) {
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		conn, err := dial(ctx, dir)
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
			return nil, ErrNotReachable
		}
		return conn, nil
	}, DisableKeepAlives: true}
	return &http.Client{Transport: transport, Timeout: timeout}, transport.CloseIdleConnections
}

func controlIOError(err error, operation, resource, phase string) error {
	var userError error
	var reason string
	var timeout net.Error
	switch {
	case errors.Is(err, context.Canceled):
		userError, reason = context.Canceled, "canceled"
	case errors.Is(err, ErrNotReachable):
		userError, reason = ErrNotReachable, "no_listener"
	case errors.Is(err, os.ErrPermission):
		userError = errors.New("access to local agent control was denied; use the configured operator account or check runtime permissions")
		reason = "access_denied"
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout():
		userError = errors.New("the local agent did not respond in time; check 'peerimeter-agent service logs' before retrying")
		reason = "timeout"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE):
		userError = errors.New("the local agent closed the control connection early; check 'peerimeter-agent service logs' before retrying")
		reason = "interrupted"
	default:
		userError = errors.New("could not read a local agent control response; check 'peerimeter-agent service logs' before retrying")
		reason = "unreadable"
	}
	detail := fmt.Sprintf("operation=%s phase=%s reason=%s", operation, phase, reason)
	var errno syscall.Errno
	if errors.As(err, &errno) {
		detail += fmt.Sprintf(" errno=%d", errno)
	}
	return diagnostic.WithResource(userError, resource, detail)
}

func invalidControlResponse(operation, resource string) error {
	err := fmt.Errorf("local agent returned an invalid %s response; check 'peerimeter-agent service logs' before retrying", operation)
	return diagnostic.WithResource(err, resource, "operation="+operation+" reason=invalid_response")
}

func readControlResponse(resp *http.Response, operation, resource string, maxBytes int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, controlIOError(err, operation, resource, "read_response")
	}
	if len(data) > int(maxBytes) {
		return nil, invalidControlResponse(operation, resource)
	}
	if resp.StatusCode == http.StatusOK {
		return data, nil
	}
	var result struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(data, &result)
	message := "local agent rejected the control request; check 'peerimeter-agent service logs' before retrying"
	switch result.Error {
	case "agent is stopping":
		message = "agent is stopping; wait for shutdown to finish before retrying"
	case "running agent identity changed or config is unavailable", "running agent identity changed or config update is unavailable":
		message = "the running agent changed or configuration is unavailable; check status before retrying sync"
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		message = "access to local agent control was denied; use the configured operator account or check runtime permissions"
	}
	detail := fmt.Sprintf("operation=%s phase=read_response http_status=%d", operation, resp.StatusCode)
	return nil, diagnostic.WithResource(errors.New(message), resource, detail)
}

func Request(ctx context.Context, dir, operation string, out io.Writer) error {
	method := "GET"
	if operation == "stop" || operation == "reload" {
		method = "POST"
	}
	client, closeClient := newControlClient(dir, 15*time.Second)
	defer closeClient()
	req, err := http.NewRequestWithContext(ctx, method, "http://local/v1/"+operation, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return controlIOError(err, operation, controlResourcePath(dir), "request")
	}
	defer resp.Body.Close()
	resource := controlResourcePath(dir)
	data, err := readControlResponse(resp, operation, resource, 1<<20)
	if err != nil {
		return err
	}
	if operation == "status" {
		var snapshot struct {
			platform.Snapshot
			State *string `json:"state"`
		}
		if err := json.Unmarshal(data, &snapshot); err != nil || snapshot.State == nil {
			return invalidControlResponse(operation, resource)
		}
	}
	_, err = out.Write(data)
	return err
}

// OwnershipToken allows recovery of only a previously owned native interface
// after process death. The process lock must be held before reading this state.
func (g *Guard) OwnershipToken() (string, error) {
	path := filepath.Join(g.dir, "ownership")
	data, err := os.ReadFile(path)
	if err == nil {
		token := strings.TrimSpace(string(data))
		decoded, err := hex.DecodeString(token)
		if err != nil || len(decoded) != 32 {
			return "", errors.New("invalid persisted interface ownership")
		}
		return token, nil
	}
	if !os.IsNotExist(err) {
		return "", fmt.Errorf("cannot read interface ownership %s: %w", path, err)
	}
	var value [32]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", errors.New("cannot generate interface ownership")
	}
	token := hex.EncodeToString(value[:])
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", fmt.Errorf("cannot create interface ownership %s: %w", path, err)
	}
	_, writeErr := f.WriteString(token + "\n")
	syncErr := f.Sync()
	closeErr := f.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return "", fmt.Errorf("cannot persist interface ownership %s: %w", path, err)
	}
	return token, nil
}

func callListenHooks(hooks []func() error) func() error {
	return func() error {
		for _, hook := range hooks {
			if hook != nil {
				if err := hook(); err != nil {
					return err
				}
			}
		}
		return nil
	}
}
