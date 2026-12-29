package platform

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
	"github.com/peerimeter/peerimeter-agent/internal/logging"
	"github.com/peerimeter/peerimeter-agent/internal/stunbind"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/driver"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

type nativeBackend struct{}

type windowsUserspaceBackend struct{}

func (nativeBackend) RuntimeDescription() BackendDescription {
	return BackendDescription{Name: "windows-wireguardnt", WireGuardEngine: "kernel", STUNSocket: "ephemeral-port-probe"}
}

func (windowsUserspaceBackend) RuntimeDescription() BackendDescription {
	return BackendDescription{Name: "windows-wintun-wireguard-go", WireGuardEngine: "userspace", STUNSocket: "shared-wireguard-socket"}
}

type windowsSession struct {
	mu      sync.Mutex
	adapter *driver.Adapter
	lock    *windowsAdapterLock
	luid    winipcfg.LUID
	name    string
	desired Desired
	routes  map[netip.Prefix]bool
	closed  bool
}

type windowsUserspaceSession struct {
	mu                   sync.Mutex
	lock                 *windowsAdapterLock
	device               *device.Device
	tunnel               tun.Device
	bind                 *stunbind.Bind
	luid                 winipcfg.LUID
	name                 string
	desired              Desired
	routes               map[netip.Prefix]bool
	pendingRoutes        map[netip.Prefix]bool
	addresses            map[netip.Prefix]bool
	deviceRecoveryNeeded bool
	closed               bool
}

func Userspace() Backend    { return windowsUserspaceBackend{} }
func KernelSupported() bool { return true }

func (windowsUserspaceBackend) Inspect(ctx context.Context) (Snapshot, error) {
	return (nativeBackend{}).Inspect(ctx)
}

func (windowsUserspaceBackend) Start(ctx context.Context, desired Desired) (Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := config.Validate(desired.Config, "windows"); err != nil {
		return nil, err
	}
	if desired.PrivateKey == [32]byte{} {
		return nil, errors.New("WireGuard private key must not be zero")
	}
	adapterLock, acquired, err := acquireWindowsAdapterLock(desired.Config.Network.ID)
	if err != nil {
		name := windowsAdapterName(desired.Config.Network.ID)
		return nil, diagnostic.WithResource(fmt.Errorf("acquire Windows tunnel adapter lock: %w", err), name, "operation=acquire;network_id="+desired.Config.Network.ID)
	}
	if !acquired {
		name := windowsAdapterName(desired.Config.Network.ID)
		return nil, diagnostic.WithResource(errors.New("the Windows tunnel adapter is already active"), name, "operation=acquire;reason=adapter_active;network_id="+desired.Config.Network.ID)
	}
	keepAdapterLock := true
	defer func() {
		if keepAdapterLock {
			_ = adapterLock.Close()
		}
	}()
	name := windowsAdapterName(desired.Config.Network.ID)
	if desired.InterfaceName != "" && desired.InterfaceName != name {
		return nil, fmt.Errorf("userspace Windows interface name must be %q", name)
	}
	if err := loadWintunDLL(); err != nil {
		return nil, err
	}
	guid := windowsUserspaceGUID(desired.Config.Network.ID)
	var own winipcfg.LUID
	if existing, err := winipcfg.LUIDFromGUID(&guid); err == nil {
		own = existing
	}
	if err := windowsCollisionCheck(desired, own); err != nil {
		return nil, err
	}
	tunnel, err := tun.CreateTUNWithRequestedGUID(name, &guid, EffectiveMTU(desired.Config.Interface.MTU))
	if err != nil {
		return nil, fmt.Errorf("create Windows Wintun userspace adapter: %w", err)
	}
	actualName, err := tunnel.Name()
	if err != nil || actualName != name {
		_ = tunnel.Close()
		return nil, errors.New("created Windows Wintun adapter has an unexpected name")
	}
	luidSource, ok := tunnel.(interface{ LUID() uint64 })
	if !ok {
		_ = tunnel.Close()
		return nil, errors.New("created Windows Wintun adapter does not expose its interface identity")
	}
	luid := winipcfg.LUID(luidSource.LUID())
	session := &windowsUserspaceSession{
		lock: adapterLock, tunnel: tunnel, luid: luid, name: name, desired: Desired{Config: config.Config{Network: desired.Config.Network}, InterfaceName: name},
		routes: make(map[netip.Prefix]bool), pendingRoutes: make(map[netip.Prefix]bool), addresses: make(map[netip.Prefix]bool),
	}
	cleanup := func(cause error) (Session, error) {
		return nil, errors.Join(cause, session.closeLocked())
	}
	for _, raw := range desired.Config.Interface.Address {
		prefix := netip.MustParsePrefix(raw)
		family := winipcfg.AddressFamily(windows.AF_INET6)
		if prefix.Addr().Is4() {
			family = windows.AF_INET
		}
		if err := configureWindowsIPInterface(ctx, luid, family, EffectiveMTU(desired.Config.Interface.MTU)); err != nil {
			return cleanup(err)
		}
		if err := luid.AddIPAddress(prefix); err != nil {
			return cleanup(fmt.Errorf("assign Windows Wintun tunnel address: %w", err))
		}
		session.addresses[prefix] = true
	}
	for route := range windowsRoutes(desired) {
		if err := luid.AddRoute(route, windowsNextHop(route), 0); err != nil {
			return cleanup(fmt.Errorf("add Windows Wintun tunnel route: %w", err))
		}
		session.routes[route] = true
	}
	bind := stunbind.New(nil)
	session.bind = bind
	session.device = device.NewDevice(tunnel, bind, device.NewLogger(device.LogLevelSilent, ""))
	if err := session.device.IpcSet(userspaceIPC(session.desired, desired)); err != nil {
		return cleanup(errors.New("configure Windows userspace WireGuard device"))
	}
	if err := finishWindowsUserspaceStart(ctx, session.device.Up, session.closeLocked); err != nil {
		return nil, fmt.Errorf("activate Windows userspace WireGuard device: %w", err)
	}
	session.desired = cloneDesired(desired)
	session.desired.InterfaceName = name
	keepAdapterLock = false
	return session, nil
}

func (session *windowsUserspaceSession) Reconcile(ctx context.Context, desired Desired) error {
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.closed {
		return errors.New("Windows userspace tunnel session is closed")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := config.Validate(desired.Config, "windows"); err != nil {
		return err
	}
	if desired.Config.Network.ID != session.desired.Config.Network.ID ||
		!reflect.DeepEqual(desired.Config.Interface.Address, session.desired.Config.Interface.Address) ||
		(desired.InterfaceName != "" && desired.InterfaceName != session.name) || desired.PrivateKey == [32]byte{} {
		return errors.New("network identity or local address changes require an explicit Windows userspace tunnel restart")
	}
	if err := restoreWindowsUserspaceDeviceIfNeeded(&session.deviceRecoveryNeeded, func() error {
		return session.device.IpcSet(userspaceFullIPC(session.desired))
	}); err != nil {
		return err
	}
	if err := windowsCollisionCheck(desired, session.luid); err != nil {
		return err
	}
	if err := session.resolvePendingRoutes(); err != nil {
		return fmt.Errorf("resolve Windows Wintun route state after rollback: %w", err)
	}
	nextRoutes := windowsRoutes(desired)
	var added []netip.Prefix
	for route := range nextRoutes {
		if session.routes[route] {
			continue
		}
		if err := session.luid.AddRoute(route, windowsNextHop(route), 0); err != nil {
			return errors.Join(fmt.Errorf("add Windows Wintun route: %w", err), session.rollbackRoutes(added))
		}
		added = append(added, route)
	}
	update := userspaceIPC(session.desired, desired)
	rollbackIPC := userspaceIPC(desired, session.desired)
	if update != "" {
		var err error
		rollbackIPC, err = userspaceRollbackIPC(session.device, session.desired, desired)
		if err != nil {
			return errors.Join(err, session.rollbackRoutes(added))
		}
	}
	if update != "" {
		if err := session.device.IpcSet(update); err != nil {
			rollback := session.device.IpcSet(rollbackIPC)
			if rollback != nil {
				session.deviceRecoveryNeeded = true
			}
			return errors.Join(errors.New("update Windows userspace WireGuard configuration"), rollback, session.rollbackRoutes(added))
		}
	}
	var removed []netip.Prefix
	for route := range session.routes {
		if nextRoutes[route] {
			continue
		}
		if err := session.luid.DeleteRoute(route, windowsNextHop(route)); err != nil {
			var deviceRollback error
			if update != "" {
				deviceRollback = session.device.IpcSet(rollbackIPC)
				if deviceRollback != nil {
					session.deviceRecoveryNeeded = true
					deviceRollback = fmt.Errorf("restore Windows userspace WireGuard configuration: %w", deviceRollback)
				}
			}
			return errors.Join(fmt.Errorf("remove Windows Wintun route: %w", err), deviceRollback, session.restoreRoutes(removed), session.rollbackRoutes(added))
		}
		removed = append(removed, route)
	}
	session.routes = nextRoutes
	session.desired = cloneDesired(desired)
	session.desired.InterfaceName = session.name
	return nil
}

func restoreWindowsUserspaceDeviceIfNeeded(recoveryNeeded *bool, restore func() error) error {
	if !*recoveryNeeded {
		return nil
	}
	if err := restore(); err != nil {
		return fmt.Errorf("restore Windows userspace WireGuard state after failed rollback: %w", err)
	}
	*recoveryNeeded = false
	return nil
}

func (session *windowsUserspaceSession) rollbackRoutes(routes []netip.Prefix) error {
	var failures []error
	for _, route := range routes {
		if err := session.luid.DeleteRoute(route, windowsNextHop(route)); err != nil {
			failures = append(failures, fmt.Errorf("roll back Windows Wintun route: %w", err))
			if session.pendingRoutes == nil {
				session.pendingRoutes = make(map[netip.Prefix]bool)
			}
			session.pendingRoutes[route] = true
		}
	}
	return errors.Join(failures...)
}

func (session *windowsUserspaceSession) resolvePendingRoutes() error {
	return resolveWindowsPendingRoutes(session.pendingRoutes, session.routes, func(route netip.Prefix) (bool, error) {
		return windowsRouteExists(session.luid, route)
	})
}

func resolveWindowsPendingRoutes(pending, installed map[netip.Prefix]bool, exists func(netip.Prefix) (bool, error)) error {
	for route := range pending {
		present, err := exists(route)
		if err != nil {
			return fmt.Errorf("inspect route %s on owned adapter: %w", route, err)
		}
		if present {
			installed[route] = true
		} else {
			delete(installed, route)
		}
		delete(pending, route)
	}
	return nil
}

func windowsRouteExists(luid winipcfg.LUID, destination netip.Prefix) (bool, error) {
	family := winipcfg.AddressFamily(windows.AF_INET6)
	if destination.Addr().Is4() {
		family = winipcfg.AddressFamily(windows.AF_INET)
	}
	routes, err := winipcfg.GetIPForwardTable2(family)
	if err != nil {
		return false, err
	}
	wantedNextHop := windowsNextHop(destination)
	for _, route := range routes {
		if route.InterfaceLUID != luid || route.DestinationPrefix.Prefix() != destination || route.NextHop.Addr() != wantedNextHop {
			continue
		}
		return true, nil
	}
	return false, nil
}

func finishWindowsUserspaceStart(ctx context.Context, start, cleanup func() error) error {
	if err := start(); err != nil {
		return errors.Join(err, cleanup())
	}
	if err := ctx.Err(); err != nil {
		return errors.Join(err, cleanup())
	}
	return nil
}

func (session *windowsUserspaceSession) restoreRoutes(routes []netip.Prefix) error {
	var failures []error
	for _, route := range routes {
		if err := session.luid.AddRoute(route, windowsNextHop(route), 0); err != nil {
			failures = append(failures, fmt.Errorf("restore Windows Wintun route: %w", err))
		}
	}
	return errors.Join(failures...)
}

func (session *windowsUserspaceSession) Snapshot(ctx context.Context) (Snapshot, error) {
	session.mu.Lock()
	defer session.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return Snapshot{}, err
	}
	if session.closed {
		return Snapshot{}, errors.New("Windows userspace tunnel session is closed")
	}
	raw, err := session.device.IpcGet()
	if err != nil {
		return Snapshot{}, errors.New("read Windows userspace WireGuard state")
	}
	peers, err := userspacePublicState(raw)
	if err != nil {
		return Snapshot{}, err
	}
	publicKey, listenPort, err := userspacePublicInterface(raw)
	if err != nil {
		return Snapshot{}, err
	}
	return Snapshot{NetworkName: session.desired.Config.Network.Name, PublicKey: publicKey, ListenPort: listenPort,
		NetworkID: session.desired.Config.Network.ID, InterfaceName: session.name, State: "running", Peers: peers}, nil
}

func (session *windowsUserspaceSession) ProbeMappedAddress(ctx context.Context, server string) (netip.AddrPort, error) {
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.closed || session.bind == nil {
		return netip.AddrPort{}, errors.New("Windows userspace tunnel session is closed")
	}
	return session.bind.ProbeMappedAddress(ctx, server)
}

func (session *windowsSession) ProbeMappedAddress(context.Context, string) (netip.AddrPort, error) {
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.closed {
		return netip.AddrPort{}, errors.New("Windows kernel tunnel session is closed")
	}
	return netip.AddrPort{}, ErrMappedEndpointProbeUnavailable
}

func (session *windowsUserspaceSession) Close(context.Context) error {
	session.mu.Lock()
	defer session.mu.Unlock()
	return session.closeLocked()
}

func (session *windowsUserspaceSession) closeLocked() error {
	if session.closed {
		return nil
	}
	session.closed = true
	var problems []error
	if session.device != nil {
		session.device.Close()
		session.device = nil
	} else if session.tunnel != nil {
		_ = session.tunnel.Close()
	}
	if err := session.resolvePendingRoutes(); err != nil {
		problems = append(problems, fmt.Errorf("resolve pending Windows Wintun route cleanup: %w", err))
	}
	for route := range session.pendingRoutes {
		if err := session.luid.DeleteRoute(route, windowsNextHop(route)); err != nil && !isMissingWindowsDevice(err) {
			problems = append(problems, fmt.Errorf("remove pending Windows Wintun route: %w", err))
		}
	}
	for route := range session.routes {
		if err := session.luid.DeleteRoute(route, windowsNextHop(route)); err != nil && !isMissingWindowsDevice(err) {
			problems = append(problems, fmt.Errorf("remove owned Windows Wintun route: %w", err))
		}
	}
	for address := range session.addresses {
		if err := session.luid.DeleteIPAddress(address); err != nil && !isMissingWindowsDevice(err) {
			problems = append(problems, fmt.Errorf("remove owned Windows Wintun address: %w", err))
		}
	}
	session.desired.PrivateKey = [32]byte{}
	if session.lock != nil {
		problems = append(problems, session.lock.Close())
		session.lock = nil
	}
	return errors.Join(problems...)
}

// The DLLs below are from the official WireGuardNT 1.1 archive, whose SHA256 is
// dceb30a9bc4be48cce0f74160fc88a585a2c2627366e8f846fc6658f9038dace.
// The archive hash is independently pinned in WireGuardWindows v1.1.1/build.bat.
// Runtime loading never downloads anything or searches the working directory.
var wireGuardDLLHashes = map[string]string{
	"amd64": "b1b85e072c45d81358be29d94c599dc76652f912be8c0f0a41e2d5d89a6461d3",
	"arm64": "75bcdc025d6c00e8315af5d62b869d760ca6a253fc82d70f146e789f059a3e0c",
	"386":   "9b292e9e912177df5b99979fb36cc2552ef7428f089f48ef2d524e27d51f7c15",
}

var windowsDriver struct {
	sync.Mutex
	handle windows.Handle
}

var windowsWintun struct {
	sync.Mutex
	handle windows.Handle
}

var wireGuardLogger sync.Once

func windowsAdapterName(networkID string) string {
	sum := sha256.Sum256([]byte(networkID))
	return "Peerimeter-" + hex.EncodeToString(sum[:8])
}

// StopUnusedWindowsAdapter closes an orphaned Peerimeter WireGuardNT adapter
// after the caller has proved that its network state lock is unowned.
func StopUnusedWindowsAdapter(ctx context.Context, networkID string, expectedAddresses []string) (bool, bool, error) {
	if err := ctx.Err(); err != nil {
		return false, false, err
	}
	if !config.ValidIdentifier(networkID) {
		return false, false, diagnostic.WithResource(errors.New("invalid network ID for Windows adapter cleanup"), networkID, "operation=validate_network_id")
	}
	adapterLock, acquired, err := acquireWindowsAdapterLock(networkID)
	if err != nil {
		return false, false, diagnostic.WithResource(fmt.Errorf("acquire Windows tunnel adapter lock: %w", err), windowsAdapterName(networkID), "operation=acquire;network_id="+networkID)
	}
	if !acquired {
		return false, false, nil
	}
	defer adapterLock.Close()
	name := windowsAdapterName(networkID)
	interfaces, err := winipcfg.GetIfTable2Ex(winipcfg.MibIfEntryNormalWithoutStatistics)
	if err != nil {
		return false, false, diagnostic.WithResource(fmt.Errorf("inspect Windows adapter names: %w", err), name, "operation=inspect;network_id="+networkID)
	}
	var luid winipcfg.LUID
	for i := range interfaces {
		if strings.EqualFold(interfaces[i].Alias(), name) {
			luid = interfaces[i].InterfaceLUID
			break
		}
	}
	if luid == 0 {
		guids, err := wireGuardAdapterGUIDs(name)
		if err != nil {
			return false, false, diagnostic.WithResource(fmt.Errorf("inspect Peerimeter Windows adapter devices: %w", err), name, "operation=inspect_device;network_id="+networkID)
		}
		if len(guids) == 0 {
			return false, true, nil
		}
		for i := range guids {
			candidate, err := winipcfg.LUIDFromGUID(&guids[i])
			if err != nil {
				return false, false, diagnostic.WithResource(fmt.Errorf("inspect Peerimeter Windows adapter identity: %w", err), name, "operation=inspect_identity;network_id="+networkID)
			}
			for j := range interfaces {
				if interfaces[j].InterfaceLUID == candidate {
					luid = candidate
					break
				}
			}
			if luid != 0 {
				break
			}
		}
		if luid == 0 {
			return false, false, nil
		}
	}
	if len(expectedAddresses) == 0 {
		return false, false, nil
	}
	adapterGUID, err := luid.GUID()
	if err != nil {
		return false, false, diagnostic.WithResource(fmt.Errorf("inspect unused Windows adapter identity: %w", err), name, "operation=inspect_identity;network_id="+networkID)
	}
	addresses, err := winipcfg.GetUnicastIPAddressTable(windows.AF_UNSPEC)
	if err != nil {
		return false, false, diagnostic.WithResource(fmt.Errorf("inspect addresses for unused Peerimeter Windows adapter: %w", err), name, "operation=inspect_addresses;network_id="+networkID)
	}
	owned := make(map[netip.Addr]bool, len(expectedAddresses))
	for _, raw := range expectedAddresses {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			return false, false, diagnostic.WithResource(errors.New("configured Windows tunnel address is invalid"), name, "operation=validate_address;network_id="+networkID+";address="+raw)
		}
		owned[prefix.Addr()] = true
	}
	matchedAddress := false
	for _, address := range addresses {
		if address.InterfaceLUID == luid && owned[address.Address.Addr()] {
			matchedAddress = true
			break
		}
	}
	if !matchedAddress {
		return false, false, nil
	}
	if err := removeWireGuardAdapterDevice(name, *adapterGUID); err != nil {
		return false, false, diagnostic.WithResource(fmt.Errorf("remove unused Peerimeter Windows tunnel adapter: %w", err), name, "operation=remove;network_id="+networkID)
	}
	remaining, err := winipcfg.GetIfTable2Ex(winipcfg.MibIfEntryNormalWithoutStatistics)
	if err != nil {
		return false, false, diagnostic.WithResource(fmt.Errorf("verify removal of unused Windows tunnel adapter: %w", err), name, "operation=verify_remove;network_id="+networkID)
	}
	for i := range remaining {
		if strings.EqualFold(remaining[i].Alias(), name) {
			return false, false, diagnostic.WithResource(errors.New("unused Peerimeter Windows tunnel adapter remains after removal"), name, "operation=verify_remove;network_id="+networkID)
		}
	}
	return true, true, nil
}

var wireGuardNameProperty = windows.DEVPROPKEY{
	FmtID: windows.DEVPROPGUID(windows.GUID{Data1: 0x65726957, Data2: 0x7547, Data3: 0x7261, Data4: [8]byte{0x64, 0x4e, 0x61, 0x6d, 0x65, 0x4b, 0x65, 0x79}}),
	PID:   windows.DEVPROPID_FIRST_USABLE + 1,
}

var networkDeviceClassGUID = windows.GUID{Data1: 0x4d36e972, Data2: 0xe325, Data3: 0x11ce, Data4: [8]byte{0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18}}

func wireGuardAdapterGUIDs(name string) ([]windows.GUID, error) {
	devices, err := windows.SetupDiGetClassDevsEx(&networkDeviceClassGUID, `SWD\WireGuard`, 0, windows.DIGCF_PRESENT, 0, "")
	if err != nil {
		return nil, err
	}
	defer devices.Close()
	var guids []windows.GUID
	for index := 0; ; index++ {
		device, err := windows.SetupDiEnumDeviceInfo(devices, index)
		if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			return guids, nil
		}
		if err != nil {
			return nil, err
		}
		value, err := windows.SetupDiGetDeviceProperty(devices, device, &wireGuardNameProperty)
		deviceName, ok := value.(string)
		if err != nil || !ok || !strings.EqualFold(deviceName, name) {
			continue
		}
		instanceID, err := windows.SetupDiGetDeviceInstanceId(devices, device)
		if err != nil {
			continue
		}
		instancePrefix := `SWD\WireGuard\`
		if !strings.HasPrefix(strings.ToUpper(instanceID), strings.ToUpper(instancePrefix)) {
			continue
		}
		guid, err := windows.GUIDFromString(instanceID[len(instancePrefix):])
		if err != nil {
			continue
		}
		guids = append(guids, guid)
	}
}

func removeWireGuardAdapterDevice(name string, adapterGUID windows.GUID) error {
	if runtime.GOARCH == "386" {
		return diagnostic.WithResource(errors.New("Windows 386 builds cannot remove a WireGuardNT adapter; use a supported amd64 or arm64 build"), name, "operation=remove;reason=unsupported_architecture")
	}
	devices, err := windows.SetupDiGetClassDevsEx(&networkDeviceClassGUID, `SWD\WireGuard`, 0, windows.DIGCF_PRESENT, 0, "")
	if err != nil {
		return err
	}
	defer devices.Close()
	for index := 0; ; index++ {
		device, err := windows.SetupDiEnumDeviceInfo(devices, index)
		if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			return errors.New("matching WireGuardNT device was not found")
		}
		if err != nil {
			return err
		}
		value, err := windows.SetupDiGetDeviceProperty(devices, device, &wireGuardNameProperty)
		deviceName, ok := value.(string)
		if err != nil || !ok || !strings.EqualFold(deviceName, name) {
			continue
		}
		instanceID, err := windows.SetupDiGetDeviceInstanceId(devices, device)
		if err != nil {
			continue
		}
		instancePrefix := `SWD\WireGuard\`
		if !strings.HasPrefix(strings.ToUpper(instanceID), strings.ToUpper(instancePrefix)) {
			continue
		}
		instanceGUID, err := windows.GUIDFromString(instanceID[len(instancePrefix):])
		if err != nil || instanceGUID != adapterGUID {
			continue
		}
		params := windows.RemoveDeviceParams{
			ClassInstallHeader: *windows.MakeClassInstallHeader(windows.DIF_REMOVE),
			Scope:              windows.DI_REMOVEDEVICE_GLOBAL,
		}
		if err := windows.SetupDiSetClassInstallParams(devices, device, &params.ClassInstallHeader, uint32(unsafe.Sizeof(params))); err != nil {
			return err
		}
		return windows.SetupDiCallClassInstaller(windows.DIF_REMOVE, devices, device)
	}
}

func windowsUserspaceGUID(networkID string) windows.GUID {
	sum := sha256.Sum256([]byte("peerimeter-userspace:" + networkID))
	return windows.GUID{
		Data1: binary.LittleEndian.Uint32(sum[0:4]),
		Data2: binary.LittleEndian.Uint16(sum[4:6]),
		Data3: binary.LittleEndian.Uint16(sum[6:8]),
		Data4: [8]byte(sum[8:16]),
	}
}

// Wintun 0.14.1 is pinned to the official archive published at wintun.net:
// https://www.wintun.net/builds/wintun-0.14.1.zip
// Its archive SHA-256 is 07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51.
var wintunDLLHashes = map[string]string{
	"amd64": "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce",
	"arm64": "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80",
	"386":   "d694fa46ab4cfebcb2632d094c7aa97278eef2f8052438621766d863ae98a931",
}

func loadWintunDLL() error {
	windowsWintun.Lock()
	defer windowsWintun.Unlock()
	if windowsWintun.handle != 0 {
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return errors.New("locate Wintun: executable path unavailable")
	}
	path := filepath.Join(filepath.Dir(exe), "wintun.dll")
	path16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return errors.New("locate Wintun: invalid installation path")
	}
	h, err := windows.CreateFile(path16, windows.GENERIC_READ|windows.READ_CONTROL, windows.FILE_SHARE_READ, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return errors.New("userspace Windows WireGuard requires the pinned wintun.dll beside peerimeter-agent")
	}
	f := os.NewFile(uintptr(h), "wintun.dll")
	defer f.Close()
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil || info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 || info.NumberOfLinks != 1 {
		return errors.New("Wintun DLL must be a regular installed file without links")
	}
	want, ok := wintunDLLHashes[runtime.GOARCH]
	if !ok {
		return errors.New("unsupported Wintun architecture")
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, io.LimitReader(f, 32<<20)); err != nil || hex.EncodeToString(hash.Sum(nil)) != want {
		return errors.New("Wintun DLL integrity check failed")
	}
	trustInfo := windows.WinTrustFileInfo{Size: uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})), FilePath: path16, File: h}
	trust := windows.WinTrustData{Size: uint32(unsafe.Sizeof(windows.WinTrustData{})), UIChoice: windows.WTD_UI_NONE,
		RevocationChecks: windows.WTD_REVOKE_NONE, UnionChoice: windows.WTD_CHOICE_FILE,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&trustInfo), StateAction: windows.WTD_STATEACTION_VERIFY,
		ProvFlags: windows.WTD_CACHE_ONLY_URL_RETRIEVAL | windows.WTD_REVOCATION_CHECK_NONE}
	err = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &trust)
	trust.StateAction = windows.WTD_STATEACTION_CLOSE
	_ = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &trust)
	if err != nil {
		return errors.New("Wintun DLL signature verification failed using offline Windows trust")
	}
	handle, err := windows.LoadLibraryEx(path, 0, windows.LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
	if err != nil {
		return fmt.Errorf("load verified Wintun DLL: %w", err)
	}
	name16, err := windows.UTF16PtrFromString("wintun.dll")
	if err != nil {
		windows.FreeLibrary(handle)
		return errors.New("locate loaded Wintun module")
	}
	var loaded windows.Handle
	err = windows.GetModuleHandleEx(0, name16, &loaded)
	if err != nil || loaded != handle {
		if loaded != 0 {
			_ = windows.FreeLibrary(loaded)
		}
		windows.FreeLibrary(handle)
		return errors.New("Wintun binding would resolve a different module than the verified DLL")
	}
	_ = windows.FreeLibrary(loaded)
	var loadedPath [32768]uint16
	pathLength, err := windows.GetModuleFileName(handle, &loadedPath[0], uint32(len(loadedPath)))
	if err != nil || pathLength == 0 || !strings.EqualFold(filepath.Clean(windows.UTF16ToString(loadedPath[:pathLength])), filepath.Clean(path)) {
		windows.FreeLibrary(handle)
		return errors.New("loaded Wintun module path does not match the verified DLL")
	}
	windowsWintun.handle = handle
	return nil
}

// loadWindowsDriver verifies and loads only the pinned DLL beside the executable.
// The installer must protect that directory from modification by unprivileged
// users. Keep the verified module loaded for the lifetime of this process; the
// official driver binding also retains its own reference.
func loadWindowsDriver() error {
	windowsDriver.Lock()
	defer windowsDriver.Unlock()
	if windowsDriver.handle != 0 {
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return errors.New("locate WireGuardNT: executable path unavailable")
	}
	path := filepath.Join(filepath.Dir(exe), "wireguard.dll")
	path16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return errors.New("locate WireGuardNT: invalid installation path")
	}
	h, err := windows.CreateFile(path16, windows.GENERIC_READ|windows.READ_CONTROL, windows.FILE_SHARE_READ, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return errors.New("WireGuardNT 1.1 wireguard.dll is required beside peerimeter-agent; install the complete offline Windows package")
	}
	f := os.NewFile(uintptr(h), "wireguard.dll")
	defer f.Close()
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil || info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 || info.NumberOfLinks != 1 {
		return errors.New("WireGuardNT DLL must be a regular installed file without links")
	}
	want, ok := wireGuardDLLHashes[runtime.GOARCH]
	if !ok {
		return errors.New("unsupported WireGuardNT architecture")
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, io.LimitReader(f, 32<<20)); err != nil || hex.EncodeToString(hash.Sum(nil)) != want {
		return errors.New("WireGuardNT DLL integrity check failed")
	}
	fi := windows.WinTrustFileInfo{Size: uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})), FilePath: path16, File: h}
	trust := windows.WinTrustData{
		Size: uint32(unsafe.Sizeof(windows.WinTrustData{})), UIChoice: windows.WTD_UI_NONE,
		RevocationChecks: windows.WTD_REVOKE_NONE, UnionChoice: windows.WTD_CHOICE_FILE,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&fi), StateAction: windows.WTD_STATEACTION_VERIFY,
		ProvFlags: windows.WTD_CACHE_ONLY_URL_RETRIEVAL | windows.WTD_REVOCATION_CHECK_NONE,
	}
	err = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &trust)
	trust.StateAction = windows.WTD_STATEACTION_CLOSE
	_ = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &trust)
	if err != nil {
		return errors.New("WireGuardNT DLL signature verification failed using offline Windows trust")
	}
	handle, err := windows.LoadLibraryEx(path, 0, windows.LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
	if err != nil {
		return fmt.Errorf("load verified WireGuardNT DLL: %w", err)
	}
	// Fail before entering the official binding's lazy Addr(), which panics for
	// missing exports. The pin also prevents an unrelated signed DLL loading.
	for _, name := range []string{"WireGuardCreateAdapter", "WireGuardCloseAdapter", "WireGuardGetAdapterLUID", "WireGuardSetAdapterState", "WireGuardGetAdapterState", "WireGuardSetConfiguration", "WireGuardGetConfiguration", "WireGuardSetLogger"} {
		if _, err := windows.GetProcAddress(handle, name); err != nil {
			windows.FreeLibrary(handle)
			return errors.New("verified WireGuardNT DLL is missing a required API")
		}
	}
	wireGuardLogger.Do(func() {
		log.Default().SetFlags(0)
		log.Default().SetPrefix("")
		log.SetOutput(logging.NewWireGuardDriverWriter(slog.Default()))
	})
	windowsDriver.handle = handle
	return nil
}

func windowsRoutes(d Desired) map[netip.Prefix]bool {
	result := make(map[netip.Prefix]bool)
	for _, peer := range d.Config.Peers {
		for _, raw := range peer.AllowedIPs {
			result[netip.MustParsePrefix(raw)] = true
		}
	}
	return result
}

func windowsCollisionCheck(d Desired, own winipcfg.LUID) error {
	name := windowsAdapterName(d.Config.Network.ID)
	interfaces, err := winipcfg.GetIfTable2Ex(winipcfg.MibIfEntryNormalWithoutStatistics)
	if err != nil {
		return fmt.Errorf("inspect Windows adapter names: %w", err)
	}
	for i := range interfaces {
		if interfaces[i].InterfaceLUID != own && strings.EqualFold(interfaces[i].Alias(), name) {
			return diagnostic.WithResource(errors.New("the Windows tunnel adapter name is already in use; remove or stop the conflicting adapter before starting this network"), name, "operation=inspect; reason=adapter_name_conflict")
		}
	}
	addresses, err := winipcfg.GetUnicastIPAddressTable(windows.AF_UNSPEC)
	if err != nil {
		return fmt.Errorf("inspect Windows interface addresses: %w", err)
	}
	for _, raw := range d.Config.Interface.Address {
		address := netip.MustParsePrefix(raw).Addr()
		for i := range addresses {
			if addresses[i].InterfaceLUID != own && addresses[i].Address.Addr() == address {
				message := fmt.Errorf("tunnel address %s is already assigned to another Windows interface; resolve the conflicting interface or request a service-side reassignment for managed networks (for static configs, choose a different tunnel address)", address)
				resource := fmt.Sprintf("Windows interface LUID %d", addresses[i].InterfaceLUID)
				return diagnostic.WithResource(message, resource, "operation=inspect; conflict=address; address="+address.String())
			}
		}
	}
	routes, err := winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
	if err != nil {
		return fmt.Errorf("inspect Windows routes: %w", err)
	}
	wanted := windowsRoutes(d)
	for i := range routes {
		if routes[i].InterfaceLUID != own && wanted[routes[i].DestinationPrefix.Prefix()] {
			prefix := routes[i].DestinationPrefix.Prefix()
			message := fmt.Errorf("static tunnel route %s already exists on another Windows interface; remove the conflicting route or change the network routes", prefix)
			resource := fmt.Sprintf("Windows interface LUID %d", routes[i].InterfaceLUID)
			return diagnostic.WithResource(message, resource, "operation=inspect; conflict=route; prefix="+prefix.String())
		}
	}
	return nil
}

func windowsConfiguration(old *Desired, next Desired) (*driver.ConfigBuilder, error) {
	interfaze := driver.Interface{}
	if old == nil || old.PrivateKey != next.PrivateKey {
		interfaze.Flags |= driver.InterfaceHasPrivateKey
		interfaze.PrivateKey = next.PrivateKey
	}
	if old == nil || old.Config.Interface.ListenPort != next.Config.Interface.ListenPort {
		interfaze.Flags |= driver.InterfaceHasListenPort
		interfaze.ListenPort = uint16(next.Config.Interface.ListenPort)
	}
	previous := map[string]config.Peer{}
	if old != nil {
		for _, peer := range old.Config.Peers {
			previous[peer.PublicKey] = peer
		}
	}
	var entries []windowsPeerEntry
	for _, peer := range next.Config.Peers {
		before, exists := previous[peer.PublicKey]
		delete(previous, peer.PublicKey)
		if exists && reflect.DeepEqual(before, peer) {
			continue
		}
		item, err := buildWindowsPeerEntry(before, exists, peer)
		if err != nil {
			return nil, err
		}
		entries = append(entries, item)
	}
	// Iterate in old-config order so driver updates and tests are deterministic.
	if old != nil {
		for _, peer := range old.Config.Peers {
			if _, removed := previous[peer.PublicKey]; removed {
				key, _ := base64.StdEncoding.DecodeString(peer.PublicKey)
				item := windowsPeerEntry{peer: driver.Peer{Flags: driver.PeerHasPublicKey | driver.PeerRemove}}
				copy(item.peer.PublicKey[:], key)
				entries = append(entries, item)
			}
		}
	}
	interfaze.PeerCount = uint32(len(entries))
	builder := &driver.ConfigBuilder{}
	builder.AppendInterface(&interfaze)
	for _, item := range entries {
		builder.AppendPeer(&item.peer)
		for _, allowedIP := range item.ips {
			builder.AppendAllowedIP(&allowedIP)
		}
	}
	return builder, nil
}

type windowsPeerEntry struct {
	peer driver.Peer
	ips  []driver.AllowedIP
}

func buildWindowsPeerEntry(before config.Peer, exists bool, peer config.Peer) (windowsPeerEntry, error) {
	var item windowsPeerEntry
	item.peer.Flags = driver.PeerHasPublicKey
	key, err := base64.StdEncoding.Strict().DecodeString(peer.PublicKey)
	if err != nil || len(key) != 32 {
		return windowsPeerEntry{}, errors.New("invalid peer public key")
	}
	copy(item.peer.PublicKey[:], key)
	if !exists || before.PersistentKeepaliveSeconds != peer.PersistentKeepaliveSeconds {
		item.peer.Flags |= driver.PeerHasPersistentKeepalive
		item.peer.PersistentKeepalive = uint16(peer.PersistentKeepaliveSeconds)
	}
	if !exists || before.Endpoint != peer.Endpoint {
		item.peer.Flags |= driver.PeerHasEndpoint
		endpoint, err := netip.ParseAddrPort(peer.Endpoint)
		if err != nil || item.peer.Endpoint.SetAddrPort(endpoint) != nil {
			return windowsPeerEntry{}, errors.New("invalid Windows WireGuard endpoint")
		}
	}
	if !exists || !reflect.DeepEqual(before.AllowedIPs, peer.AllowedIPs) {
		item.peer.Flags |= driver.PeerReplaceAllowedIPs
		for _, raw := range peer.AllowedIPs {
			ip, err := parseWindowsAllowedIP(raw)
			if err != nil {
				return windowsPeerEntry{}, err
			}
			item.ips = append(item.ips, ip)
		}
		item.peer.AllowedIPsCount = uint32(len(item.ips))
	}
	return item, nil
}

func parseWindowsAllowedIP(raw string) (driver.AllowedIP, error) {
	prefix, err := netip.ParsePrefix(raw)
	if err != nil {
		return driver.AllowedIP{}, errors.New("invalid Windows WireGuard allowed IP")
	}
	ip := driver.AllowedIP{Cidr: uint8(prefix.Bits())}
	if prefix.Addr().Is4() {
		ip.AddressFamily = windows.AF_INET
		address := prefix.Addr().As4()
		copy(ip.Address[:], address[:])
		return ip, nil
	}
	ip.AddressFamily = windows.AF_INET6
	ip.Address = prefix.Addr().As16()
	return ip, nil
}

func windowsPreviousConfiguration(attempted, previous Desired) (*driver.Interface, uint32, error) {
	builder, err := windowsConfiguration(&attempted, previous)
	if err != nil {
		return nil, 0, err
	}
	if builder == nil {
		return nil, 0, errors.New("empty configuration")
	}
	interfaze, size := builder.Interface()
	return interfaze, size, nil
}

func windowsNextHop(prefix netip.Prefix) netip.Addr {
	if prefix.Addr().Is4() {
		return netip.IPv4Unspecified()
	}
	return netip.IPv6Unspecified()
}

func (nativeBackend) Start(ctx context.Context, desired Desired) (Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := config.Validate(desired.Config, "windows"); err != nil {
		return nil, err
	}
	if desired.PrivateKey == [32]byte{} {
		return nil, errors.New("private key must not be zero")
	}
	adapterLock, acquired, err := acquireWindowsAdapterLock(desired.Config.Network.ID)
	if err != nil {
		name := windowsAdapterName(desired.Config.Network.ID)
		return nil, diagnostic.WithResource(fmt.Errorf("acquire Windows tunnel adapter lock: %w", err), name, "operation=acquire;network_id="+desired.Config.Network.ID)
	}
	if !acquired {
		name := windowsAdapterName(desired.Config.Network.ID)
		return nil, diagnostic.WithResource(errors.New("the Windows tunnel adapter is already active"), name, "operation=acquire;reason=adapter_active;network_id="+desired.Config.Network.ID)
	}
	keepAdapterLock := true
	defer func() {
		if keepAdapterLock {
			_ = adapterLock.Close()
		}
	}()
	name := windowsAdapterName(desired.Config.Network.ID)
	if desired.InterfaceName != "" && desired.InterfaceName != name {
		return nil, errors.New("explicit Linux interface names are unsupported on Windows")
	}
	if err := windowsCollisionCheck(desired, 0); err != nil {
		return nil, err
	}
	builder, err := windowsConfiguration(nil, desired)
	if err != nil {
		return nil, err
	}
	if err := loadWindowsDriver(); err != nil {
		return nil, err
	}
	adapter, err := driver.CreateAdapter(name, "WireGuard", nil)
	if err != nil {
		return nil, fmt.Errorf("create native WireGuardNT adapter (administrator privileges required): %w", err)
	}
	session := &windowsSession{adapter: adapter, lock: adapterLock, luid: adapter.LUID(), name: name, desired: desired, routes: map[netip.Prefix]bool{}}
	complete := false
	defer func() {
		if !complete {
			_ = session.Close(context.Background())
		}
	}()
	interfaze, size := builder.Interface()
	if err := adapter.SetConfiguration(interfaze, size); err != nil {
		return nil, fmt.Errorf("configure WireGuardNT adapter: %w", err)
	}
	if err := adapter.SetAdapterState(driver.AdapterStateUp); err != nil {
		return nil, fmt.Errorf("start WireGuardNT adapter: %w", err)
	}
	families := map[winipcfg.AddressFamily]bool{}
	for _, raw := range desired.Config.Interface.Address {
		prefix := netip.MustParsePrefix(raw)
		family := winipcfg.AddressFamily(windows.AF_INET6)
		if prefix.Addr().Is4() {
			family = windows.AF_INET
		}
		if !families[family] {
			if err := configureWindowsIPInterface(ctx, session.luid, family, EffectiveMTU(desired.Config.Interface.MTU)); err != nil {
				return nil, err
			}
			families[family] = true
		}
		if err := session.luid.AddIPAddress(prefix); err != nil {
			return nil, fmt.Errorf("assign Windows tunnel address: %w", err)
		}
	}
	for route := range windowsRoutes(desired) {
		if err := session.luid.AddRoute(route, windowsNextHop(route), 0); err != nil {
			return nil, fmt.Errorf("add Windows tunnel route: %w", err)
		}
		session.routes[route] = true
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	complete = true
	keepAdapterLock = false
	return session, nil
}

func configureWindowsIPInterface(ctx context.Context, luid winipcfg.LUID, family winipcfg.AddressFamily, mtu int) error {
	var row *winipcfg.MibIPInterfaceRow
	var err error
	for attempts := 0; attempts < 100; attempts++ {
		row, err = luid.IPInterface(family)
		if err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	if err != nil {
		return fmt.Errorf("wait for Windows IP interface: %w", err)
	}
	row.NLMTU = uint32(mtu)
	row.DadTransmits = 0
	row.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
	row.UseAutomaticMetric = false
	row.Metric = 0
	if err := row.Set(); err != nil {
		return fmt.Errorf("configure Windows IP interface: %w", err)
	}
	return nil
}

func (nativeBackend) Inspect(context.Context) (Snapshot, error) {
	return Snapshot{}, errors.New("query the running Windows agent through local status IPC")
}

func (s *windowsSession) Reconcile(ctx context.Context, desired Desired) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("Windows tunnel session is closed")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := config.Validate(desired.Config, "windows"); err != nil {
		return err
	}
	if desired.Config.Network.ID != s.desired.Config.Network.ID ||
		!reflect.DeepEqual(desired.Config.Interface.Address, s.desired.Config.Interface.Address) ||
		(desired.InterfaceName != "" && desired.InterfaceName != s.name) || desired.PrivateKey == [32]byte{} {
		return errors.New("network identity or local address changes require an explicit Windows tunnel restart")
	}
	if err := windowsCollisionCheck(desired, s.luid); err != nil {
		return err
	}
	builder, err := windowsConfiguration(&s.desired, desired)
	if err != nil {
		return err
	}
	nextRoutes := windowsRoutes(desired)
	restorePreviousConfig := func() error {
		oldInterface, oldSize, err := windowsPreviousConfiguration(desired, s.desired)
		if err != nil {
			return fmt.Errorf("build previous WireGuardNT configuration: %w", err)
		}
		return s.adapter.SetConfiguration(oldInterface, oldSize)
	}
	var added, removed []netip.Prefix
	rollbackRoutes := func() error {
		var problems []error
		for _, prefix := range removed {
			if err := s.luid.AddRoute(prefix, windowsNextHop(prefix), 0); err != nil {
				problems = append(problems, fmt.Errorf("restore Windows tunnel route: %w", err))
			}
		}
		for _, prefix := range added {
			if err := s.luid.DeleteRoute(prefix, windowsNextHop(prefix)); err != nil {
				problems = append(problems, fmt.Errorf("roll back new Windows route: %w", err))
			}
		}
		return errors.Join(problems...)
	}
	for prefix := range nextRoutes {
		if !s.routes[prefix] {
			if err := s.luid.AddRoute(prefix, windowsNextHop(prefix), 0); err != nil {
				return errors.Join(fmt.Errorf("add Windows tunnel route: %w", err), rollbackRoutes())
			}
			added = append(added, prefix)
		}
	}
	interfaze, size := builder.Interface()
	if interfaze.Flags != 0 || interfaze.PeerCount != 0 {
		if err := s.adapter.SetConfiguration(interfaze, size); err != nil {
			restoreErr := restorePreviousConfig()
			return errors.Join(fmt.Errorf("update WireGuardNT configuration: %w", err), restoreErr, rollbackRoutes())
		}
	}
	for prefix := range s.routes {
		if !nextRoutes[prefix] {
			if err := s.luid.DeleteRoute(prefix, windowsNextHop(prefix)); err != nil {
				restoreErr := restorePreviousConfig()
				return errors.Join(fmt.Errorf("remove Windows tunnel route: %w", err), restoreErr, rollbackRoutes())
			}
			removed = append(removed, prefix)
		}
	}
	s.desired, s.routes = desired, nextRoutes
	return nil
}

func windowsHandshake(raw uint64) time.Time {
	const epoch = uint64(116444736000000000)
	if raw < epoch {
		return time.Time{}
	}
	ticks := raw - epoch
	return time.Unix(int64(ticks/10000000), int64(ticks%10000000)*100).UTC()
}

func (s *windowsSession) Snapshot(ctx context.Context) (Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return Snapshot{}, err
	}
	if s.closed {
		return Snapshot{}, errors.New("Windows tunnel session is closed")
	}
	configuration, err := s.adapter.Configuration()
	if err != nil {
		return Snapshot{}, fmt.Errorf("read WireGuardNT peer state: %w", err)
	}
	state, err := s.adapter.AdapterState()
	if err != nil {
		return Snapshot{}, fmt.Errorf("read WireGuardNT adapter state: %w", err)
	}
	result := Snapshot{NetworkName: s.desired.Config.Network.Name, PublicKey: base64.StdEncoding.EncodeToString(configuration.PublicKey[:]), ListenPort: int(configuration.ListenPort), NetworkID: s.desired.Config.Network.ID, InterfaceName: s.name, State: "down", Peers: []PeerState{}}
	if state == driver.AdapterStateUp {
		result.State = "running"
	}
	peer := configuration.FirstPeer()
	for i := uint32(0); i < configuration.PeerCount; i++ {

		state := PeerState{PublicKey: base64.StdEncoding.EncodeToString(peer.PublicKey[:]), LastHandshake: windowsHandshake(peer.LastHandshake), ReceivedBytes: peer.RxBytes, SentBytes: peer.TxBytes, PersistentKeepaliveSeconds: int(peer.PersistentKeepalive), AllowedIPs: []string{}}
		if endpoint := peer.Endpoint.AddrPort(); endpoint.IsValid() && endpoint.Port() != 0 {
			state.Endpoint = endpoint.String()
		}
		prefix := peer.FirstAllowedIP()
		for j := uint32(0); j < peer.AllowedIPsCount; j++ {
			var address netip.Addr
			if prefix.AddressFamily == windows.AF_INET {
				var bytes [4]byte
				copy(bytes[:], prefix.Address[:4])
				address = netip.AddrFrom4(bytes)
			} else if prefix.AddressFamily == windows.AF_INET6 {
				address = netip.AddrFrom16(prefix.Address)
			}
			if address.IsValid() {
				p := netip.PrefixFrom(address, int(prefix.Cidr))
				if p.IsValid() {
					state.AllowedIPs = append(state.AllowedIPs, p.String())
				}
			}
			prefix = prefix.NextAllowedIP()
		}
		result.Peers = append(result.Peers, state)
		peer = peer.NextPeer()
	}
	runtime.KeepAlive(configuration)
	return result, nil
}

func (s *windowsSession) Close(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	var problems []error
	for prefix := range s.routes {
		if err := s.luid.DeleteRoute(prefix, windowsNextHop(prefix)); err != nil && !isMissingWindowsDevice(err) {
			problems = append(problems, fmt.Errorf("remove owned Windows tunnel route: %w", err))
		}
	}
	if err := s.adapter.SetAdapterState(driver.AdapterStateDown); err != nil && !isMissingWindowsDevice(err) {
		problems = append(problems, fmt.Errorf("stop WireGuardNT adapter: %w", err))
	}
	// The native WireGuardCloseAdapter API is VOID. The official Go binding
	// returns an error derived from an unspecified register; ignore it and rely
	// on the API contract: closing our created handle removes our adapter.
	_ = s.adapter.Close()
	s.desired.PrivateKey = [32]byte{}
	if s.lock != nil {
		problems = append(problems, s.lock.Close())
		s.lock = nil
	}
	return errors.Join(problems...)
}

func isMissingWindowsDevice(err error) bool {
	return errors.Is(err, windows.ERROR_NOT_FOUND) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_NO_SUCH_DEVINST)
}
