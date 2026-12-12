//go:build linux

package platform

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"reflect"
	"sort"
	"sync"
	"time"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
	"github.com/peerimeter/peerimeter-agent/internal/stunbind"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type nativeBackend struct{}

type linuxUserspaceBackend struct{}

func (nativeBackend) RuntimeDescription() BackendDescription {
	return BackendDescription{Name: "linux-kernel", WireGuardEngine: "kernel", STUNSocket: "ephemeral-port-probe"}
}

func (linuxUserspaceBackend) RuntimeDescription() BackendDescription {
	return BackendDescription{Name: "linux-wireguard-go", WireGuardEngine: "userspace", STUNSocket: "shared-wireguard-socket"}
}

type linuxLinks interface {
	LinkByName(string) (netlink.Link, error)
	LinkAdd(netlink.Link) error
	LinkDel(netlink.Link) error
	LinkSetUp(netlink.Link) error
	LinkSetAlias(netlink.Link, string) error
	LinkSetMTU(netlink.Link, int) error
	AddrList(netlink.Link, int) ([]netlink.Addr, error)
	AddrAdd(netlink.Link, *netlink.Addr) error
	AddrDel(netlink.Link, *netlink.Addr) error
	RouteListFiltered(int, *netlink.Route, uint64) ([]netlink.Route, error)
	RouteAdd(*netlink.Route) error
	RouteDel(*netlink.Route) error
	Close()
}
type linuxWG interface {
	Device(string) (*wgtypes.Device, error)
	ConfigureDevice(string, wgtypes.Config) error
	Close() error
}

type undoStack []func() error

func (stack *undoStack) push(action func() error) {
	*stack = append(*stack, action)
}

func (stack undoStack) rollback(cause error) error {
	errorsFound := []error{cause}
	for i := len(stack) - 1; i >= 0; i-- {
		if err := stack[i](); err != nil {
			errorsFound = append(errorsFound, fmt.Errorf("Linux reconciliation rollback failed: %w", err))
		}
	}
	return errors.Join(errorsFound...)
}

type linuxSession struct {
	mu      sync.Mutex
	links   linuxLinks
	wg      linuxWG
	device  *device.Device
	bind    *stunbind.Bind
	link    netlink.Link
	desired Desired
	closed  bool
}

func Userspace() Backend    { return linuxUserspaceBackend{} }
func KernelSupported() bool { return true }

func (linuxUserspaceBackend) Inspect(ctx context.Context) (Snapshot, error) {
	return (nativeBackend{}).Inspect(ctx)
}

func (linuxUserspaceBackend) Start(ctx context.Context, desired Desired) (Session, error) {
	if err := validateLinuxDesired(desired); err != nil {
		return nil, err
	}
	links, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("open Linux networking control: %w", err)
	}
	if err := links.SetSocketTimeout(3 * time.Second); err != nil {
		links.Close()
		return nil, err
	}
	if _, err := links.LinkByName(desired.InterfaceName); err == nil {
		links.Close()
		return nil, diagnostic.WithResource(errors.New("the Linux tunnel interface already exists; stop the other network or choose a different interface name"), desired.InterfaceName, "operation=inspect; reason=interface_exists")
	} else {
		var notFound netlink.LinkNotFoundError
		if !errors.As(err, &notFound) {
			links.Close()
			return nil, fmt.Errorf("check Linux interface availability: %w", err)
		}
	}
	if _, _, err := planLinuxNetwork(links, nil, desired); err != nil {
		links.Close()
		return nil, err
	}
	tunnel, err := createExclusiveLinuxTUN(desired.InterfaceName, EffectiveMTU(desired.Config.Interface.MTU))
	if err != nil {
		links.Close()
		return nil, fmt.Errorf("create Linux userspace TUN interface: %w", err)
	}
	name, err := tunnel.Name()
	if err != nil {
		_ = tunnel.Close()
		links.Close()
		return nil, errors.New("cannot identify Linux userspace TUN interface")
	}
	if name != desired.InterfaceName {
		_ = tunnel.Close()
		links.Close()
		return nil, fmt.Errorf("Linux TUN interface name is %q, want %q", name, desired.InterfaceName)
	}
	link, err := links.LinkByName(name)
	if err != nil {
		_ = tunnel.Close()
		links.Close()
		return nil, fmt.Errorf("inspect Linux userspace TUN interface: %w", err)
	}
	if link.Type() != "tuntap" {
		_ = tunnel.Close()
		links.Close()
		return nil, errors.New("Linux userspace interface is not a TUN device")
	}
	ownerToken := desired.OwnershipToken
	if ownerToken == "" {
		var token [32]byte
		if _, err := rand.Read(token[:]); err != nil {
			_ = tunnel.Close()
			links.Close()
			return nil, errors.New("generate Linux interface ownership token")
		}
		ownerToken = hex.EncodeToString(token[:])
	}
	desired.OwnershipToken = ownerToken
	if err := links.LinkSetAlias(link, "peerimeter:"+ownerToken); err != nil {
		_ = tunnel.Close()
		links.Close()
		return nil, fmt.Errorf("label Linux userspace TUN interface: %w", err)
	}
	actual, err := links.LinkByName(name)
	if err != nil || actual.Type() != "tuntap" || actual.Attrs().Alias != "peerimeter:"+ownerToken {
		_ = tunnel.Close()
		links.Close()
		return nil, errors.New("Linux userspace TUN interface ownership could not be confirmed")
	}
	bind := stunbind.New(nil)
	dev := device.NewDevice(tunnel, bind, device.NewLogger(device.LogLevelSilent, ""))
	session := &linuxSession{links: links, link: actual, device: dev, bind: bind, desired: Desired{InterfaceName: name}}
	cleanup := func(cause error) (Session, error) {
		return nil, errors.Join(cause, session.closeLocked())
	}
	if err := links.LinkSetUp(actual); err != nil {
		return cleanup(fmt.Errorf("bring Linux userspace TUN interface up: %w", err))
	}
	if err := session.reconcileLocked(ctx, desired); err != nil {
		return cleanup(err)
	}
	if err := dev.Up(); err != nil {
		return cleanup(fmt.Errorf("activate Linux userspace WireGuard device: %w", err))
	}
	return session, nil
}

func (nativeBackend) Inspect(context.Context) (Snapshot, error) {
	return Snapshot{}, errors.New("Linux inspection requires an active daemon session; use status through local IPC")
}
func (nativeBackend) Start(ctx context.Context, desired Desired) (Session, error) {
	if err := validateLinuxDesired(desired); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	links, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("open Linux networking control: %w", err)
	}
	if err := links.SetSocketTimeout(3 * time.Second); err != nil {
		links.Close()
		return nil, err
	}
	s, err := startLinux(ctx, desired, links, func() (linuxWG, error) { return wgctrl.New() })
	if err != nil {
		links.Close()
		return nil, err
	}
	return s, nil
}

func validateLinuxDesired(d Desired) error {
	if err := config.Validate(d.Config, "linux"); err != nil {
		return err
	}
	check := d.Config
	check.Interface.Name = d.InterfaceName
	if d.InterfaceName == "" {
		return errors.New("Linux interface name must be resolved before starting the backend")
	}
	if err := config.Validate(check, "linux"); err != nil {
		return err
	}
	if d.PrivateKey == [32]byte{} {
		return errors.New("WireGuard private key is required")
	}
	if d.OwnershipToken != "" {
		token, err := hex.DecodeString(d.OwnershipToken)
		if err != nil || len(token) != 32 || len(d.OwnershipToken) != 64 {
			return errors.New("invalid persisted Linux ownership token")
		}
	}
	own := wgtypes.Key(d.PrivateKey).PublicKey().String()
	for _, p := range d.Config.Peers {
		if p.PublicKey == own {
			return errors.New("a remote peer cannot use the local public key")
		}
	}
	return nil
}

func startLinux(ctx context.Context, d Desired, links linuxLinks, openWG func() (linuxWG, error)) (*linuxSession, error) {
	if err := validateLinuxDesired(d); err != nil {
		return nil, err
	}
	if existing, err := links.LinkByName(d.InterfaceName); err == nil {
		// Reuse is gated by a stable ownership token, never a network label or
		// interface name. The maintenance manager also verifies the device key.
		if d.OwnershipToken == "" || existing.Type() != "wireguard" || existing.Attrs().Alias != "peerimeter:"+d.OwnershipToken {
			return nil, diagnostic.WithResource(errors.New("the existing Linux interface could not be verified as owned by this network; stop the other network or choose a different interface name"), d.InterfaceName, "operation=inspect; reason=ownership_unverified")
		}
		if _, _, err := planLinuxNetwork(links, existing, d); err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := links.LinkDel(existing); err != nil {
			return nil, fmt.Errorf("remove stale owned Linux WireGuard interface: %w", err)
		}
	} else {
		var notFound netlink.LinkNotFoundError
		if !errors.As(err, &notFound) {
			return nil, fmt.Errorf("check Linux interface availability: %w", err)
		}
	}
	if _, _, err := planLinuxNetwork(links, nil, d); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ownerToken := d.OwnershipToken
	if ownerToken == "" {
		token := make([]byte, 16)
		if _, err := rand.Read(token); err != nil {
			return nil, errors.New("generate Linux interface ownership token")
		}
		ownerToken = hex.EncodeToString(token)
	}
	link := &netlink.Wireguard{LinkAttrs: netlink.LinkAttrs{Name: d.InterfaceName, MTU: EffectiveMTU(d.Config.Interface.MTU), Alias: "peerimeter:" + ownerToken}}
	if err := links.LinkAdd(link); err != nil {
		return nil, fmt.Errorf("create native Linux WireGuard interface (requires CAP_NET_ADMIN and WireGuard kernel support): %w", err)
	}
	// Linux's RTM_NEWLINK creation path does not apply IFLA_IFALIAS. Set
	// ownership explicitly through RTM_SETLINK on the newly allocated index.
	if err := links.LinkSetAlias(link, link.Attrs().Alias); err != nil {
		cleanupErr := links.LinkDel(link)
		return nil, errors.Join(fmt.Errorf("label newly created Linux WireGuard interface: %w", err), cleanupErr)
	}
	// LinkAdd fills Index, but refetch ensures the ownership attributes are real.
	actual, err := links.LinkByName(d.InterfaceName)
	if err != nil {
		_ = links.LinkDel(link)
		return nil, fmt.Errorf("inspect newly created Linux interface: %w", err)
	}
	if actual.Type() != "wireguard" || actual.Attrs().Alias != link.Attrs().Alias {
		return nil, errors.New("new Linux interface ownership could not be confirmed")
	}
	s := &linuxSession{links: links, link: actual}
	cleanup := func(cause error) (*linuxSession, error) {
		// Only delete if the index and random ownership alias still identify ours.
		closeErr := s.closeLocked()
		return nil, errors.Join(cause, closeErr)
	}
	s.wg, err = openWG() // The generic-netlink family may load only after LinkAdd.
	if err != nil {
		return cleanup(fmt.Errorf("open native WireGuard control: %w", err))
	}
	if err := links.LinkSetUp(actual); err != nil {
		return cleanup(fmt.Errorf("bring Linux WireGuard interface up: %w", err))
	}
	if err := s.reconcileLocked(ctx, d); err != nil {
		return cleanup(err)
	}
	return s, nil
}

func (s *linuxSession) ownedLink() (netlink.Link, error) {
	link, err := s.links.LinkByName(s.link.Attrs().Name)
	if err != nil {
		return nil, fmt.Errorf("owned Linux interface is unavailable: %w", err)
	}
	wantType := "wireguard"
	if s.device != nil {
		wantType = "tuntap"
	}
	if link.Type() != wantType || link.Attrs().Index != s.link.Attrs().Index || link.Attrs().Alias != s.link.Attrs().Alias {
		return nil, errors.New("Linux interface ownership changed; refusing to modify or remove it")
	}
	return link, nil
}

func (s *linuxSession) Reconcile(ctx context.Context, d Desired) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("Linux WireGuard session is closed")
	}
	return s.reconcileLocked(ctx, d)
}

// Reconcile changes individual peers, addresses and routes. It never replaces
// the entire peer set or recreates the interface. A failed transaction attempts
// inverse changes in reverse order and reports any rollback failure explicitly.
func (s *linuxSession) reconcileLocked(ctx context.Context, d Desired) error {
	if err := validateLinuxDesired(d); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if d.InterfaceName != s.link.Attrs().Name {
		return errors.New("changing a running Linux interface name is unsupported")
	}
	if s.desired.Config.Network.ID != "" && d.Config.Network.ID != s.desired.Config.Network.ID {
		return errors.New("changing the running network identity is unsupported")
	}
	if s.desired.Config.Network.ID != "" && d.OwnershipToken != s.desired.OwnershipToken {
		return errors.New("changing the running interface ownership token is unsupported")
	}
	liveLink, err := s.ownedLink()
	if err != nil {
		return err
	}
	addrs, routes, err := planLinuxNetwork(s.links, s.link, d)
	if err != nil {
		return err
	}
	var before *wgtypes.Device
	var change wgtypes.Config
	if s.device == nil {
		before, err = s.wg.Device(d.InterfaceName)
		if err != nil {
			return fmt.Errorf("read Linux WireGuard state before reconciliation: %w", err)
		}
		change = linuxWGDiff(s.desired, d, before)
	}
	currentAddrs, err := s.links.AddrList(s.link, netlink.FAMILY_ALL)
	if err != nil {
		return err
	}
	var undo undoStack
	nextMTU := EffectiveMTU(d.Config.Interface.MTU)
	previousMTU := liveLink.Attrs().MTU
	if nextMTU != previousMTU {
		if err := s.links.LinkSetMTU(s.link, nextMTU); err != nil {
			return fmt.Errorf("update Linux interface MTU: %w", err)
		}
		s.link.Attrs().MTU = nextMTU
		undo.push(func() error {
			if err := s.links.LinkSetMTU(s.link, previousMTU); err != nil {
				return fmt.Errorf("restore Linux interface MTU: %w", err)
			}
			s.link.Attrs().MTU = previousMTU
			return nil
		})
	}
	addrPresent := map[string]bool{}
	for _, a := range currentAddrs {
		addrPresent[linuxAddrKey(a)] = true
	}
	wantedAddrs := map[string]bool{}
	if err := s.addMissingLinuxAddresses(ctx, addrs, addrPresent, wantedAddrs, &undo); err != nil {
		return undo.rollback(err)
	}
	wantedRoutes := map[string]bool{}
	if err := s.addMissingLinuxRoutes(ctx, routes, wantedRoutes, &undo); err != nil {
		return undo.rollback(err)
	}
	if s.device != nil {
		update := userspaceIPC(s.desired, d)
		if update != "" {
			if s.desired.Config.Network.ID != "" {
				previous, rollbackErr := userspaceRollbackIPC(s.device, s.desired, d)
				if rollbackErr != nil {
					return undo.rollback(rollbackErr)
				}
				undo.push(func() error {
					if err := s.device.IpcSet(previous); err != nil {
						return errors.New("cannot restore previous userspace WireGuard configuration")
					}
					return nil
				})
			}
			if err := s.device.IpcSet(update); err != nil {
				return undo.rollback(fmt.Errorf("apply Linux userspace WireGuard changes: %w", err))
			}
		}
	} else if linuxHasWGChange(change) {
		reverse := linuxWGUndo(before, change)
		// Register first: ConfigureDevice can fail after applying part of a message.
		undo.push(func() error { return s.wg.ConfigureDevice(d.InterfaceName, reverse) })
		if err := s.wg.ConfigureDevice(d.InterfaceName, change); err != nil {
			return undo.rollback(fmt.Errorf("apply Linux WireGuard peer changes: %w", err))
		}
	}
	if err := ctx.Err(); err != nil {
		return undo.rollback(err)
	}
	if err := s.removeObsoleteLinuxRoutes(wantedRoutes, &undo); err != nil {
		return undo.rollback(err)
	}
	if err := s.removeObsoleteLinuxAddresses(wantedAddrs, addrPresent, &undo); err != nil {
		return undo.rollback(err)
	}
	s.desired = cloneDesired(d)
	return nil
}

func (s *linuxSession) addMissingLinuxAddresses(ctx context.Context, addresses []netlink.Addr, present, wanted map[string]bool, undo *undoStack) error {
	for _, address := range addresses {
		key := linuxAddrKey(address)
		wanted[key] = true
		if present[key] {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		address := address
		if err := s.links.AddrAdd(s.link, &address); err != nil {
			return fmt.Errorf("add Linux tunnel address: %w", err)
		}
		undo.push(func() error { return s.links.AddrDel(s.link, &address) })
	}
	return nil
}

func (s *linuxSession) addMissingLinuxRoutes(ctx context.Context, routes []netlink.Route, wanted map[string]bool, undo *undoStack) error {
	for _, route := range routes {
		wanted[route.Dst.String()] = true
		exists, err := linuxRouteExists(s.links, route)
		if err != nil {
			return err
		}
		if exists {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		route := route
		if err := s.links.RouteAdd(&route); err != nil {
			return fmt.Errorf("add Linux peer route: %w", err)
		}
		undo.push(func() error { return s.links.RouteDel(&route) })
	}
	return nil
}

func (s *linuxSession) removeObsoleteLinuxRoutes(wanted map[string]bool, undo *undoStack) error {
	for _, route := range linuxRoutes(s.desired, s.link.Attrs().Index) {
		if wanted[route.Dst.String()] {
			continue
		}
		exists, err := linuxRouteExists(s.links, route)
		if err != nil {
			return err
		}
		if !exists {
			continue
		}
		route := route
		if err := s.links.RouteDel(&route); err != nil {
			return fmt.Errorf("remove obsolete Linux peer route: %w", err)
		}
		undo.push(func() error { return s.links.RouteAdd(&route) })
	}
	return nil
}

func (s *linuxSession) removeObsoleteLinuxAddresses(wanted, present map[string]bool, undo *undoStack) error {
	for _, address := range linuxAddresses(s.desired) {
		key := linuxAddrKey(address)
		if wanted[key] || !present[key] {
			continue
		}
		address := address
		if err := s.links.AddrDel(s.link, &address); err != nil {
			return fmt.Errorf("remove obsolete Linux tunnel address: %w", err)
		}
		undo.push(func() error { return s.links.AddrAdd(s.link, &address) })
	}
	return nil
}

func linuxAddresses(d Desired) []netlink.Addr {
	var result []netlink.Addr
	for _, raw := range d.Config.Interface.Address {
		ip, prefix, _ := net.ParseCIDR(raw)
		prefix.IP = ip
		result = append(result, netlink.Addr{IPNet: prefix, Flags: unix.IFA_F_NOPREFIXROUTE})
	}
	return result
}
func linuxAddrKey(a netlink.Addr) string {
	if a.IPNet == nil {
		return ""
	}
	return a.IPNet.String()
}
func linuxRoutes(d Desired, index int) []netlink.Route {
	var result []netlink.Route
	for _, p := range d.Config.Peers {
		for _, raw := range p.AllowedIPs {
			_, prefix, _ := net.ParseCIDR(raw)
			result = append(result, netlink.Route{LinkIndex: index, Dst: prefix, Table: unix.RT_TABLE_MAIN, Protocol: unix.RTPROT_STATIC, Scope: netlink.SCOPE_LINK})
		}
	}
	return result
}
func linuxRouteExists(links linuxLinks, want netlink.Route) (bool, error) {
	found, err := links.RouteListFiltered(netlink.FAMILY_ALL, &want, netlink.RT_FILTER_DST|netlink.RT_FILTER_TABLE)
	if err != nil {
		return false, fmt.Errorf("inspect Linux route conflicts: %w", err)
	}
	if len(found) == 0 {
		return false, nil
	}
	for _, r := range found {
		if want.LinkIndex == 0 || r.LinkIndex != want.LinkIndex || r.Protocol != want.Protocol || r.Scope != want.Scope || r.Gw != nil || len(r.MultiPath) > 0 {
			return false, errors.New("a peer route already belongs to another Linux network configuration")
		}
	}
	return true, nil
}
func planLinuxNetwork(links linuxLinks, link netlink.Link, d Desired) ([]netlink.Addr, []netlink.Route, error) {
	index := 0
	if link != nil {
		index = link.Attrs().Index
	}
	addrs, routes := linuxAddresses(d), linuxRoutes(d, index)
	all, err := links.AddrList(nil, netlink.FAMILY_ALL)
	if err != nil {
		return nil, nil, fmt.Errorf("inspect Linux address conflicts: %w", err)
	}
	for _, a := range addrs {
		for _, existing := range all {
			if existing.IPNet != nil && existing.LinkIndex != index && a.IP.Equal(existing.IP) {
				return nil, nil, errors.New("a tunnel address is already assigned to another Linux interface")
			}
		}
	}
	for _, r := range routes {
		if _, err := linuxRouteExists(links, r); err != nil {
			return nil, nil, err
		}
	}
	return addrs, routes, nil
}

func linuxWGDiff(previous, next Desired, actual *wgtypes.Device) wgtypes.Config {
	var result wgtypes.Config
	key := linuxPrivateKey(next.PrivateKey)
	if actual.PrivateKey != key {
		result.PrivateKey = &key
	}
	if actual.ListenPort != next.Config.Interface.ListenPort {
		v := next.Config.Interface.ListenPort
		result.ListenPort = &v
	}
	oldWanted := map[string]config.Peer{}
	for _, p := range previous.Config.Peers {
		oldWanted[p.PublicKey] = p
	}
	observed := map[string]wgtypes.Peer{}
	for _, p := range actual.Peers {
		observed[p.PublicKey.String()] = p
	}
	wanted := map[string]bool{}
	for _, p := range next.Config.Peers {
		wanted[p.PublicKey] = true
		key, _ := wgtypes.ParseKey(p.PublicKey)
		current, exists := observed[p.PublicKey]
		old, known := oldWanted[p.PublicKey]
		keepalive := time.Duration(p.PersistentKeepaliveSeconds) * time.Second
		change := wgtypes.PeerConfig{PublicKey: key}
		if !exists || !known || old.Endpoint != p.Endpoint {
			endpoint, _ := netip.ParseAddrPort(p.Endpoint)
			change.Endpoint = net.UDPAddrFromAddrPort(endpoint)
		}
		if !exists || current.PersistentKeepaliveInterval != keepalive {
			change.PersistentKeepaliveInterval = &keepalive
		}
		var allowed []net.IPNet
		for _, raw := range p.AllowedIPs {
			_, prefix, _ := net.ParseCIDR(raw)
			allowed = append(allowed, *prefix)
		}
		if !exists || !linuxSameAllowed(current.AllowedIPs, allowed) {
			change.ReplaceAllowedIPs = true
			change.AllowedIPs = allowed
		}
		if !exists || change.Endpoint != nil || change.PersistentKeepaliveInterval != nil || change.ReplaceAllowedIPs {
			result.Peers = append(result.Peers, change)
		}
	}
	for _, p := range actual.Peers {
		if !wanted[p.PublicKey.String()] {
			result.Peers = append(result.Peers, wgtypes.PeerConfig{PublicKey: p.PublicKey, Remove: true})
		}
	}
	return result
}

// The kernel clamps X25519 keys on input. Compare the clamped representation
// to avoid resetting a valid tunnel when an operator supplied unclamped bytes.
func linuxPrivateKey(raw [32]byte) wgtypes.Key {
	key := wgtypes.Key(raw)
	key[0] &= 248
	key[31] &= 127
	key[31] |= 64
	return key
}
func linuxSameAllowed(a, b []net.IPNet) bool {
	x, y := make([]string, len(a)), make([]string, len(b))
	for i := range a {
		x[i] = a[i].String()
	}
	for i := range b {
		y[i] = b[i].String()
	}
	sort.Strings(x)
	sort.Strings(y)
	return reflect.DeepEqual(x, y)
}
func linuxHasWGChange(c wgtypes.Config) bool {
	return c.PrivateKey != nil || c.ListenPort != nil || len(c.Peers) > 0
}
func linuxWGUndo(before *wgtypes.Device, change wgtypes.Config) wgtypes.Config {
	var result wgtypes.Config
	if change.PrivateKey != nil {
		key := before.PrivateKey
		result.PrivateKey = &key
	}
	if change.ListenPort != nil {
		port := before.ListenPort
		result.ListenPort = &port
	}
	peers := map[wgtypes.Key]wgtypes.Peer{}
	for _, p := range before.Peers {
		peers[p.PublicKey] = p
	}
	for _, changed := range change.Peers {
		p, exists := peers[changed.PublicKey]
		if !exists {
			result.Peers = append(result.Peers, wgtypes.PeerConfig{PublicKey: changed.PublicKey, Remove: true})
			continue
		}
		keepalive, key := p.PersistentKeepaliveInterval, p.PresharedKey
		result.Peers = append(result.Peers, wgtypes.PeerConfig{PublicKey: p.PublicKey, PresharedKey: &key, Endpoint: p.Endpoint, PersistentKeepaliveInterval: &keepalive, ReplaceAllowedIPs: true, AllowedIPs: p.AllowedIPs})
	}
	return result
}

func (s *linuxSession) Snapshot(ctx context.Context) (Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkRunning(ctx); err != nil {
		return Snapshot{}, err
	}
	if _, _, err := planLinuxNetwork(s.links, s.link, s.desired); err != nil {
		return Snapshot{}, err
	}
	for _, r := range linuxRoutes(s.desired, s.link.Attrs().Index) {
		exists, err := linuxRouteExists(s.links, r)
		if err != nil {
			return Snapshot{}, err
		}
		if !exists {
			return Snapshot{}, errors.New("a configured Linux peer route is missing")
		}
	}
	addrs, err := s.links.AddrList(s.link, netlink.FAMILY_ALL)
	if err != nil {
		return Snapshot{}, err
	}
	present := map[string]bool{}
	for _, a := range addrs {
		present[linuxAddrKey(a)] = true
	}
	for _, a := range linuxAddresses(s.desired) {
		if !present[linuxAddrKey(a)] {
			return Snapshot{}, errors.New("a configured Linux tunnel address is missing")
		}
	}
	return s.readPeerSnapshot()
}

// PeerSnapshot reads the running interface and peers without walking its routes.
func (s *linuxSession) PeerSnapshot(ctx context.Context) (Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkRunning(ctx); err != nil {
		return Snapshot{}, err
	}
	return s.readPeerSnapshot()
}

func (s *linuxSession) ProbeMappedAddress(ctx context.Context, server string) (netip.AddrPort, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return netip.AddrPort{}, errors.New("Linux tunnel session is closed")
	}
	if s.bind == nil {
		return netip.AddrPort{}, ErrMappedEndpointProbeUnavailable
	}
	return s.bind.ProbeMappedAddress(ctx, server)
}

func createExclusiveLinuxTUN(name string, mtu int) (tun.Device, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open Linux TUN device: %w", err)
	}
	closeFD := func() { _ = unix.Close(fd) }
	request, err := unix.NewIfreq(name)
	if err != nil {
		closeFD()
		return nil, err
	}
	request.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_VNET_HDR | unix.IFF_TUN_EXCL)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, request); err != nil {
		closeFD()
		return nil, fmt.Errorf("create exclusive Linux TUN interface %q: %w", name, err)
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		closeFD()
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "/dev/net/tun")
	tunnel, err := tun.CreateTUNFromFile(file, mtu)
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	return tunnel, nil
}

func (s *linuxSession) checkRunning(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.closed {
		return errors.New("Linux WireGuard session is closed")
	}
	link, err := s.ownedLink()
	if err != nil {
		return err
	}
	if link.Attrs().Flags&net.FlagUp == 0 {
		return errors.New("Linux WireGuard interface is down")
	}
	return nil
}

func (s *linuxSession) readPeerSnapshot() (Snapshot, error) {
	if s.device != nil {
		raw, err := s.device.IpcGet()
		if err != nil {
			return Snapshot{}, errors.New("read Linux userspace WireGuard state")
		}
		peers, err := userspacePublicState(raw)
		if err != nil {
			return Snapshot{}, err
		}
		publicKey, listenPort, err := userspacePublicInterface(raw)
		if err != nil {
			return Snapshot{}, err
		}
		return Snapshot{NetworkName: s.desired.Config.Network.Name, PublicKey: publicKey, ListenPort: listenPort,
			NetworkID: s.desired.Config.Network.ID, InterfaceName: s.link.Attrs().Name, State: "running", Peers: peers}, nil
	}
	device, err := s.wg.Device(s.link.Attrs().Name)
	if err != nil {
		return Snapshot{}, fmt.Errorf("read native Linux WireGuard peer state: %w", err)
	}
	result := Snapshot{NetworkName: s.desired.Config.Network.Name, PublicKey: device.PublicKey.String(), ListenPort: device.ListenPort, NetworkID: s.desired.Config.Network.ID, InterfaceName: s.link.Attrs().Name, State: "running", Peers: []PeerState{}}
	for _, p := range device.Peers {
		peer := PeerState{PublicKey: p.PublicKey.String(), LastHandshake: p.LastHandshakeTime, AllowedIPs: []string{}, PersistentKeepaliveSeconds: int(p.PersistentKeepaliveInterval / time.Second)}
		for _, prefix := range p.AllowedIPs {
			peer.AllowedIPs = append(peer.AllowedIPs, prefix.String())
		}
		if p.ReceiveBytes > 0 {
			peer.ReceivedBytes = uint64(p.ReceiveBytes)
		}
		if p.TransmitBytes > 0 {
			peer.SentBytes = uint64(p.TransmitBytes)
		}
		if p.Endpoint != nil {
			peer.Endpoint = p.Endpoint.String()
		}
		result.Peers = append(result.Peers, peer)
	}
	sort.Slice(result.Peers, func(i, j int) bool { return result.Peers[i].PublicKey < result.Peers[j].PublicKey })
	return result, nil
}
func (s *linuxSession) Close(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closeLocked()
}

func (s *linuxSession) detachPersistent(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("Linux WireGuard session is closed")
	}
	if s.device != nil {
		return errors.New("only kernel WireGuard sessions can be detached")
	}
	if err := s.checkRunning(ctx); err != nil {
		return err
	}
	if s.wg != nil {
		if err := s.wg.Close(); err != nil {
			return err
		}
		s.wg = nil
	}
	s.closed = true
	s.links.Close()
	s.desired.PrivateKey = [32]byte{}
	return nil
}

func (s *linuxSession) closeLocked() error {
	if s.closed {
		return nil
	}
	var result error
	link, err := s.ownedLink()
	userspace := s.device != nil
	if s.device != nil {
		s.device.Close()
		s.device = nil
	}
	var notFound netlink.LinkNotFoundError
	if err == nil {
		current, currentErr := s.links.LinkByName(link.Attrs().Name)
		if currentErr == nil {
			wantType := "wireguard"
			if userspace {
				wantType = "tuntap"
			}
			if current.Type() != wantType || current.Attrs().Index != link.Attrs().Index || current.Attrs().Alias != link.Attrs().Alias {
				result = errors.New("Linux interface ownership changed; refusing to remove it")
			} else {
				result = s.links.LinkDel(current)
			}
		} else if !errors.As(currentErr, &notFound) {
			result = currentErr
		}
	} else if !errors.As(err, &notFound) {
		result = err
	}
	if result != nil {
		return fmt.Errorf("remove owned Linux WireGuard interface: %w", result)
	}
	s.closed = true
	if s.wg != nil {
		result = s.wg.Close()
	}
	s.links.Close()
	// Erase the retained in-memory private key after native teardown.
	s.desired.PrivateKey = [32]byte{}
	return result
}
