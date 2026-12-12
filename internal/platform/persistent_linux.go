//go:build linux

package platform

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// StartPersistentKernelTunnel configures a kernel WireGuard interface and
// leaves it running after the calling process exits.
func StartPersistentKernelTunnel(ctx context.Context, desired Desired) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validatePersistentLinuxIdentity(desired.InterfaceName, desired.PrivateKey, desired.OwnershipToken); err != nil {
		return err
	}
	validationDesired := desired
	if validationDesired.Config.Interface.ListenPort == 0 {
		validationDesired.Config.Interface.ListenPort = 1
	}
	if err := validateLinuxDesired(validationDesired); err != nil {
		return err
	}
	unlock, err := lockPersistentLinuxInterface(ctx, desired.InterfaceName)
	if err != nil {
		return err
	}
	defer unlock()
	links, err := openPersistentLinuxLinks()
	if err != nil {
		return err
	}
	existing, lookupErr := links.LinkByName(desired.InterfaceName)
	if lookupErr == nil {
		if err := adoptPersistentLinuxLink(existing, desired, links); err != nil {
			links.Close()
			return err
		}
		refreshed, err := links.LinkByName(desired.InterfaceName)
		if err != nil {
			links.Close()
			return fmt.Errorf("refresh claimed maintenance interface: %w", err)
		}
		if refreshed.Type() != "wireguard" || refreshed.Attrs().Index != existing.Attrs().Index || refreshed.Attrs().Alias != "peerimeter:"+desired.OwnershipToken {
			links.Close()
			return errors.New("claimed maintenance interface changed while being inspected")
		}
		existing = refreshed
		if desired.Config.Interface.ListenPort == 0 {
			wg, err := wgctrl.New()
			if err != nil {
				links.Close()
				return fmt.Errorf("open Linux WireGuard control to preserve maintenance listen port: %w", err)
			}
			device, deviceErr := wg.Device(desired.InterfaceName)
			closeErr := wg.Close()
			if deviceErr != nil || closeErr != nil {
				links.Close()
				if deviceErr != nil {
					return errors.Join(fmt.Errorf("read existing maintenance listen port: %w", deviceErr), closeErr)
				}
				return fmt.Errorf("close Linux WireGuard control after reading maintenance listen port: %w", closeErr)
			}
			desired.Config.Interface.ListenPort = int(device.ListenPort)
		}
	} else {
		var notFound netlink.LinkNotFoundError
		if !errors.As(lookupErr, &notFound) {
			links.Close()
			return fmt.Errorf("inspect maintenance interface: %w", lookupErr)
		}
	}
	if desired.Config.Interface.ListenPort == 0 {
		port, err := reservePersistentLinuxPort()
		if err != nil {
			links.Close()
			return err
		}
		desired.Config.Interface.ListenPort = port
	}
	if err := validateLinuxDesired(desired); err != nil {
		links.Close()
		return err
	}
	if lookupErr == nil && existing.Attrs().Flags&net.FlagUp == 0 {
		if _, _, err := planLinuxNetwork(links, existing, desired); err != nil {
			links.Close()
			return err
		}
		if err := links.LinkDel(existing); err != nil {
			links.Close()
			return fmt.Errorf("remove stopped maintenance interface before restart: %w", err)
		}
		lookupErr = netlink.LinkNotFoundError{}
	}
	if lookupErr == nil {
		if err := rejectStalePersistentLinuxNetworkState(links, existing, desired); err != nil {
			links.Close()
			return err
		}
		wg, err := wgctrl.New()
		if err != nil {
			links.Close()
			return fmt.Errorf("open Linux WireGuard control for maintenance reconciliation: %w", err)
		}
		session := &linuxSession{
			links: links,
			wg:    wg,
			link:  existing,
			desired: Desired{
				InterfaceName:  desired.InterfaceName,
				OwnershipToken: desired.OwnershipToken,
			},
		}
		if _, _, err := planLinuxNetwork(links, existing, desired); err != nil {
			_ = wg.Close()
			links.Close()
			return err
		}
		wasUp := existing.Attrs().Flags&net.FlagUp != 0
		if err := session.reconcileLocked(ctx, desired); err != nil {
			_ = wg.Close()
			links.Close()
			return fmt.Errorf("reconcile running maintenance interface: %w", err)
		}
		if !wasUp {
			if err := links.LinkSetUp(existing); err != nil {
				_ = wg.Close()
				links.Close()
				return fmt.Errorf("bring reconciled maintenance interface up: %w", err)
			}
		}
		if err := wg.Close(); err != nil {
			links.Close()
			return fmt.Errorf("close Linux WireGuard control after maintenance reconciliation: %w", err)
		}
		links.Close()
		return nil
	}

	session, err := startLinux(ctx, desired, links, func() (linuxWG, error) { return wgctrl.New() })
	if err != nil {
		links.Close()
		return err
	}
	if err := session.detachPersistent(ctx); err != nil {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return errors.Join(err, session.Close(cleanupCtx))
	}
	return nil
}

func reservePersistentLinuxPort() (int, error) {
	listener, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		return 0, fmt.Errorf("reserve maintenance UDP port: %w", err)
	}
	port := listener.LocalAddr().(*net.UDPAddr).Port
	if err := listener.Close(); err != nil {
		return 0, fmt.Errorf("release temporary maintenance UDP socket: %w", err)
	}
	return port, nil
}

// StopPersistentKernelTunnel removes only the kernel interface matching the
// maintenance config's public key and ownership alias.
func StopPersistentKernelTunnel(ctx context.Context, interfaceName string, privateKey [32]byte, ownershipToken string) error {
	if err := validatePersistentLinuxIdentity(interfaceName, privateKey, ownershipToken); err != nil {
		return err
	}
	unlock, err := lockPersistentLinuxInterface(ctx, interfaceName)
	if err != nil {
		return err
	}
	defer unlock()
	links, err := openPersistentLinuxLinks()
	if err != nil {
		return err
	}
	defer links.Close()
	link, err := links.LinkByName(interfaceName)
	if err != nil {
		var notFound netlink.LinkNotFoundError
		if errors.As(err, &notFound) {
			return nil
		}
		return fmt.Errorf("inspect maintenance interface: %w", err)
	}
	if err := verifyPersistentLinuxLink(ctx, link, privateKey, ownershipToken); err != nil {
		if ownershipErr := verifyPersistentLinuxLinkByAlias(ctx, link); ownershipErr != nil {
			return err
		}
	}
	if err := links.LinkDel(link); err != nil {
		return fmt.Errorf("remove maintenance interface %s: %w", interfaceName, err)
	}
	return nil
}

func verifyPersistentLinuxLinkByAlias(ctx context.Context, link netlink.Link) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if link.Type() != "wireguard" || link.Attrs().Alias == "" {
		return errors.New("the maintenance interface has no verifiable ownership alias")
	}
	wg, err := wgctrl.New()
	if err != nil {
		return fmt.Errorf("open Linux WireGuard control: %w", err)
	}
	defer wg.Close()
	device, err := wg.Device(link.Attrs().Name)
	if err != nil {
		return fmt.Errorf("inspect maintenance WireGuard device: %w", err)
	}
	hash := sha256.New()
	_, _ = hash.Write([]byte("peerimeter-maintenance-interface:"))
	_, _ = hash.Write(device.PublicKey[:])
	expectedAlias := "peerimeter:" + hex.EncodeToString(hash.Sum(nil))
	if link.Attrs().Alias != expectedAlias {
		return errors.New("the existing WireGuard interface is not owned by a maintenance config")
	}
	return nil
}

// InspectPersistentKernelTunnel reports whether the expected maintenance
// interface is active without requiring the host's wg or wg-quick commands.
func InspectPersistentKernelTunnel(ctx context.Context, interfaceName string, privateKey [32]byte, ownershipToken string) (bool, error) {
	if err := validatePersistentLinuxIdentity(interfaceName, privateKey, ownershipToken); err != nil {
		return false, err
	}
	unlock, err := lockPersistentLinuxInterface(ctx, interfaceName)
	if err != nil {
		return false, err
	}
	defer unlock()
	links, err := openPersistentLinuxLinks()
	if err != nil {
		return false, err
	}
	defer links.Close()
	link, err := links.LinkByName(interfaceName)
	if err != nil {
		var notFound netlink.LinkNotFoundError
		if errors.As(err, &notFound) {
			return false, nil
		}
		return false, fmt.Errorf("inspect maintenance interface: %w", err)
	}
	if err := verifyPersistentLinuxLink(ctx, link, privateKey, ownershipToken); err != nil {
		return false, err
	}
	return link.Attrs().Flags&net.FlagUp != 0, nil
}

func lockPersistentLinuxInterface(ctx context.Context, interfaceName string) (func(), error) {
	ownerUID := uint32(os.Geteuid())
	directory := "/run/peerimeter-agent-maintenance"
	if ownerUID != 0 {
		cacheDir, err := os.UserCacheDir()
		if err != nil {
			return nil, fmt.Errorf("resolve maintenance tunnel lock directory: %w", err)
		}
		directory = filepath.Join(cacheDir, "peerimeter-agent", "maintenance-locks")
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		return nil, fmt.Errorf("create maintenance tunnel lock directory: %w", err)
	}
	info, err := os.Lstat(directory)
	if err != nil {
		return nil, fmt.Errorf("inspect maintenance tunnel lock directory: %w", err)
	}
	stat, ok := info.Sys().(*unix.Stat_t)
	if !ok || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0022 != 0 || stat.Uid != ownerUID {
		return nil, errors.New("maintenance tunnel lock directory is not a trusted owner-only directory")
	}
	path := filepath.Join(directory, "maintenance-"+interfaceName+".lock")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, fmt.Errorf("open maintenance tunnel lock: %w", err)
	}
	for {
		err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EAGAIN) {
			_ = file.Close()
			return nil, fmt.Errorf("lock maintenance tunnel operations: %w", err)
		}
		timer := time.NewTimer(50 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			_ = file.Close()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
	return func() {
		_ = unix.Flock(int(file.Fd()), unix.LOCK_UN)
		_ = file.Close()
	}, nil
}

func validatePersistentLinuxIdentity(interfaceName string, privateKey [32]byte, ownershipToken string) error {
	if !validPersistentLinuxInterfaceName(interfaceName) {
		return errors.New("invalid persistent Linux interface name")
	}
	ownerBytes, err := hex.DecodeString(ownershipToken)
	if err != nil || len(ownerBytes) != 32 {
		return errors.New("invalid persistent Linux interface ownership token")
	}
	if privateKey == [32]byte{} {
		return errors.New("WireGuard private key is required")
	}
	return nil
}

func validPersistentLinuxInterfaceName(name string) bool {
	if len(name) == 0 || len(name) > 15 {
		return false
	}
	for _, char := range name {
		if !((char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') ||
			(char >= '0' && char <= '9') || char == '-' || char == '_') {
			return false
		}
	}
	return true
}

func openPersistentLinuxLinks() (*netlink.Handle, error) {
	links, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("open Linux networking control: %w", err)
	}
	if err := links.SetSocketTimeout(3 * time.Second); err != nil {
		links.Close()
		return nil, fmt.Errorf("set Linux networking control timeout: %w", err)
	}
	return links, nil
}

func adoptPersistentLinuxLink(link netlink.Link, desired Desired, links *netlink.Handle) error {
	if link.Type() != "wireguard" {
		return errors.New("the maintenance interface name is already used by a non-WireGuard interface")
	}
	if link.Attrs().Alias != "" && link.Attrs().Alias != "peerimeter:"+desired.OwnershipToken {
		return errors.New("the existing WireGuard interface is not owned by this maintenance config")
	}
	wg, err := wgctrl.New()
	if err != nil {
		return fmt.Errorf("open Linux WireGuard control: %w", err)
	}
	defer wg.Close()
	device, err := wg.Device(desired.InterfaceName)
	if err != nil {
		return fmt.Errorf("inspect existing maintenance WireGuard device: %w", err)
	}
	if device.PublicKey != wgtypes.Key(desired.PrivateKey).PublicKey() {
		return errors.New("the existing WireGuard interface uses a different maintenance key")
	}
	if link.Attrs().Alias == "" {
		if err := links.LinkSetAlias(link, "peerimeter:"+desired.OwnershipToken); err != nil {
			return fmt.Errorf("claim existing maintenance WireGuard interface: %w", err)
		}
	}
	return nil
}

func rejectStalePersistentLinuxNetworkState(links *netlink.Handle, link netlink.Link, desired Desired) error {
	wantedAddresses := map[string]bool{}
	for _, address := range linuxAddresses(desired) {
		wantedAddresses[linuxAddrKey(address)] = true
	}
	currentAddresses, err := links.AddrList(link, netlink.FAMILY_ALL)
	if err != nil {
		return fmt.Errorf("inspect existing maintenance interface addresses: %w", err)
	}
	for _, address := range currentAddresses {
		if !wantedAddresses[linuxAddrKey(address)] {
			return errors.New("the running maintenance interface has addresses outside the requested config; stop it before applying the replacement config")
		}
	}

	wantedRoutes := map[string]bool{}
	for _, route := range linuxRoutes(desired, link.Attrs().Index) {
		if route.Dst != nil {
			wantedRoutes[route.Dst.String()] = true
		}
	}
	filter := &netlink.Route{LinkIndex: link.Attrs().Index, Table: unix.RT_TABLE_MAIN}
	currentRoutes, err := links.RouteListFiltered(netlink.FAMILY_ALL, filter, netlink.RT_FILTER_OIF|netlink.RT_FILTER_TABLE)
	if err != nil {
		return fmt.Errorf("inspect existing maintenance interface routes: %w", err)
	}
	for _, route := range currentRoutes {
		if route.Protocol == unix.RTPROT_STATIC && route.Scope == netlink.SCOPE_LINK && route.Dst != nil && !wantedRoutes[route.Dst.String()] {
			return errors.New("the running maintenance interface has routes outside the requested config; stop it before applying the replacement config")
		}
	}
	return nil
}

func verifyPersistentLinuxLink(ctx context.Context, link netlink.Link, privateKey [32]byte, ownershipToken string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if link.Type() != "wireguard" {
		return errors.New("the maintenance interface name is used by a non-WireGuard interface")
	}
	if link.Attrs().Alias != "" && link.Attrs().Alias != "peerimeter:"+ownershipToken {
		return errors.New("the existing WireGuard interface is not owned by this maintenance config")
	}
	wg, err := wgctrl.New()
	if err != nil {
		return fmt.Errorf("open Linux WireGuard control: %w", err)
	}
	defer wg.Close()
	device, err := wg.Device(link.Attrs().Name)
	if err != nil {
		return fmt.Errorf("inspect maintenance WireGuard device: %w", err)
	}
	if device.PublicKey != wgtypes.Key(privateKey).PublicKey() {
		return errors.New("the existing WireGuard interface uses a different maintenance key")
	}
	return nil
}
