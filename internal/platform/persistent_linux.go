//go:build linux

package platform

import (
	"context"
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
	if err := validateLinuxDesired(desired); err != nil {
		return err
	}
	unlock, err := lockPersistentLinuxInterface(desired.InterfaceName)
	if err != nil {
		return err
	}
	defer unlock()
	links, err := openPersistentLinuxLinks()
	if err != nil {
		return err
	}
	existing, err := links.LinkByName(desired.InterfaceName)
	if err == nil {
		if err := adoptPersistentLinuxLink(existing, desired, links); err != nil {
			links.Close()
			return err
		}
		if existing.Attrs().Flags&net.FlagUp != 0 {
			links.Close()
			return nil
		}
		if err := links.LinkDel(existing); err != nil {
			links.Close()
			return fmt.Errorf("remove stopped maintenance interface before restart: %w", err)
		}
	} else {
		var notFound netlink.LinkNotFoundError
		if !errors.As(err, &notFound) {
			links.Close()
			return fmt.Errorf("inspect maintenance interface: %w", err)
		}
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

// StopPersistentKernelTunnel removes only the kernel interface matching the
// maintenance config's public key and ownership alias.
func StopPersistentKernelTunnel(ctx context.Context, interfaceName string, privateKey [32]byte, ownershipToken string) error {
	if err := validatePersistentLinuxIdentity(interfaceName, privateKey, ownershipToken); err != nil {
		return err
	}
	unlock, err := lockPersistentLinuxInterface(interfaceName)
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
		return err
	}
	if err := links.LinkDel(link); err != nil {
		return fmt.Errorf("remove maintenance interface %s: %w", interfaceName, err)
	}
	return nil
}

// InspectPersistentKernelTunnel reports whether the expected maintenance
// interface is active without requiring the host's wg or wg-quick commands.
func InspectPersistentKernelTunnel(ctx context.Context, interfaceName string, privateKey [32]byte, ownershipToken string) (bool, error) {
	if err := validatePersistentLinuxIdentity(interfaceName, privateKey, ownershipToken); err != nil {
		return false, err
	}
	unlock, err := lockPersistentLinuxInterface(interfaceName)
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

func lockPersistentLinuxInterface(interfaceName string) (func(), error) {
	directory := "/run/lock/peerimeter-agent"
	if err := os.MkdirAll(directory, 0755); err != nil {
		return nil, fmt.Errorf("create maintenance tunnel lock directory: %w", err)
	}
	path := filepath.Join(directory, "maintenance-"+interfaceName+".lock")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("open maintenance tunnel lock: %w", err)
	}
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("lock maintenance tunnel operations: %w", err)
	}
	return func() {
		_ = unix.Flock(int(file.Fd()), unix.LOCK_UN)
		_ = file.Close()
	}, nil
}

func validatePersistentLinuxIdentity(interfaceName string, privateKey [32]byte, ownershipToken string) error {
	if len(interfaceName) > 15 || !config.ValidIdentifier(interfaceName) {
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
