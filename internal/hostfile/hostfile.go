// Package hostfile manages Peerimeter-owned records in the system hosts file.
package hostfile

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"

	"github.com/gofrs/flock"
	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
	"github.com/txn2/txeh"
)

const markerPrefix = "peerimeter:"

var (
	mu          sync.Mutex
	invalidDNS  = regexp.MustCompile(`[^a-z0-9-]+`)
	trimHyphens = regexp.MustCompile(`^-+|-+$`)
)

type Entry struct {
	Name    string
	Address string
}

// Sync replaces only the entries previously marked for this network.
func Sync(networkID, networkName string, entries []Entry) error {
	return syncAt("", networkID, networkName, entries)
}

// DefaultPath returns the system hosts path, or Nix-on-Droid's shared custom
// hosts file when the agent runs inside that app.
func DefaultPath() string {
	if runtime.GOOS == "windows" {
		root := os.Getenv("SystemRoot")
		if root == "" {
			root = `C:\Windows`
		}
		return filepath.Join(root, "System32", "drivers", "etc", "hosts")
	}
	if os.Getenv("TERMUX_APP__PACKAGE_NAME") == "com.termux.nix" {
		return "/etc/custom_hosts"
	}
	return "/etc/hosts"
}

// RemoveNetwork removes records owned by one network.
func RemoveNetwork(networkID string) error { return removeAt("", markerPrefix+networkID) }

// RemoveNetworkAt removes one network's records from an explicit hosts file.
func RemoveNetworkAt(path, networkID string) error {
	return removeAt(path, markerPrefix+networkID)
}

// RemoveAll removes every Peerimeter-owned record, for complete uninstall.
func RemoveAll() error {
	return removeAllAt("")
}

// RemoveAllAt is exposed for tests and callers using an alternate hosts file.
func RemoveAllAt(path string) error { return removeAllAt(path) }

func removeAllAt(path string) error {
	mu.Lock()
	defer mu.Unlock()
	path = resolvePath(path)
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return hostfileAccessError("inspect", path, false, err)
	}
	unlock, err := lock(path)
	if err != nil {
		return hostfileAccessError("lock", path, false, err)
	}
	defer unlock()
	h, err := open(path)
	if err != nil {
		return hostfileAccessError("open", path, false, err)
	}
	before := h.RenderHostsFile()
	comments := []string{}
	for _, line := range h.GetHostFileLines() {
		if strings.HasPrefix(line.Comment, markerPrefix) {
			comments = append(comments, line.Comment)
		}
	}
	h.RemoveByComments(comments)
	if len(comments) == 0 || h.RenderHostsFile() == before {
		return nil
	}
	if err := save(path, h.RenderHostsFile()); err != nil {
		return hostfileAccessError("save", path, false, err)
	}
	return nil
}

// SyncAt is exposed for tests and callers using an alternate hosts file.
func SyncAt(path, networkID, networkName string, entries []Entry) error {
	return syncAt(path, networkID, networkName, entries)
}

func syncAt(path, networkID, networkName string, entries []Entry) error {
	if networkID == "" {
		return errors.New("network ID is required for hosts ownership")
	}
	marker := markerPrefix + networkID
	mu.Lock()
	defer mu.Unlock()
	path = resolvePath(path)
	unlock, err := lock(path)
	if err != nil {
		return hostfileAccessError("lock", path, true, err)
	}
	defer unlock()
	h, err := open(path)
	if err != nil {
		return hostfileAccessError("open", path, true, err)
	}
	before := h.RenderHostsFile()
	h.RemoveByComment(marker)
	seen := make(map[string]string, len(entries))
	for _, entry := range entries {
		address, err := netip.ParseAddr(entry.Address)
		if err != nil || (!address.IsGlobalUnicast() && !address.IsLoopback()) {
			continue
		}
		peerLabel, networkLabel := hostLabel(entry.Name, entry.Name, "peer"), hostLabel(networkName, networkID, "network")
		host, ok := peerLabel+"."+networkLabel, true
		if len(peerLabel) == 0 || len(peerLabel) > 63 || len(networkLabel) == 0 || len(networkLabel) > 63 {
			ok = false
		}
		if !ok || len(host) > 253 {
			continue
		}
		if existing, exists := seen[host]; exists {
			if existing != address.String() {
				return diagnostic.WithResource(fmt.Errorf("peer names collide at hosts entry %q; rename one of the peers or pass --manage-hosts=false", host), path, "hostname="+host)
			}
			continue
		}
		if owner, exists := hostnameOwner(h, host); exists {
			if strings.HasPrefix(owner, markerPrefix) && owner != marker {
				return diagnostic.WithResource(fmt.Errorf("hosts entry %q is already owned by another Peerimeter network (%s); stop or leave that network to clear stale entries, or pass --manage-hosts=false", host, strings.TrimPrefix(owner, markerPrefix)), path, "conflicting_owner="+owner)
			}
			continue
		}
		seen[host] = address.String()
		h.AddHostWithComment(address.String(), host, marker)
	}
	if h.RenderHostsFile() == before {
		return nil
	}
	if err := save(path, h.RenderHostsFile()); err != nil {
		return hostfileAccessError("save", path, true, err)
	}
	return nil
}

func hostnameOwner(hosts *txeh.Hosts, hostname string) (string, bool) {
	for _, line := range hosts.GetHostFileLines() {
		for _, existing := range line.Hostnames {
			if strings.EqualFold(existing, hostname) {
				return line.Comment, true
			}
		}
	}
	return "", false
}

func removeAt(path, marker string) error {
	if marker == markerPrefix {
		return errors.New("hosts ownership marker is invalid")
	}
	mu.Lock()
	defer mu.Unlock()
	path = resolvePath(path)
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return hostfileAccessError("inspect", path, false, err)
	}
	unlock, err := lock(path)
	if err != nil {
		return hostfileAccessError("lock", path, false, err)
	}
	defer unlock()
	h, err := open(path)
	if err != nil {
		return hostfileAccessError("open", path, false, err)
	}
	before := len(h.GetHostFileLines())
	h.RemoveByComment(marker)
	if before == len(h.GetHostFileLines()) {
		return nil
	}
	if err := save(path, h.RenderHostsFile()); err != nil {
		return hostfileAccessError("save", path, false, err)
	}
	return nil
}

func hostfileAccessError(action, path string, allowManageHosts bool, err error) error {
	suffix := "; run with elevated privileges or pass --hosts-file"
	if allowManageHosts {
		suffix = "; run with elevated privileges, pass --hosts-file, or pass --manage-hosts=false"
	}
	if errors.Is(err, os.ErrPermission) {
		return diagnostic.WithResource(fmt.Errorf("permission denied while trying to %s system hosts file%s", action, suffix), path, err.Error())
	}
	if allowManageHosts {
		return diagnostic.WithResource(fmt.Errorf("cannot %s system hosts file; check file access or pass --manage-hosts=false", action), path, err.Error())
	}
	return diagnostic.WithResource(fmt.Errorf("cannot %s system hosts file; check file access or pass --hosts-file", action), path, err.Error())
}

func open(path string) (*txeh.Hosts, error) {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err == nil {
		if chmodErr := file.Chmod(0o644); chmodErr != nil {
			_ = file.Close()
			return nil, chmodErr
		}
		if closeErr := file.Close(); closeErr != nil {
			return nil, closeErr
		}
	} else if !os.IsExist(err) {
		return nil, err
	}
	return txeh.NewHosts(&txeh.HostsConfig{ReadFilePath: path, WriteFilePath: path})
}

func resolvePath(path string) string {
	if path != "" {
		return path
	}
	return DefaultPath()
}

func lock(path string) (func(), error) {
	fileLock := flock.New(path+".peerimeter.lock", flock.SetPermissions(0600))
	if err := fileLock.Lock(); err != nil {
		_ = fileLock.Close()
		return nil, fmt.Errorf("lock system hosts file: %w", err)
	}
	return func() {
		_ = fileLock.Unlock()
		_ = fileLock.Close()
	}, nil
}

func save(path, content string) error {
	old, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	linkInfo, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if linkInfo.Mode()&os.ModeSymlink != 0 {
		return writeInPlace(path, []byte(content), old)
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".peerimeter-hosts-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(info.Mode().Perm()); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := copyOwner(temporary, info); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.WriteString(content); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return writeInPlace(path, []byte(content), old)
	}
	return nil
}

func writeInPlace(path string, content, previous []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(content)
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return errors.Join(err, os.WriteFile(path, previous, 0))
	}
	return nil
}

func hostLabel(value, hashSource, fallback string) string {
	normalized := strings.ToLower(strings.TrimSpace(value))
	label := trimHyphens.ReplaceAllString(invalidDNS.ReplaceAllString(normalized, "-"), "")
	if label == "" {
		label = fallback + "-" + shortHash(hashSource)
	}
	if len(label) <= 63 {
		return label
	}
	suffix := "-" + shortHash(hashSource)
	label = strings.TrimRight(label[:63-len(suffix)], "-")
	return label + suffix
}

func shortHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:4])
}
