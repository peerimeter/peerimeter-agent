// Package hostfile manages Peerimeter-owned records in the system hosts file.
package hostfile

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"sync"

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

// RemoveNetwork removes records owned by one network.
func RemoveNetwork(networkID string) error { return removeAt("", markerPrefix+networkID) }

// RemoveAll removes every Peerimeter-owned record, for complete uninstall.
func RemoveAll() error {
	return removeAllAt("")
}

// RemoveAllAt is exposed for tests and callers using an alternate hosts file.
func RemoveAllAt(path string) error { return removeAllAt(path) }

func removeAllAt(path string) error {
	mu.Lock()
	defer mu.Unlock()
	h, err := open(path)
	if err != nil {
		return err
	}
	comments := []string{}
	for _, line := range h.GetHostFileLines() {
		if strings.HasPrefix(line.Comment, markerPrefix) {
			comments = append(comments, line.Comment)
		}
	}
	h.RemoveByComments(comments)
	if len(comments) == 0 {
		return nil
	}
	return h.Save()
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
	h, err := open(path)
	if err != nil {
		return err
	}
	h.RemoveByComment(marker)
	for _, entry := range entries {
		address, err := netip.ParseAddr(entry.Address)
		if err != nil || !address.IsGlobalUnicast() {
			continue
		}
		peerLabel, networkLabel := hostLabel(entry.Name), hostLabel(networkName)
		host, ok := peerLabel+"."+networkLabel, true
		if len(peerLabel) == 0 || len(peerLabel) > 63 || len(networkLabel) == 0 || len(networkLabel) > 63 {
			ok = false
		}
		if !ok || len(host) > 253 {
			continue
		}
		if hasUnownedHost(h, host, marker) {
			continue
		}
		h.AddHostWithComment(address.String(), host, marker)
	}
	if err := h.Save(); err != nil {
		return fmt.Errorf("save system hosts file: %w", err)
	}
	return nil
}

func hasUnownedHost(hosts *txeh.Hosts, hostname, owner string) bool {
	for _, line := range hosts.GetHostFileLines() {
		if line.Comment == owner {
			continue
		}
		for _, existing := range line.Hostnames {
			if strings.EqualFold(existing, hostname) {
				return true
			}
		}
	}
	return false
}

func removeAt(path, marker string) error {
	if marker == markerPrefix {
		return errors.New("hosts ownership marker is invalid")
	}
	mu.Lock()
	defer mu.Unlock()
	h, err := open(path)
	if err != nil {
		return err
	}
	before := len(h.GetHostFileLines())
	h.RemoveByComment(marker)
	if before == len(h.GetHostFileLines()) {
		return nil
	}
	if err := h.Save(); err != nil {
		return fmt.Errorf("save system hosts file: %w", err)
	}
	return nil
}

func open(path string) (*txeh.Hosts, error) {
	if path == "" {
		return txeh.NewHostsDefault()
	}
	return txeh.NewHosts(&txeh.HostsConfig{ReadFilePath: path, WriteFilePath: path})
}

func hostLabel(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = invalidDNS.ReplaceAllString(value, "-")
	return trimHyphens.ReplaceAllString(value, "")
}
