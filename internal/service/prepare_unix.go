//go:build !windows

package service

import "github.com/peerimeter/peerimeter-agent/internal/local"

// PrepareDirectory creates or validates a service directory using platform
// ownership rules.
func PrepareDirectory(dir string) error {
	return local.PrepareDirectory(dir)
}

// SecureDirectoryFiles ensures joined network files match the service's
// machine-owned ACL requirements before the service starts.
func SecureDirectoryFiles(Config) error {
	return nil
}
