//go:build !windows

package revocation

import "os"

func replacePrivateKey(source, destination string) error {
	return os.Rename(source, destination)
}
