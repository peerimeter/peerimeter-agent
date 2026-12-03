//go:build !windows

package secret

import "os"

func replaceProtectedFile(source, destination string) error {
	return os.Rename(source, destination)
}
