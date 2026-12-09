//go:build !windows

package helperprocess

import "os"

func openResultFile(path string) (*os.File, error) {
	return os.Open(path)
}
