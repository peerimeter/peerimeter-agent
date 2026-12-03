//go:build !windows

package cli

import "os"

func openServiceLog(path string) (*os.File, error) { return os.Open(path) }
