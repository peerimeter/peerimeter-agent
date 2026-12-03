//go:build !windows

package logging

import "os"

func secureServiceLogDirectory(path string) error { return os.Chmod(path, 0700) }
