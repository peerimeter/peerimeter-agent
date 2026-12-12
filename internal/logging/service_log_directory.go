//go:build !windows

package logging

import "os"

func prepareServiceLogDirectory(string) error { return nil }

func secureServiceLogDirectory(path string) error { return os.Chmod(path, 0700) }
