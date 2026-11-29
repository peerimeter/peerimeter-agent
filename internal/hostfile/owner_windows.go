//go:build windows

package hostfile

import (
	"io/fs"
	"os"
)

func copyOwner(*os.File, fs.FileInfo) error { return nil }
