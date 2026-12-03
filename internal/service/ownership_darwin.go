//go:build darwin

package service

import (
	"errors"
	"os"
	"syscall"
)

func nativeRequireRootOwned(path string) error {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("service resource is unavailable or linked")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 {
		return errors.New("service resources must be owned by root")
	}
	return nil
}
