//go:build !windows

package cli

import (
	"golang.org/x/sys/unix"
	"os"
)

func readReadyJoinFile(file *os.File) (bool, error) {
	info, err := file.Stat()
	if err != nil {
		return false, err
	}
	if info.Mode().IsRegular() {
		offset, err := file.Seek(0, 1)
		return err == nil && info.Size() > offset, nil
	}
	fds := []unix.PollFd{{Fd: int32(file.Fd()), Events: unix.POLLIN}}
	_, err = unix.Poll(fds, 0)
	if err != nil {
		return false, nil
	}
	return fds[0].Revents&(unix.POLLIN|unix.POLLHUP) != 0, nil
}
