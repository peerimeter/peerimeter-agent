//go:build windows

package cli

import (
	"os"
	"syscall"
	"unsafe"
)

var peekNamedPipe = syscall.NewLazyDLL("kernel32.dll").NewProc("PeekNamedPipe")

func readReadyJoinFile(file *os.File) (bool, error) {
	info, err := file.Stat()
	if err != nil {
		return false, err
	}
	if info.Mode().IsRegular() {
		offset, err := file.Seek(0, 1)
		return err == nil && info.Size() > offset, nil
	}
	var available uint32
	result, _, _ := peekNamedPipe.Call(file.Fd(), 0, 0, 0, uintptr(unsafe.Pointer(&available)), 0)
	return result != 0 && available > 0, nil
}
