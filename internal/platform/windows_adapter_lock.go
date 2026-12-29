//go:build windows

package platform

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"unsafe"

	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
	"github.com/peerimeter/peerimeter-agent/internal/installstate"
	"golang.org/x/sys/windows"
)

type windowsAdapterLock struct {
	file       *os.File
	overlapped windows.Overlapped
}

func acquireWindowsAdapterLock(networkID string) (*windowsAdapterLock, bool, error) {
	directory, err := windowsAdapterLockDirectory()
	if err != nil {
		return nil, false, err
	}
	sum := sha256.Sum256([]byte(networkID))
	path := filepath.Join(directory, hex.EncodeToString(sum[:])+".lock")
	descriptor, err := windows.SecurityDescriptorFromString("O:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)")
	if err != nil {
		return nil, false, errors.New("cannot prepare Windows adapter lock permissions")
	}
	attributes := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: descriptor}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, false, errors.New("invalid Windows adapter lock path")
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, attributes, windows.OPEN_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, false, diagnostic.WithResource(errors.New("cannot open Windows adapter lock file"), path, "operation=open;reason="+err.Error())
	}
	file := os.NewFile(uintptr(handle), path)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil || info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 || info.NumberOfLinks != 1 {
		_ = file.Close()
		detail := "operation=inspect;reason=invalid_file_type_or_links"
		if err != nil {
			detail = "operation=inspect;reason=" + err.Error()
		}
		return nil, false, diagnostic.WithResource(errors.New("Windows adapter lock must be a regular file without links"), path, detail)
	}
	if err := installstate.CheckPrivateFile(path); err != nil {
		_ = file.Close()
		return nil, false, err
	}
	lock := &windowsAdapterLock{file: file}
	if err := windows.LockFileEx(handle, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &lock.overlapped); err != nil {
		_ = file.Close()
		if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return lock, true, nil
}

func windowsAdapterLockDirectory() (string, error) {
	programData := os.Getenv("ProgramData")
	if programData == "" {
		programData = `C:\ProgramData`
	}
	root := filepath.Join(programData, "Peerimeter")
	if err := createWindowsAdapterLockDirectory(root); err != nil {
		return "", err
	}
	directory := filepath.Join(root, "AdapterLocks")
	if err := createWindowsAdapterLockDirectory(directory); err != nil {
		return "", err
	}
	return directory, nil
}

func createWindowsAdapterLockDirectory(path string) error {
	descriptor, err := windows.SecurityDescriptorFromString("O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return errors.New("cannot prepare Windows adapter lock directory permissions")
	}
	attributes := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: descriptor}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return errors.New("invalid Windows adapter lock directory")
	}
	if err := windows.CreateDirectory(name, attributes); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return diagnostic.WithResource(errors.New("cannot create Windows adapter lock directory"), path, "operation=create;reason="+err.Error())
	}
	if err := installstate.CheckDirectory(path); err != nil {
		return err
	}
	return nil
}

func (lock *windowsAdapterLock) Close() error {
	if lock == nil || lock.file == nil {
		return nil
	}
	file := lock.file
	lock.file = nil
	unlockErr := windows.UnlockFileEx(windows.Handle(file.Fd()), 0, 1, 0, &lock.overlapped)
	return errors.Join(unlockErr, file.Close())
}
