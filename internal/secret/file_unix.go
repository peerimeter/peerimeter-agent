//go:build linux || darwin

package secret

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"sync/atomic"

	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
	"golang.org/x/sys/unix"
)

var trustedSudoUID atomic.Int64

// TrustSudoUser allows a root command to read protected files owned by its
// invoking sudo user while preserving private mode and ACL checks.
func TrustSudoUser() {
	if os.Geteuid() != 0 {
		return
	}
	uid, err := strconv.ParseUint(os.Getenv("SUDO_UID"), 10, 32)
	if err == nil && uid > 0 {
		trustedSudoUID.Store(int64(uid) + 1)
	}
}

func openProtected(path string) (*os.File, error) {
	// O_NONBLOCK avoids hanging on a FIFO before its type can be checked.
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, diagnostic.WithResource(errors.New("the private key is missing, inaccessible, or a symbolic link; restore the key or check its file permissions (use --debug for the path)"), path, err.Error())
	}
	f := os.NewFile(uintptr(fd), "private-key")
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		f.Close()
		return nil, diagnostic.WithResource(errors.New("inspect private key: metadata unavailable"), path, err.Error())
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 {
		f.Close()
		return nil, diagnostic.WithResource(errors.New("private key: require a regular file without hard links (re-run with --debug to see the path)"), path, fmt.Sprintf("nlink=%d", st.Nlink))
	}
	ownerOK := st.Uid == uint32(os.Geteuid()) || os.Geteuid() == 0 && trustedSudoUID.Load() > 0 && st.Uid == uint32(trustedSudoUID.Load()-1)
	if !ownerOK || st.Mode&0077 != 0 {
		f.Close()
		return nil, diagnostic.WithResource(
			errors.New("private key: require current-user ownership and no group or other permissions (chmod 600; re-run with --debug to see the path)"),
			path,
			fmt.Sprintf("owner_uid=%d expected_uid=%d mode=%04o", st.Uid, os.Geteuid(), st.Mode&0777),
		)
	}
	if err := checkExtendedPermissions(fd); err != nil {
		f.Close()
		return nil, diagnostic.WithResource(err, path, "")
	}
	return f, nil
}

func createProtected(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, errors.New("create private key: destination exists or is unavailable")
	}
	f := os.NewFile(uintptr(fd), "private-key")
	// A newly created macOS file may inherit an ACL independent of mode 0600.
	// Reject it before writing any key material.
	if err := checkExtendedPermissions(fd); err != nil {
		f.Close()
		_ = os.Remove(path)
		return nil, err
	}
	return f, nil
}

func verifyProtectedFile(f *os.File) error {
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return errors.New("inspect protected file: metadata unavailable")
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) || st.Mode&0077 != 0 {
		return errors.New("protected file must be a private regular file owned by the current user")
	}
	return checkExtendedPermissions(int(f.Fd()))
}
