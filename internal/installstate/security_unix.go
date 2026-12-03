//go:build linux || darwin

package installstate

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
	"golang.org/x/sys/unix"
)

var runTrustedUID atomic.Int64
var privatePrimaryGroupOnce sync.Once
var currentHasPrivatePrimaryGroup bool

// TrustSudoUserForRun allows only a root run process to use resources owned by
// the invoking sudo user. Other commands never enable this exception.
func TrustSudoUserForRun() {
	if os.Geteuid() != 0 {
		return
	}
	uid, err := strconv.ParseUint(os.Getenv("SUDO_UID"), 10, 32)
	if err == nil && uid > 0 {
		runTrustedUID.Store(int64(uid) + 1)
	}
}

func trustedRunOwner(uid uint32) bool {
	allowed := runTrustedUID.Load()
	return allowed > 0 && uint32(allowed-1) == uid
}

func shouldRejectGroupWritableParent(uid, ownerUID uint32) bool {
	if uid == 0 {
		// A trusted invoking user does not make a shared group safe. Root must
		// not accept a group-writable ancestor without independently verifying
		// that the group is private.
		return true
	}
	return ownerUID != uid
}

func preserveRunOwner(file *os.File, existing os.FileInfo) error {
	if existing == nil || os.Geteuid() != 0 {
		return nil
	}
	st, ok := existing.Sys().(*syscall.Stat_t)
	if !ok || !trustedRunOwner(st.Uid) {
		return nil
	}
	if err := file.Chown(int(st.Uid), int(st.Gid)); err != nil {
		return err
	}
	return file.Chmod(0600)
}

func isReparse(os.FileInfo) bool { return false }
func trustedSystemAlias(path string, info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return runtime.GOOS == "darwin" && ok && st.Uid == 0 && (path == "/etc" || path == "/var" || path == "/tmp")
}
func checkTrust(path string, info os.FileInfo, directory bool) error {
	return checkTrustWithPolicy(path, info, directory, false)
}

func hasPrivatePrimaryGroup(uid, gid uint32) bool {
	privatePrimaryGroupOnce.Do(func() {
		current, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
		if err != nil {
			return
		}
		group, err := user.LookupGroupId(strconv.FormatUint(uint64(gid), 10))
		if err != nil || group.Name != current.Username {
			return
		}
		groupData, err := os.ReadFile("/etc/group")
		if err != nil {
			return
		}
		groupFound := false
		for _, line := range strings.Split(string(groupData), "\n") {
			fields := strings.Split(line, ":")
			if len(fields) != 4 || fields[2] != strconv.FormatUint(uint64(gid), 10) {
				continue
			}
			if groupFound || fields[0] != current.Username {
				return
			}
			groupFound = true
			for _, member := range strings.Split(fields[3], ",") {
				if member != "" && member != current.Username {
					return
				}
			}
		}
		passwdData, err := os.ReadFile("/etc/passwd")
		if err != nil || !groupFound {
			return
		}
		primaryUsers := 0
		for _, line := range strings.Split(string(passwdData), "\n") {
			fields := strings.Split(line, ":")
			if len(fields) < 4 || fields[3] != strconv.FormatUint(uint64(gid), 10) {
				continue
			}
			primaryUsers++
			if fields[0] != current.Username {
				return
			}
		}
		currentHasPrivatePrimaryGroup = primaryUsers == 1
	})
	return currentHasPrivatePrimaryGroup
}

func checkAncestorDirectoryTrust(path string, info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return diagnostic.WithResource(
			errors.New("cannot verify installation resource parent ownership (stat metadata unavailable)"),
			path,
			"",
		)
	}
	uid := uint32(os.Geteuid())
	androidSystemDir := os.Getenv("ANDROID_ROOT") != "" && st.Uid == 1000 && st.Gid == 1000 && (path == "/data" || path == "/data/data" || path == "/data/user" || path == "/data/user_de")
	if st.Uid != uid && st.Uid != 0 && !androidSystemDir && !(uid == 0 && trustedRunOwner(st.Uid)) {
		return diagnostic.WithResource(
			errors.New("installation resource parent is owned by another user (must be owned by root or the current user; re-run with --debug to see the path)"),
			path,
			fmt.Sprintf("owner_uid=%d expected_uid=%d", st.Uid, uid),
		)
	}
	sticky := st.Uid == 0 && info.Mode()&os.ModeSticky != 0
	if info.Mode().Perm()&0002 != 0 && !sticky {
		return diagnostic.WithResource(
			errors.New("installation resource parent grants world-writable (other) access (remove o+w or set sticky bit; re-run with --debug to see the path)"),
			path,
			fmt.Sprintf("mode=%04o owner_uid=%d", info.Mode().Perm(), st.Uid),
		)
	}
	if info.Mode().Perm()&0020 != 0 && !sticky && !androidSystemDir && !trustedSystemLogAncestor(path, st) {
		// A user-owned parent such as a home/project directory may be
		// group-writable (including for the invoking sudo user during run).
		// The managed resource itself remains private and owned.
		if shouldRejectGroupWritableParent(uid, st.Uid) {
			return diagnostic.WithResource(
				errors.New("installation resource parent grants group write access (remove g+w with chmod g-w; re-run with --debug to see the path)"),
				path,
				fmt.Sprintf("mode=%04o owner_uid=%d owner_gid=%d", info.Mode().Perm(), st.Uid, st.Gid),
			)
		}
	}
	return checkAncestorACL(path)
}

func checkTrustWithPolicy(path string, info os.FileInfo, directory, allowInsecureDirectory bool) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return diagnostic.WithResource(
			errors.New("cannot verify installation resource ownership (stat metadata unavailable)"),
			path,
			"",
		)
	}
	uid := uint32(os.Geteuid())
	if st.Uid != uid && st.Uid != 0 && !(uid == 0 && trustedRunOwner(st.Uid)) {
		return diagnostic.WithResource(
			errors.New("installation resource is owned by another user (must be owned by root or the current user; re-run with --debug to see the path)"),
			path,
			fmt.Sprintf("owner_uid=%d expected_uid=%d", st.Uid, uid),
		)
	}
	if uid == 0 && st.Uid != 0 && !trustedRunOwner(st.Uid) {
		return diagnostic.WithResource(
			errors.New("privileged removal requires root-owned installation resources (re-run with --debug to see the path)"),
			path,
			fmt.Sprintf("owner_uid=%d", st.Uid),
		)
	}
	if !directory && st.Nlink != 1 {
		return diagnostic.WithResource(
			errors.New("installation file has multiple hard links (must have link count 1; re-run with --debug to see the path)"),
			path,
			fmt.Sprintf("nlink=%d", st.Nlink),
		)
	}
	sticky := directory && st.Uid == 0 && info.Mode()&os.ModeSticky != 0
	if info.Mode().Perm()&0022 != 0 && !sticky && !(directory && allowInsecureDirectory) {
		return diagnostic.WithResource(
			errors.New("installation resource grants group or other write access (remove g+w/o+w with chmod go-w; re-run with --debug to see the path)"),
			path,
			fmt.Sprintf("mode=%04o owner_uid=%d", info.Mode().Perm(), st.Uid),
		)
	}
	return checkExtendedTrust(path, false, directory)
}
func checkPrivate(path string, info os.FileInfo) error {
	if err := checkTrust(path, info, false); err != nil {
		return err
	}
	if info.Mode().Perm()&0077 != 0 {
		return diagnostic.WithResource(
			errors.New("installation inventory/profile must have private permissions (chmod 600; re-run with --debug to see the path)"),
			path,
			fmt.Sprintf("mode=%04o", info.Mode().Perm()),
		)
	}
	return checkExtendedTrust(path, true, false)
}
func protect(path string) error {
	if err := os.Chmod(path, 0600); err != nil {
		return err
	}
	return checkExtendedTrust(path, true, false)
}

func protectCreatedTemp(path string) error {
	return checkExtendedTrust(path, true, false)
}
func CreatePrivateTempDir(parent, prefix string) (string, error) {
	dir, err := os.MkdirTemp(parent, prefix)
	if err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0700); err != nil {
		_ = os.Remove(dir)
		return "", err
	}
	return dir, nil
}
func renamePrivateFile(source, target string) error { return os.Rename(source, target) }
func syncInventoryDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
func lockInventory(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "installation-lock")
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		f.Close()
		return nil, diagnostic.WithResource(errors.New("installation lock file is not a regular file"), path, "")
	}
	if err := checkPrivate(path, info); err != nil {
		f.Close()
		return nil, err
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		if err == unix.EWOULDBLOCK || err == unix.EAGAIN {
			return nil, fmt.Errorf("%w: another installation inventory operation is running", ErrLockBusy)
		}
		return nil, err
	}
	return f, nil
}
