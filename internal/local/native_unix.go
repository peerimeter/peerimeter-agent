//go:build linux || darwin

package local

import (
	"context"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

func trustedDirectoryOwner(uid uint32) bool {
	if uid == uint32(os.Geteuid()) {
		return true
	}
	if os.Geteuid() != 0 {
		return false
	}
	requested, err := strconv.ParseUint(os.Getenv("SUDO_UID"), 10, 32)
	return err == nil && requested > 0 && uint32(requested) == uid
}

func prepareDirectory(dir string) error {
	return prepareDirectoryWithSudoOwner(dir, false)
}

func prepareStateDirectory(dir string) error {
	return prepareDirectoryWithSudoOwner(dir, true)
}

func prepareDirectoryWithSudoOwner(dir string, allowSudoOwner bool) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("cannot create protected agent state directory %s: %w", dir, err)
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("state directory %s must be owner-controlled (chmod 700 or 711), without group/other read or write access, and not a symbolic link", dir)
	}
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("cannot open protected agent state directory %s: %w", dir, err)
	}
	defer unix.Close(fd)
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || uint32(stat.Mode)&uint32(unix.S_IFMT) != uint32(unix.S_IFDIR) || (stat.Uid != uint32(os.Geteuid()) && !(allowSudoOwner && trustedDirectoryOwner(stat.Uid))) {
		return fmt.Errorf("state directory %s must belong to the current effective user", dir)
	}
	// Existing XDG directories are often created as 0755. Once ownership and
	// the non-symlink path are verified, remove group/other access instead of
	// making the user repair the directory by hand.
	mode := uint32(stat.Mode)
	if mode&0066 != 0 {
		if !allowSudoOwner {
			return fmt.Errorf("state directory %s must be owner-controlled (chmod 700 or 711), without group/other read or write access, and not a symbolic link", dir)
		}
		if err := unix.Fchmod(fd, uint32(stat.Mode&^0066)); err != nil {
			return fmt.Errorf("cannot protect state directory %s: %w", dir, err)
		}
	}
	return nil
}

func prepareServiceDirectory(dir string) error { return prepareDirectory(dir) }
func openStateLock(dir string, existing, allowSudoOwner bool) (*os.File, error) {
	// Lock the durable directory inode itself: alternate runtime directories must
	// not permit competing managers, and no disposable lock file becomes identity.
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("cannot open protected state directory lock %s: %w", dir, err)
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || (st.Uid != uint32(os.Geteuid()) && !(allowSudoOwner && trustedDirectoryOwner(st.Uid))) || st.Mode&0066 != 0 {
		unix.Close(fd)
		return nil, fmt.Errorf("state lock directory %s requires an owned directory without group/other read or write permissions", dir)
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		unix.Close(fd)
		if err == unix.EWOULDBLOCK || err == unix.EAGAIN {
			return nil, fmt.Errorf("%w: another agent already owns this state directory", ErrBusy)
		}
		return nil, fmt.Errorf("cannot lock protected state directory %s: %w", dir, err)
	}
	return os.NewFile(uintptr(fd), "agent-state-directory-lock"), nil
}
func resolveOperator(operator string) (int, error) {
	if operator == "" {
		return os.Geteuid(), nil
	}
	if len(operator) > 256 || strings.TrimSpace(operator) != operator || strings.ContainsAny(operator, "\x00\r\n") {
		return 0, errors.New("invalid local operator identity")
	}
	var account *user.User
	var err error
	if uid, parseErr := strconv.ParseUint(operator, 10, 32); parseErr == nil {
		account, err = user.LookupId(strconv.FormatUint(uid, 10))
	} else {
		account, err = user.Lookup(operator)
	}
	if err != nil {
		return 0, errors.New("local operator account does not exist")
	}
	uid, err := strconv.ParseUint(account.Uid, 10, 32)
	if err != nil || uint64(int(uid)) != uid || uid == 1<<32-1 {
		return 0, errors.New("invalid local operator UID")
	}
	if os.Geteuid() != 0 && int(uid) != os.Geteuid() {
		return 0, errors.New("delegating local control to another user requires root privileges")
	}
	return int(uid), nil
}
func listen(dir string, operator string, beforeListen ...func() error) (net.Listener, error) {
	return listenWithHooks(dir, operator, callListenHooks(beforeListen), nil)
}
func listenWithHooks(dir, operator string, beforeListen, onClose func() error) (result net.Listener, resultError error) {
	uid, err := resolveOperator(operator)
	if err != nil {
		return nil, err
	}
	if err := prepareDirectory(dir); err != nil {
		return nil, err
	}
	runtimeLock, err := openStateLock(dir, false, false)
	if err != nil {
		return nil, errors.New("another agent owns this runtime directory")
	}
	retained := false
	defer func() {
		if !retained {
			if onClose != nil {
				resultError = errors.Join(resultError, onClose())
			}
			runtimeLock.Close()
		}
	}()
	if beforeListen != nil {
		if err := beforeListen(); err != nil {
			return nil, err
		}
	}
	// Hide the path while creating the socket, including on a restart of a
	// delegated 0711 directory. An unusually permissive process umask must not
	// expose a briefly writable socket to an unauthorized account.
	if err := os.Chmod(dir, 0700); err != nil {
		return nil, fmt.Errorf("cannot protect state directory %s during local socket creation: %w", dir, err)
	}
	path := controlResourcePath(dir)
	st, err := os.Lstat(path)
	if err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("control socket path is occupied by another resource")
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("cannot create local control socket at %s (check permissions/path length): %w", path, err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		listener.Close()
		return nil, err
	}
	if uid != os.Geteuid() {
		if err := os.Chown(path, uid, -1); err != nil {
			listener.Close()
			return nil, errors.New("cannot delegate local control socket ownership")
		}
	}
	if operator != "" && os.Geteuid() == 0 {
		// Execute-only access permits reaching this socket without listing state
		// or reading root-owned 0600 configuration, lock and private-key files.
		if err := os.Chmod(dir, 0711); err != nil {
			listener.Close()
			return nil, errors.New("cannot enable operator traversal of state directory")
		}
	}
	retained = true
	return &authenticatedListener{Listener: listener, operator: uint32(uid), owner: uint32(os.Geteuid()), credentials: peerUID, runtimeLock: runtimeLock, onClose: onClose}, nil
}
func dial(ctx context.Context, dir string) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", controlResourcePath(dir))
	if errors.Is(err, unix.EINVAL) {
		// The kernel rejects an overlong socket path before checking its parent.
		if _, statErr := os.Stat(dir); errors.Is(statErr, os.ErrNotExist) {
			return nil, statErr
		}
	}
	return conn, err
}

func controlResourcePath(dir string) string { return filepath.Join(dir, "control.sock") }

// Socket ownership is an access convenience, not the authorization boundary:
// even if its owner broadens chmod permissions, only the configured delegate,
// the service identity and root may use the HTTP control protocol.
type authenticatedListener struct {
	net.Listener
	operator, owner   uint32
	credentials       func(net.Conn) (uint32, error)
	runtimeLock       *os.File
	closeOnce         sync.Once
	releaseOnce       sync.Once
	ownershipMu       sync.Mutex
	ownershipRetained bool
	closeError        error
	releaseError      error
	onClose           func() error
}

func (l *authenticatedListener) Accept() (net.Conn, error) {
	for {
		connection, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		uid, err := l.credentials(connection)
		if err != nil || (uid != 0 && uid != l.owner && uid != l.operator) {
			connection.Close()
			continue
		}
		return connection, nil
	}
}

func (l *authenticatedListener) Close() error {
	l.closeOnce.Do(func() { l.closeError = l.Listener.Close() })
	l.ownershipMu.Lock()
	retain := l.ownershipRetained
	l.ownershipMu.Unlock()
	if !retain {
		_ = l.releaseOwnership()
	}
	l.ownershipMu.Lock()
	releaseErr := l.releaseError
	l.ownershipMu.Unlock()
	return errors.Join(l.closeError, releaseErr)
}

func (l *authenticatedListener) retainOwnership() {
	l.ownershipMu.Lock()
	l.ownershipRetained = true
	l.ownershipMu.Unlock()
}

func (l *authenticatedListener) releaseOwnership() error {
	l.releaseOnce.Do(func() {
		var releaseErr error
		if l.onClose != nil {
			releaseErr = errors.Join(releaseErr, l.onClose())
		}
		if l.runtimeLock != nil {
			releaseErr = errors.Join(releaseErr, l.runtimeLock.Close())
		}
		l.ownershipMu.Lock()
		l.releaseError = releaseErr
		l.ownershipMu.Unlock()
	})
	l.ownershipMu.Lock()
	defer l.ownershipMu.Unlock()
	return l.releaseError
}
