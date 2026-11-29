package installstate

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"

	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
	"golang.org/x/sys/unix"
)

// Linux's POSIX ACL mask is reflected in group mode bits checked by checkTrust.
func checkExtendedTrust(string, bool, bool) error { return nil }

func checkAncestorACL(path string) error {
	for _, name := range []string{"system.posix_acl_access", "system.posix_acl_default"} {
		size, err := unix.Getxattr(path, name, nil)
		if errors.Is(err, unix.ENODATA) || errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP) {
			continue
		}
		if err != nil {
			return diagnostic.WithResource(
				fmt.Errorf("cannot inspect installation ancestor POSIX ACL (%s): %w", name, err),
				path,
				"xattr="+name,
			)
		}
		if size > 1<<16 {
			return diagnostic.WithResource(
				fmt.Errorf("installation ancestor POSIX ACL (%s) exceeds maximum supported size", name),
				path,
				fmt.Sprintf("xattr=%s size=%d", name, size),
			)
		}
		data := make([]byte, size)
		read, err := unix.Getxattr(path, name, data)
		if err != nil {
			return diagnostic.WithResource(
				fmt.Errorf("cannot inspect installation ancestor POSIX ACL (%s): %w", name, err),
				path,
				"xattr="+name,
			)
		}
		if read != size || len(data) < 4 || binary.LittleEndian.Uint32(data[:4]) != 2 || (len(data)-4)%8 != 0 {
			return diagnostic.WithResource(
				fmt.Errorf("installation ancestor has a malformed POSIX ACL (%s)", name),
				path,
				fmt.Sprintf("xattr=%s bytes=%d", name, read),
			)
		}
		for offset := 4; offset < len(data); offset += 8 {
			tag := binary.LittleEndian.Uint16(data[offset : offset+2])
			perm := binary.LittleEndian.Uint16(data[offset+2 : offset+4])
			id := binary.LittleEndian.Uint32(data[offset+4 : offset+8])
			if !allowedAncestorACLEntry(tag, id) {
				detail := fmt.Sprintf("xattr=%s tag=%s id=%d perm=%s", name, aclTagName(tag), id, aclPermString(perm))
				return diagnostic.WithResource(namedACLEntryError(tag), path, detail)
			}
		}
	}
	return nil
}

func namedACLEntryError(tag uint16) error {
	switch tag {
	case 0x02:
		return errors.New("installation ancestor has a named user POSIX ACL entry (remove extra ACLs with setfacl -b or re-run with --debug to inspect)")
	case 0x08:
		return errors.New("installation ancestor has a named group POSIX ACL entry (remove extra ACLs with setfacl -b or re-run with --debug to inspect)")
	default:
		return errors.New("installation ancestor has an unsupported POSIX ACL entry (re-run with --debug to inspect)")
	}
}

func aclTagName(tag uint16) string {
	switch tag {
	case 0x01:
		return "ACL_USER_OBJ"
	case 0x02:
		return "ACL_USER"
	case 0x04:
		return "ACL_GROUP_OBJ"
	case 0x08:
		return "ACL_GROUP"
	case 0x10:
		return "ACL_MASK"
	case 0x20:
		return "ACL_OTHER"
	default:
		return fmt.Sprintf("0x%04x", tag)
	}
}

func aclPermString(perm uint16) string {
	buf := [3]byte{'-', '-', '-'}
	if perm&0x04 != 0 {
		buf[0] = 'r'
	}
	if perm&0x02 != 0 {
		buf[1] = 'w'
	}
	if perm&0x01 != 0 {
		buf[2] = 'x'
	}
	return string(buf[:])
}

func allowedAncestorACLEntry(tag uint16, id uint32) bool {
	switch tag {
	case 0x02: // ACL_USER
		// An ACL entry for the installing user (or invoking sudo user during run)
		// cannot grant access to another principal, even when the runner's
		// temporary directory has one.
		return id == uint32(os.Geteuid()) || (os.Geteuid() == 0 && trustedRunOwner(id))
	case 0x08: // ACL_GROUP
		// Group ACL entries are safe only for a verified private primary group.
		return id == uint32(os.Getegid()) && hasPrivatePrimaryGroup(uint32(os.Geteuid()), id)
	case 0x01, 0x04, 0x10, 0x20: // ACL_USER_OBJ, ACL_GROUP_OBJ, ACL_MASK, ACL_OTHER
		return true
	default:
		return false
	}
}
