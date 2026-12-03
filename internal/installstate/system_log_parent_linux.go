//go:build linux

package installstate

import (
	"os/user"
	"strconv"
	"syscall"
)

func trustedSystemLogAncestor(path string, stat *syscall.Stat_t) bool {
	group, err := user.LookupGroup("syslog")
	if err != nil {
		return false
	}
	syslogGID, err := strconv.ParseUint(group.Gid, 10, 32)
	if err != nil {
		return false
	}
	return isTrustedSystemLogAncestor(path, uint32(stat.Uid), uint32(stat.Gid), uint32(stat.Mode), uint32(syslogGID))
}

func isTrustedSystemLogAncestor(path string, ownerUID, ownerGID, mode, syslogGID uint32) bool {
	const groupWrite = uint32(0020)
	const otherWrite = uint32(0002)
	return path == "/var/log" && ownerUID == 0 && ownerGID == syslogGID && mode&groupWrite != 0 && mode&otherWrite == 0
}
