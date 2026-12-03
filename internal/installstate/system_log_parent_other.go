//go:build darwin

package installstate

import "syscall"

func trustedSystemLogAncestor(string, *syscall.Stat_t) bool { return false }
