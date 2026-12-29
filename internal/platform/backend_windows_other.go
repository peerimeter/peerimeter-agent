//go:build !windows

package platform

import "context"

func StopUnusedWindowsAdapter(context.Context, string, []string) (bool, bool, error) {
	return false, true, nil
}
