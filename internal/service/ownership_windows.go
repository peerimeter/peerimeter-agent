//go:build windows

package service

func nativeRequireRootOwned(string) error { return nil }
