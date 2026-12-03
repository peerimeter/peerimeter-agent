//go:build darwin || linux

package service

func nativeLoadServiceEnvironment() error { return nil }
