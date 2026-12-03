//go:build !windows

package logging

func secureServiceLogDirectory(string) error { return nil }
