//go:build windows

package service

import (
	"fmt"
	"os"
	"path/filepath"
)

// PrepareDirectory ensures dir exists with machine-owned SYSTEM/Administrators
// permissions without granting a named administrator's user SID access.
// Existing directories that already satisfy the service ACL check are left unchanged.
func PrepareDirectory(dir string) error {
	if err := nativeRequireAdmin(); err != nil {
		return err
	}
	if !filepath.IsAbs(dir) {
		return fmt.Errorf("Windows service directory %s must be an absolute path", dir)
	}
	if err := serviceSecureAncestors(dir); err != nil {
		return err
	}
	if info, err := os.Lstat(dir); err == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("Windows service directory path %s is not a regular directory", dir)
		}
		if serviceSecureObject(dir, true, true) == nil {
			return nil
		}
		return nativeSecureFiles(dir)
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect Windows service directory %s: %w", dir, err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create Windows service directory %s: %w", dir, err)
	}
	return nativeSecureFiles(dir)
}

// SecureDirectoryFiles applies machine-owned SYSTEM/Administrators ACLs to
// joined configuration and private-key files in config-dir and managed state
// so the LocalSystem service can safely load them.
func SecureDirectoryFiles(cfg Config) error {
	if err := nativeRequireAdmin(); err != nil {
		return err
	}
	normalizedCfg, err := normalized(cfg)
	if err != nil {
		return err
	}
	for _, dir := range []string{normalizedCfg.ConfigDirectory, normalizedCfg.StateDirectory} {
		if err := serviceSecureAncestors(dir); err != nil {
			return err
		}
	}
	targets := []string{normalizedCfg.ConfigDirectory, normalizedCfg.StateDirectory}
	managedDir := filepath.Join(normalizedCfg.StateDirectory, "managed")
	if _, err := os.Lstat(managedDir); err == nil {
		targets = append(targets, managedDir)
		entries, err := os.ReadDir(managedDir)
		if err != nil {
			return fmt.Errorf("read Windows managed state directory %s: %w", managedDir, err)
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			targets = append(targets, filepath.Join(managedDir, entry.Name()))
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect Windows managed state directory %s: %w", managedDir, err)
	}
	entries, err := os.ReadDir(normalizedCfg.ConfigDirectory)
	if err != nil {
		return fmt.Errorf("read Windows service configuration directory %s: %w", normalizedCfg.ConfigDirectory, err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		ext := filepath.Ext(entry.Name())
		if ext == ".yaml" || ext == ".key" {
			targets = append(targets, filepath.Join(normalizedCfg.ConfigDirectory, entry.Name()))
		}
	}
	return nativeSecureFiles(targets...)
}
