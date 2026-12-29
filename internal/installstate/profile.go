package installstate

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
)

// ReleaseProfile removes one stopped network profile and its owned runtime
// artifacts from the installation inventory.
func ReleaseProfile(dir, stateDir, runtimeDir string) error {
	dir, err := Canonical(dir)
	if err != nil {
		return err
	}
	stateDir, err = Canonical(stateDir)
	if err != nil {
		return err
	}
	runtimeDir, err = Canonical(runtimeDir)
	if err != nil {
		return err
	}
	if _, err := Load(dir); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	lock, err := Lock(dir)
	if err != nil {
		return err
	}
	defer lock.Close()

	inv, err := Load(dir)
	if err != nil {
		return err
	}
	index := findProfileByStateDir(inv.Profiles, stateDir)
	if index < 0 {
		return nil
	}
	profile := inv.Profiles[index]
	if profile.RuntimeDir != runtimeDir {
		return errors.New("network runtime path does not match the installation profile")
	}
	if profile.ConfigOwned {
		return errors.New("network profile still owns service configuration and cannot be released")
	}
	if err := verifyProfileForRelease(inv, profile); err != nil {
		return err
	}
	if err := removeOwnedRuntime(inv, profile); err != nil {
		return err
	}
	if err := removeProfileMarker(profile.StateDir); err != nil {
		return err
	}

	inv.Profiles = append(inv.Profiles[:index], inv.Profiles[index+1:]...)
	return save(inv)
}

// ValidateProfileRelease checks that releasing a stopped network profile is
// safe before leave unregisters the node or removes network configuration.
func ValidateProfileRelease(dir, stateDir, runtimeDir string) error {
	dir, err := Canonical(dir)
	if err != nil {
		return err
	}
	stateDir, err = Canonical(stateDir)
	if err != nil {
		return err
	}
	runtimeDir, err = Canonical(runtimeDir)
	if err != nil {
		return err
	}
	if _, err := Load(dir); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	lock, err := Lock(dir)
	if err != nil {
		return err
	}
	defer lock.Close()

	inv, err := Load(dir)
	if err != nil {
		return err
	}
	index := findProfileByStateDir(inv.Profiles, stateDir)
	if index < 0 {
		return nil
	}
	profile := inv.Profiles[index]
	if profile.RuntimeDir != runtimeDir {
		return errors.New("network runtime path does not match the installation profile")
	}
	if profile.ConfigOwned {
		return errors.New("network profile still owns service configuration and cannot be released")
	}
	return nil
}

func verifyProfileForRelease(inv Inventory, profile Profile) error {
	if err := VerifyProfile(inv, profile); err == nil {
		return nil
	}
	markerPath := filepath.Join(profile.StateDir, MarkerFilename)
	if _, err := os.Lstat(markerPath); !os.IsNotExist(err) {
		return errors.New("installation profile marker is missing or untrusted")
	}
	entries, err := os.ReadDir(profile.StateDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if (entry.Name() == "agent.lock" || entry.Name() == "runtime.lock") && entry.Type().IsRegular() {
			continue
		}
		return errors.New("network state directory contains an unowned resource")
	}
	return nil
}

func removeOwnedRuntime(inv Inventory, profile Profile) error {
	entries, err := os.ReadDir(profile.RuntimeDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	markerPath := filepath.Join(profile.RuntimeDir, RuntimeMarkerFilename)
	markerData, markerErr := readPrivate(markerPath)
	owned := false
	if markerErr == nil {
		var got runtimeMarker
		owned = json.Unmarshal(markerData, &got) == nil && got == expectedRuntime(inv, profile)
		if !owned {
			return diagnostic.WithResource(errors.New("network runtime marker belongs to another installation profile"), markerPath, "operation=compare; reason=profile_mismatch")
		}
	} else if !os.IsNotExist(markerErr) {
		return markerErr
	}
	for _, entry := range entries {
		if entry.Name() == RuntimeMarkerFilename {
			continue
		}
		if entry.Name() == MarkerFilename && profile.StateDir == profile.RuntimeDir {
			continue
		}
		if (entry.Name() == "agent.lock" || entry.Name() == "runtime.lock") && entry.Type().IsRegular() {
			continue
		}
		if entry.Name() != "control.sock" || !owned {
			path := filepath.Join(profile.RuntimeDir, entry.Name())
			return diagnostic.WithResource(errors.New("network runtime directory contains an unowned resource"), path, "operation=inspect; reason=unowned_runtime_resource")
		}
		path := filepath.Join(profile.RuntimeDir, entry.Name())
		info, err := os.Lstat(path)
		if err != nil {
			return diagnostic.WithResource(errors.New("cannot inspect network runtime resource"), path, "operation=lstat; cause="+err.Error())
		}
		if info.Mode()&os.ModeSocket == 0 {
			return diagnostic.WithResource(errors.New("network control socket path is not a socket"), path, "operation=inspect; reason=not_a_socket")
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return diagnostic.WithResource(errors.New("cannot remove network control socket"), path, "operation=remove; cause="+err.Error())
		}
	}
	if owned {
		if err := os.Remove(markerPath); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func removeProfileMarker(stateDir string) error {
	entries, err := os.ReadDir(stateDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() == MarkerFilename {
			continue
		}
		if (entry.Name() == "agent.lock" || entry.Name() == "runtime.lock") && entry.Type().IsRegular() {
			continue
		}
		path := filepath.Join(stateDir, entry.Name())
		return diagnostic.WithResource(errors.New("network state directory contains an unowned resource"), path, "operation=inspect; reason=unowned_state_resource")
	}
	if err := os.Remove(filepath.Join(stateDir, MarkerFilename)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
