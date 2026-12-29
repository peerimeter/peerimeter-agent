package installstate

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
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
			return errors.New("network runtime marker belongs to another installation profile")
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
			return errors.New("network runtime directory contains an unowned resource")
		}
		info, err := os.Lstat(filepath.Join(profile.RuntimeDir, entry.Name()))
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSocket == 0 {
			return errors.New("network control socket path is not a socket")
		}
		if err := os.Remove(filepath.Join(profile.RuntimeDir, entry.Name())); err != nil && !os.IsNotExist(err) {
			return err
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
		return errors.New("network state directory contains an unowned resource")
	}
	if err := os.Remove(filepath.Join(stateDir, MarkerFilename)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
