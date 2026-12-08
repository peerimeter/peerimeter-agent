package cli

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
	"github.com/peerimeter/peerimeter-agent/internal/installstate"
	"github.com/peerimeter/peerimeter-agent/internal/paths"
	"github.com/peerimeter/peerimeter-agent/internal/secret"
	"github.com/peerimeter/peerimeter-agent/internal/serviceapi"
	"github.com/spf13/cobra"
)

func newCredentialCommand(app *application) *cobra.Command {
	cmd := &cobra.Command{Use: "credential", Short: "Manage managed CLI credentials"}
	cmd.AddCommand(newCredentialRenewCommand(app))
	return cmd
}

func newCredentialRenewCommand(app *application) *cobra.Command {
	var networkID string
	var dirs paths.Options
	cmd := &cobra.Command{
		Use:   "renew",
		Short: "Rotate a valid managed CLI credential without dashboard sign-in",
		Args:  noArguments,
		RunE: app.handleResponse(func(cmd *cobra.Command) error {
			return renewCLICredential(cmd.Context(), app, networkID, dirs)
		}),
	}
	cmd.Flags().StringVar(&networkID, "network-id", "", "Joined network using the CLI credential")
	_ = cmd.MarkFlagRequired("network-id")
	directoryFlags(cmd, &dirs)
	return cmd
}

func renewCLICredential(ctx context.Context, app *application, networkID string, options paths.Options) error {
	if !config.ValidIdentifier(networkID) {
		return errors.New("--network-id is invalid")
	}
	layout, err := paths.Resolve(options)
	if err != nil {
		return err
	}
	managedDir := filepath.Join(layout.StateDir, "managed")
	lock, err := installstate.LockNamed(managedDir, ".cli-credential-rotation.lock", false)
	if err != nil {
		lockPath := filepath.Join(managedDir, ".cli-credential-rotation.lock")
		if errors.Is(err, installstate.ErrLockBusy) {
			return diagnostic.WithResource(errors.New("another CLI credential renewal is already running"), lockPath, "operation=lock; reason=busy")
		}
		return diagnostic.WithResource(errors.New("cannot lock CLI credential renewal"), lockPath, "operation=lock; reason="+err.Error())
	}
	defer lock.Close()
	joinLock, err := acquireJoinLock(ctx, layout.StateDir)
	if err != nil {
		return fmt.Errorf("cannot serialize credential renewal with network enrollment: %w", err)
	}
	defer joinLock.Close()
	metadata, err := readManagedNetworkMetadata(layout.StateDir, networkID)
	if err != nil {
		return err
	}
	if !metadata.CLIManaged || !config.ValidIdentifier(metadata.CLIDeviceID) || !config.ValidIdentifier(metadata.CLICredentialID) {
		return errors.New("network is not enrolled with a revocable CLI credential")
	}
	tokenPath := filepath.Join(managedDir, networkID+".token")
	oldCredential, err := secret.ReadProtectedText(tokenPath, maxCredentialFileBytes)
	if err != nil || !strings.HasPrefix(strings.TrimSpace(oldCredential), "pmcli_") {
		return diagnostic.WithResource(errors.New("managed CLI credential is unavailable"), tokenPath, "operation=read; reason=credential_unavailable")
	}
	oldCredential = strings.TrimSpace(oldCredential)
	pendingPath := filepath.Join(managedDir, credentialRotationRecordName(metadata.APIURL, metadata.CLIDeviceID, metadata.CLICredentialID))
	pending, err := loadOrCreateCredentialRotation(pendingPath, networkID, metadata, oldCredential)
	if err != nil {
		return err
	}
	if oldCredential != pending.OldCredential && oldCredential != pending.NewCredential {
		return errors.New("saved credential does not match the pending renewal")
	}
	if !pending.Completed {
		client := serviceapi.NewWithDebug(serviceapi.JoinBundle{Version: 1, APIURL: metadata.APIURL, NetworkID: pending.NetworkID, EnrollmentToken: pending.OldCredential}, app.debug)
		rotation, err := client.RotateCLICredential(ctx, pending.NetworkID, pending.RotationID, pending.NewCredential)
		if err != nil {
			if errors.Is(err, serviceapi.ErrEnrollmentTokenRejected) || errors.Is(err, serviceapi.ErrNotFound) {
				if removeErr := os.Remove(pendingPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
					err = errors.Join(err, errors.New("could not remove terminal credential renewal record"), removeErr)
				}
			}
			return fmt.Errorf("could not renew managed CLI credential: %w", err)
		}
		if rotation.CredentialID != metadata.CLICredentialID {
			return errors.New("service returned a different CLI credential identity")
		}
		pending.CredentialID = rotation.CredentialID
		pending.NetworkIDs = append([]string(nil), rotation.NetworkIDs...)
		pending.Completed = true
		if err := savePendingCLICredentialRotation(pendingPath, pending); err != nil {
			return fmt.Errorf("credential rotated, but its local recovery record could not be updated; retrying with the same renewal record will recover the result: %w", err)
		}
	}
	networkIDs := append([]string(nil), pending.NetworkIDs...)
	sort.Strings(networkIDs)
	for index, id := range networkIDs {
		if id == networkID {
			networkIDs[0], networkIDs[index] = networkIDs[index], networkIDs[0]
			break
		}
	}
	var updateErrors []error
	for _, id := range networkIDs {
		eligible, err := matchingLocalCredentialNetwork(layout.StateDir, id, metadata.CLIDeviceID, metadata.CLICredentialID)
		if err != nil {
			updateErrors = append(updateErrors, err)
			continue
		}
		if !eligible {
			continue
		}
		if err := replaceRenewedCLICredential(layout.StateDir, id, metadata.CLIDeviceID, pending.CredentialID, pending.OldCredential, pending.NewCredential); err != nil {
			updateErrors = append(updateErrors, err)
		}
	}
	if err := errors.Join(updateErrors...); err != nil {
		return fmt.Errorf("credential rotated, but some local network credentials need recovery: %w", err)
	}
	if err := os.Remove(pendingPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("credential renewed, but its recovery record could not be removed: %w", err)
	}
	if app.jsonOutput {
		return json.NewEncoder(app.out).Encode(struct {
			Version    int      `json:"version"`
			Credential string   `json:"credential_id"`
			NetworkIDs []string `json:"network_ids"`
		}{Version: 1, Credential: pending.CredentialID, NetworkIDs: networkIDs})
	}
	_, err = fmt.Fprintf(app.out, "Renewed managed CLI credential %s for %d network(s).\n", pending.CredentialID, len(networkIDs))
	return err
}

func credentialRotationRecordName(apiURL, deviceID, credentialID string) string {
	scope := sha256.Sum256([]byte(apiURL + "\x00" + deviceID + "\x00" + credentialID))
	return ".cli-credential-rotation-" + hex.EncodeToString(scope[:16]) + ".json"
}

func matchingLocalCredentialNetwork(stateDir, networkID, deviceID, credentialID string) (bool, error) {
	path := filepath.Join(stateDir, "managed", networkID+".yaml")
	metadata, err := readManagedNetworkMetadata(stateDir, networkID)
	if err == nil {
		return metadata.CLIManaged && metadata.CLIDeviceID == deviceID && metadata.CLICredentialID == credentialID, nil
	}
	if _, statErr := os.Lstat(path); errors.Is(statErr, os.ErrNotExist) {
		return false, nil
	} else if statErr != nil {
		return false, diagnostic.WithResource(errors.New("cannot inspect local credential network metadata"), path, "operation=stat; reason="+statErr.Error())
	}
	return false, diagnostic.WithResource(errors.New("local credential network metadata is unreadable"), path, "operation=read; reason=invalid_metadata")
}

type pendingCLICredentialRotation struct {
	Version       int      `json:"version"`
	NetworkID     string   `json:"network_id"`
	OldCredential string   `json:"old_credential"`
	NewCredential string   `json:"new_credential"`
	RotationID    string   `json:"rotation_id"`
	APIURL        string   `json:"api_url"`
	DeviceID      string   `json:"device_id"`
	CredentialID  string   `json:"credential_id"`
	NetworkIDs    []string `json:"network_ids,omitempty"`
	Completed     bool     `json:"completed,omitempty"`
}

func loadOrCreateCredentialRotation(path, networkID string, metadata managedNetworkMetadata, oldCredential string) (pendingCLICredentialRotation, error) {
	if _, statErr := os.Lstat(path); statErr == nil {
		raw, err := secret.ReadProtectedText(path, maxCredentialFileBytes)
		if err != nil {
			return pendingCLICredentialRotation{}, errors.New("pending CLI credential renewal record is unavailable")
		}
		var pending pendingCLICredentialRotation
		if json.Unmarshal([]byte(raw), &pending) != nil || pending.Version != 1 || !config.ValidIdentifier(pending.NetworkID) || pending.OldCredential == "" || pending.NewCredential == "" || pending.RotationID == "" || !sameServiceEndpoint(pending.APIURL, metadata.APIURL) || pending.DeviceID != metadata.CLIDeviceID || pending.CredentialID != metadata.CLICredentialID {
			return pendingCLICredentialRotation{}, errors.New("pending CLI credential renewal record is invalid")
		}
		return pending, nil
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return pendingCLICredentialRotation{}, errors.New("pending CLI credential renewal record is unavailable")
	}
	newCredential, rotationID, err := newCLICredentialRotation()
	if err != nil {
		return pendingCLICredentialRotation{}, errors.New("could not create a new managed CLI credential")
	}
	pending := pendingCLICredentialRotation{Version: 1, NetworkID: networkID, OldCredential: oldCredential, NewCredential: newCredential, RotationID: rotationID, APIURL: metadata.APIURL, DeviceID: metadata.CLIDeviceID, CredentialID: metadata.CLICredentialID}
	if err := savePendingCLICredentialRotation(path, pending); err != nil {
		return pendingCLICredentialRotation{}, errors.New("could not save pending CLI credential renewal")
	}
	return pending, nil
}

func savePendingCLICredentialRotation(path string, pending pendingCLICredentialRotation) error {
	data, err := json.Marshal(pending)
	if err != nil {
		return err
	}
	if err := secret.ReplaceProtectedText(path, string(data)); err != nil {
		return err
	}
	return nil
}

func replaceRenewedCLICredential(stateDir, networkID, deviceID, credentialID, oldCredential, newCredential string) error {
	if !config.ValidIdentifier(networkID) {
		return errors.New("service returned an invalid credential network scope")
	}
	metadata, err := readManagedNetworkMetadata(stateDir, networkID)
	if err != nil || !metadata.CLIManaged || metadata.CLIDeviceID != deviceID || metadata.CLICredentialID != credentialID {
		return errors.New("a credential network is missing matching local device metadata")
	}
	path := filepath.Join(stateDir, "managed", networkID+".token")
	current, err := secret.ReadProtectedText(path, maxCredentialFileBytes)
	if err != nil {
		return diagnostic.WithResource(errors.New("cannot read a credential network token"), path, "operation=read; reason=credential_unavailable")
	}
	current = strings.TrimSpace(current)
	if current == newCredential {
		return nil
	}
	if current != oldCredential {
		return diagnostic.WithResource(errors.New("a credential network has a different saved token"), path, "operation=compare; reason=credential_mismatch")
	}
	if err := secret.ReplaceProtectedText(path, newCredential); err != nil {
		return diagnostic.WithResource(errors.New("cannot update a credential network token"), path, "operation=write; reason=credential_update_failed")
	}
	return nil
}

func newCLICredentialRotation() (string, string, error) {
	var tokenBytes [32]byte
	if _, err := rand.Read(tokenBytes[:]); err != nil {
		return "", "", err
	}
	var rotationBytes [12]byte
	if _, err := rand.Read(rotationBytes[:]); err != nil {
		return "", "", err
	}
	return "pmcli_" + base64.RawURLEncoding.EncodeToString(tokenBytes[:]), hex.EncodeToString(rotationBytes[:]), nil
}
