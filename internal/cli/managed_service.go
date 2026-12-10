package cli

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
	"github.com/peerimeter/peerimeter-agent/internal/paths"
	"github.com/peerimeter/peerimeter-agent/internal/secret"
	"github.com/peerimeter/peerimeter-agent/internal/serviceapi"
	"gopkg.in/yaml.v3"
)

type serviceConfigOptions struct {
	networkID, apiURL string
	allowInsecureHTTP bool
	debug             bool
}

func managedNetworkIDs(stateDir string) ([]string, error) {
	managedDir := filepath.Join(stateDir, "managed")
	entries, err := os.ReadDir(managedDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, managedNetworkDirectoryError(managedDir, err)
	}
	var networks []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".token") {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".token")
		if config.ValidIdentifier(id) {
			networks = append(networks, id)
		}
	}
	sort.Strings(networks)
	return networks, nil
}

func readManagedNetworkMetadata(stateDir, networkID string) (managedNetworkMetadata, error) {
	var metadata managedNetworkMetadata
	metadataPath := filepath.Join(stateDir, "managed", networkID+".yaml")
	data, err := secret.ReadProtectedText(metadataPath, maxCredentialFileBytes)
	if err != nil {
		return metadata, diagnostic.WithResource(errors.New("managed service metadata is unavailable; rejoin this network or supply --api-url"), metadataPath, "operation=read; reason=missing_or_unsafe_file")
	}
	if err := yaml.Unmarshal([]byte(data), &metadata); err != nil {
		return managedNetworkMetadata{}, diagnostic.WithResource(errors.New("managed service metadata is invalid; rejoin this network"), metadataPath, "operation=decode")
	}
	if metadata.Version != 1 || metadata.NetworkID != networkID || !config.ValidIdentifier(metadata.NodeID) {
		return managedNetworkMetadata{}, diagnostic.WithResource(errors.New("managed service metadata is invalid; rejoin this network"), metadataPath, "operation=validate")
	}
	return metadata, nil
}

func managedServiceClient(options serviceConfigOptions, layout paths.Layout) (*serviceapi.Client, error) {
	if !config.ValidIdentifier(options.networkID) {
		return nil, errors.New("--network-id is invalid")
	}
	metadata, metadataErr := readManagedNetworkMetadata(layout.StateDir, options.networkID)
	apiURL := options.apiURL
	allowInsecureHTTP := options.allowInsecureHTTP
	if apiURL == "" {
		if metadataErr != nil {
			return nil, metadataErr
		}
		apiURL = metadata.APIURL
		allowInsecureHTTP = allowInsecureHTTP || metadata.AllowInsecureHTTP
	}
	token, err := secret.ReadProtectedText(filepath.Join(layout.StateDir, "managed", options.networkID+".token"), maxCredentialFileBytes)
	if err != nil {
		tokenPath := filepath.Join(layout.StateDir, "managed", options.networkID+".token")
		return nil, diagnostic.WithResource(errors.New("managed network credential is missing or unreadable; authorize this network again"), tokenPath, "operation=read; reason=missing_or_unsafe_file")
	}
	bundle := serviceapi.JoinBundle{Version: 1, APIURL: apiURL, NetworkID: options.networkID, EnrollmentToken: strings.TrimSpace(token)}
	encoded, err := json.Marshal(bundle)
	if err != nil {
		return nil, errors.New("could not validate managed service credential")
	}
	validated, err := serviceapi.DecodeJoinTokenWithInsecureHTTP(base64.RawURLEncoding.EncodeToString(encoded), allowInsecureHTTP)
	if err != nil {
		return nil, err
	}
	return serviceapi.NewWithDebug(validated, options.debug), nil
}

func managedNetworkDirectoryError(path string, err error) error {
	return diagnostic.WithResource(errors.New("cannot read managed network credentials"), path, "operation=read_directory; reason="+managedReadReason(err))
}

func managedReadReason(err error) string {
	switch {
	case errors.Is(err, os.ErrPermission):
		return "permission_denied"
	default:
		return "filesystem_error"
	}
}

func saveManagedNetworkMetadata(stateDir string, metadata managedNetworkMetadata) error {
	dir := filepath.Join(stateDir, "managed")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return errors.New("cannot create protected managed state directory")
	}
	if previous, err := readManagedNetworkMetadata(stateDir, metadata.NetworkID); err == nil && previous.CLIManaged && previous.NodeID == metadata.NodeID && sameServiceEndpoint(previous.APIURL, metadata.APIURL) {
		if !metadata.CLIManaged {
			metadata.CLIManaged = true
			metadata.CLIDeviceID = previous.CLIDeviceID
			metadata.CLICredentialID = previous.CLICredentialID
			metadata.CLIPending = previous.CLIPending
			metadata.CLIConfigOwned = previous.CLIConfigOwned
			metadata.CLIConfigFingerprint = previous.CLIConfigFingerprint
			metadata.CLIKeyOwned = previous.CLIKeyOwned
			metadata.CLIKeyFingerprint = previous.CLIKeyFingerprint
		} else {
			if metadata.CLIDeviceID == "" {
				metadata.CLIDeviceID = previous.CLIDeviceID
			}
			if metadata.CLICredentialID == "" {
				metadata.CLICredentialID = previous.CLICredentialID
			}
			if metadata.CLIConfigFingerprint == "" {
				metadata.CLIConfigFingerprint = previous.CLIConfigFingerprint
			}
			if metadata.CLIKeyFingerprint == "" {
				metadata.CLIKeyFingerprint = previous.CLIKeyFingerprint
			}
		}
	}
	data, err := yaml.Marshal(metadata)
	if err != nil {
		return errors.New("cannot encode managed service metadata")
	}
	path := filepath.Join(dir, metadata.NetworkID+".yaml")
	if err := writeConfigFile(path, data); err != nil {
		return errors.New("cannot securely save managed network metadata")
	}
	return nil
}

func markPendingCLIKeyOwned(stateDir, configDir, networkID string) error {
	metadataPath := filepath.Join(stateDir, "managed", networkID+".yaml")
	if _, err := os.Lstat(metadataPath); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return diagnostic.WithResource(errors.New("cannot inspect pending CLI metadata"), metadataPath, "operation=inspect; reason=metadata_path_unavailable")
	}
	metadata, err := readManagedNetworkMetadata(stateDir, networkID)
	if err != nil {
		return err
	}
	if !metadata.CLIManaged || !metadata.CLIPending {
		return nil
	}
	fingerprint, err := privateKeyFingerprint(filepath.Join(configDir, networkID+".key"))
	if err != nil {
		return err
	}
	metadata.CLIKeyOwned = true
	metadata.CLIKeyFingerprint = fingerprint
	if err := saveManagedNetworkMetadata(stateDir, metadata); err != nil {
		return diagnostic.WithResource(errors.New("cannot save pending CLI key ownership"), metadataPath, "operation=write; reason=metadata_write_failed")
	}
	return nil
}

func privateKeyFingerprint(path string) (string, error) {
	key, err := secret.Load(path)
	if err != nil {
		return "", diagnostic.WithResource(errors.New("cannot inspect managed WireGuard private key"), path, "operation=read; reason=key_unavailable")
	}
	fingerprint := sha256.Sum256(key[:])
	return hex.EncodeToString(fingerprint[:]), nil
}

func markCLIConfigOwned(stateDir, configDir, networkID string) error {
	metadataPath := filepath.Join(stateDir, "managed", networkID+".yaml")
	if _, err := os.Lstat(metadataPath); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return diagnostic.WithResource(errors.New("cannot inspect pending CLI metadata"), metadataPath, "operation=inspect; reason=metadata_path_unavailable")
	}
	metadata, err := readManagedNetworkMetadata(stateDir, networkID)
	if err != nil {
		return err
	}
	if !metadata.CLIManaged {
		return nil
	}
	fingerprint, err := configFileFingerprint(filepath.Join(configDir, networkID+".yaml"))
	if err != nil {
		return err
	}
	metadata.CLIConfigOwned = true
	metadata.CLIConfigFingerprint = fingerprint
	if err := saveManagedNetworkMetadata(stateDir, metadata); err != nil {
		return diagnostic.WithResource(errors.New("cannot save pending CLI configuration ownership"), metadataPath, "operation=write; reason=metadata_write_failed")
	}
	return nil
}

func configFileFingerprint(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", diagnostic.WithResource(errors.New("cannot inspect managed network configuration"), path, "operation=read; reason=config_unavailable")
	}
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:]), nil
}

func writeConfigFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, tmpPath, err := createPrivateConfigTempFile(dir)
	if err != nil {
		return err
	}
	defer os.Remove(tmpPath)
	if err := secret.VerifyProtectedFile(tmp); err != nil {
		tmp.Close()
		return errors.New("temporary configuration file is not private")
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := replaceConfigFile(tmpPath, path); err != nil {
		return err
	}
	return nil
}

func createPrivateConfigTempFile(dir string) (*os.File, string, error) {
	for range 8 {
		var suffix [16]byte
		if _, err := rand.Read(suffix[:]); err != nil {
			return nil, "", errors.New("could not create a private temporary file")
		}
		path := filepath.Join(dir, ".peerimeter-config-"+hex.EncodeToString(suffix[:])+".tmp")
		file, err := secret.CreateProtectedFile(path)
		if err == nil {
			return file, path, nil
		}
	}
	return nil, "", errors.New("could not create a private temporary file")
}
