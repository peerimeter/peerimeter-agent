package cli

import (
	"errors"
	"path/filepath"
	"strings"

	"github.com/peerimeter/peerimeter-agent/internal/config"
	"github.com/peerimeter/peerimeter-agent/internal/diagnostic"
	"github.com/peerimeter/peerimeter-agent/internal/secret"
)

const (
	enrollmentTokenAuthType = "enrollment_token"
	cliCredentialAuthType   = "cli_credential"
)

func managedAuthType(cliManaged bool) string {
	if cliManaged {
		return cliCredentialAuthType
	}
	return enrollmentTokenAuthType
}

func managedCLIDeviceID(metadata managedNetworkMetadata, available bool) string {
	if !available || !metadata.CLIManaged {
		return ""
	}
	return metadata.CLIDeviceID
}

func managedSyncAuthIdentity(stateDir, networkID string, metadata managedNetworkMetadata, metadataErr error) (string, string, error) {
	tokenPath := filepath.Join(stateDir, "managed", networkID+".token")
	token, err := secret.ReadProtectedText(tokenPath, maxCredentialFileBytes)
	if err != nil {
		return "", "", diagnostic.WithResource(errors.New("managed network credential is missing or unreadable; authorize this network again or check credential file permissions"), tokenPath, "operation=read; reason=credential_unavailable")
	}
	isCLI := strings.HasPrefix(strings.TrimSpace(token), "pmcli_")
	if metadataErr != nil {
		if isCLI {
			return "", "", errors.New("CLI credential identity metadata is unavailable; restore managed metadata before syncing")
		}
		return enrollmentTokenAuthType, "", nil
	}
	if metadata.CLIManaged != isCLI {
		return "", "", errors.New("saved managed credential does not match this network's authentication metadata; reauthorize the network")
	}
	if !metadata.CLIManaged {
		return enrollmentTokenAuthType, "", nil
	}
	if !config.ValidIdentifier(metadata.CLIDeviceID) {
		return "", "", errors.New("CLI credential device identity is unavailable; reauthorize the managed network")
	}
	return cliCredentialAuthType, metadata.CLIDeviceID, nil
}
