package cli

import (
	"os"
	"strings"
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

func termuxAppVersionFromEnvironment() string {
	version := os.Getenv("TERMUX_APP__VERSION_NAME")
	if len(version) == 0 || len(version) > 64 || strings.TrimSpace(version) != version {
		return ""
	}
	for index, char := range version {
		valid := char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || strings.ContainsRune(".+_-", char)
		if !valid || index == 0 && !(char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9') {
			return ""
		}
	}
	return version
}
