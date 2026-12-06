package cli

import (
	"strings"
	"testing"
)

func TestTermuxAppVersionFromEnvironmentFiltersValues(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  string
	}{
		{name: "empty", value: "", want: ""},
		{name: "valid", value: "0.123.1-beta+build_4", want: "0.123.1-beta+build_4"},
		{name: "whitespace", value: " 0.123.1", want: ""},
		{name: "newline", value: "0.123.1\nsecret", want: ""},
		{name: "too long", value: strings.Repeat("a", 65), want: ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("TERMUX_APP__VERSION_NAME", test.value)
			if got := termuxAppVersionFromEnvironment(); got != test.want {
				t.Fatalf("termuxAppVersionFromEnvironment() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestManagedAuthTypeReportsCredentialKindOnly(t *testing.T) {
	if got := managedAuthType(false); got != enrollmentTokenAuthType {
		t.Fatalf("enrollment auth type = %q", got)
	}
	if got := managedAuthType(true); got != cliCredentialAuthType {
		t.Fatalf("CLI auth type = %q", got)
	}
	metadata := managedNetworkMetadata{CLIManaged: true, CLIDeviceID: "device-id"}
	if got := managedCLIDeviceID(metadata, true); got != "device-id" {
		t.Fatalf("CLI device ID = %q", got)
	}
	if got := managedCLIDeviceID(metadata, false); got != "" {
		t.Fatalf("unavailable CLI metadata leaked a device ID: %q", got)
	}
	if got := managedCLIDeviceID(managedNetworkMetadata{CLIDeviceID: "device-id"}, true); got != "" {
		t.Fatalf("non-CLI metadata leaked a device ID: %q", got)
	}
}
