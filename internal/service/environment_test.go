package service

import (
	"strings"
	"testing"
)

func TestValidateEnvironment(t *testing.T) {
	tests := []struct {
		name   string
		values []string
		want   bool
	}{
		{name: "empty list", want: true},
		{name: "empty value", values: []string{"PEERIMETER_WG_ENGINE="}, want: true},
		{name: "value contains equals", values: []string{"TOKEN=a=b"}, want: true},
		{name: "missing separator", values: []string{"TOKEN"}},
		{name: "invalid key", values: []string{"1TOKEN=value"}},
		{name: "duplicate case insensitive", values: []string{"Path=a", "PATH=b"}},
		{name: "newline value", values: []string{"TOKEN=first\nsecond"}},
		{name: "tab value", values: []string{"TOKEN=first\tsecond"}},
		{name: "invalid XML noncharacter", values: []string{"TOKEN=\ufffe"}},
		{name: "reserved service marker", values: []string{"PEERIMETER_SERVICE_MODE=1"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateEnvironment(test.values)
			if (err == nil) != test.want {
				t.Fatalf("validateEnvironment(%q) error = %v, want valid=%t", test.values, err, test.want)
			}
		})
	}
}

func TestInvalidEnvironmentAssignmentErrorDoesNotEchoInput(t *testing.T) {
	const invalid = "sensitive text without separator"
	err := validateEnvironment([]string{invalid})
	if err == nil {
		t.Fatal("expected invalid assignment error")
	}
	if got := err.Error(); got == "" || strings.Contains(got, invalid) {
		t.Fatalf("error reveals invalid input: %q", got)
	}
}
