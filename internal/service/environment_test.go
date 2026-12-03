package service

import "testing"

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
