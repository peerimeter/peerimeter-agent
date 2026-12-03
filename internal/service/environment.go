package service

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// LoadServiceEnvironment applies values stored by service install on platforms
// whose service manager cannot provide a process environment directly.
func LoadServiceEnvironment() error {
	return nativeLoadServiceEnvironment()
}

func validateEnvironment(values []string) error {
	seen := make(map[string]struct{}, len(values))
	for _, assignment := range values {
		key, value, found := strings.Cut(assignment, "=")
		if !found || !validEnvironmentKey(key) {
			return errors.New("invalid service environment assignment; expected KEY=VALUE")
		}
		if !utf8.ValidString(value) || strings.IndexFunc(value, unicode.IsControl) >= 0 || strings.ContainsAny(value, "\ufffe\uffff") {
			return fmt.Errorf("service environment value for %q contains invalid UTF-8 or a control character", key)
		}
		folded := strings.ToUpper(key)
		if _, ok := seen[folded]; ok {
			return fmt.Errorf("service environment variable %q is specified more than once", key)
		}
		seen[folded] = struct{}{}
		if folded == "PEERIMETER_SERVICE_MODE" {
			return errors.New("PEERIMETER_SERVICE_MODE is reserved for internal service detection")
		}
	}
	return nil
}

func validEnvironmentKey(key string) bool {
	if key == "" {
		return false
	}
	for index, char := range key {
		valid := char == '_' || char >= 'A' && char <= 'Z' || char >= 'a' && char <= 'z' || index > 0 && char >= '0' && char <= '9'
		if !valid {
			return false
		}
	}
	return true
}
