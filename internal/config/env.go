package config

import (
	"os"
	"strings"

	"github.com/caarlos0/env/v11"
)

// LogFormatEnv names the process variable that selects diagnostic log format.
const LogFormatEnv = "PEERIMETER_LOG_FORMAT"

// LogFormatAliasEnv is the unprefixed fallback for LogFormatEnv.
const LogFormatAliasEnv = "LOG_FORMAT"

// LogLevelEnv names the process variable that selects diagnostic log level.
const LogLevelEnv = "PEERIMETER_LOG_LEVEL"

// LogLevelAliasEnv is the unprefixed fallback for LogLevelEnv.
const LogLevelAliasEnv = "LOG_LEVEL"

// AllowInsecureDirsEnv names the process variable that disables strict
// directory ownership, permission, and ACL checks on installation directories.
const AllowInsecureDirsEnv = "PEERIMETER_ALLOW_INSECURE_DIRS"

// Environment contains process-level settings read from environment variables.
type Environment struct {
	LogFormat         string `env:"PEERIMETER_LOG_FORMAT" envDefault:"console"`
	LogLevel          string `env:"PEERIMETER_LOG_LEVEL" envDefault:"info"`
	AllowInsecureDirs bool   `env:"PEERIMETER_ALLOW_INSECURE_DIRS" envDefault:"false"`
}

// LoadEnvironment reads process-level settings using caarlos0/env.
func LoadEnvironment() (Environment, error) {
	values := make(map[string]string)
	for _, entry := range os.Environ() {
		key, value, ok := strings.Cut(entry, "=")
		if ok {
			values[key] = value
		}
	}
	if strings.TrimSpace(values[LogFormatEnv]) == "" {
		if fallback := strings.TrimSpace(values[LogFormatAliasEnv]); fallback != "" {
			values[LogFormatEnv] = fallback
		}
	}
	if strings.TrimSpace(values[LogLevelEnv]) == "" {
		if fallback := strings.TrimSpace(values[LogLevelAliasEnv]); fallback != "" {
			values[LogLevelEnv] = fallback
		}
	}
	if value, ok := values[AllowInsecureDirsEnv]; ok {
		value = strings.TrimSpace(value)
		if value == "" {
			value = "false"
		}
		values[AllowInsecureDirsEnv] = value
	}
	return env.ParseAsWithOptions[Environment](env.Options{Environment: values})
}
