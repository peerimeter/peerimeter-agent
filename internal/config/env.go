package config

import "github.com/caarlos0/env/v11"

// LogFormatEnv names the process variable that selects diagnostic log format.
const LogFormatEnv = "PEERIMETER_LOG_FORMAT"

// AllowInsecureDirsEnv names the process variable that disables strict
// directory ownership, permission, and ACL checks on installation directories.
const AllowInsecureDirsEnv = "PEERIMETER_ALLOW_INSECURE_DIRS"

// Environment contains process-level settings read from environment variables.
type Environment struct {
	LogFormat         string `env:"PEERIMETER_LOG_FORMAT" envDefault:"console"`
	AllowInsecureDirs bool   `env:"PEERIMETER_ALLOW_INSECURE_DIRS" envDefault:"false"`
}

// LoadEnvironment reads process-level settings using caarlos0/env.
func LoadEnvironment() (Environment, error) {
	return env.ParseAs[Environment]()
}
