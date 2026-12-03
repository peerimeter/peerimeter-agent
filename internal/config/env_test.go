package config

import "testing"

func TestLoadEnvironmentLogFormat(t *testing.T) {
	t.Run("default console", func(t *testing.T) {
		t.Setenv(LogFormatEnv, "")
		t.Setenv(LogFormatAliasEnv, "")
		env, err := LoadEnvironment()
		if err != nil {
			t.Fatalf("LoadEnvironment() error = %v", err)
		}
		if env.LogFormat != "console" {
			t.Fatalf("LogFormat = %q, want console", env.LogFormat)
		}
	})

	t.Run("alias LOG_FORMAT", func(t *testing.T) {
		t.Setenv(LogFormatEnv, "")
		t.Setenv(LogFormatAliasEnv, "json")
		env, err := LoadEnvironment()
		if err != nil {
			t.Fatalf("LoadEnvironment() error = %v", err)
		}
		if env.LogFormat != "json" {
			t.Fatalf("LogFormat = %q, want json", env.LogFormat)
		}
	})

	t.Run("PEERIMETER_LOG_FORMAT overrides LOG_FORMAT", func(t *testing.T) {
		t.Setenv(LogFormatEnv, "text")
		t.Setenv(LogFormatAliasEnv, "json")
		env, err := LoadEnvironment()
		if err != nil {
			t.Fatalf("LoadEnvironment() error = %v", err)
		}
		if env.LogFormat != "text" {
			t.Fatalf("LogFormat = %q, want text", env.LogFormat)
		}
	})

	t.Run("blank PEERIMETER_LOG_FORMAT falls back to LOG_FORMAT", func(t *testing.T) {
		t.Setenv(LogFormatEnv, "   ")
		t.Setenv(LogFormatAliasEnv, "json")
		env, err := LoadEnvironment()
		if err != nil {
			t.Fatalf("LoadEnvironment() error = %v", err)
		}
		if env.LogFormat != "json" {
			t.Fatalf("LogFormat = %q, want json", env.LogFormat)
		}
	})
}
