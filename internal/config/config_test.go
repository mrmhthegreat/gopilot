package config

import (
	"os"
	"path/filepath"
	"testing"
)

// TestLoad_Defaults verifies that Load with no flags and no env produces
// the documented defaults.
func TestLoad_Defaults(t *testing.T) {
	// Clear any GoPilot env vars that might leak from the host.
	for _, k := range []string{
		"GOPILOT_WEB_ADDR", "GOPILOT_AGENT_ADDR", "GOPILOT_DATA_DIR",
		"GOPILOT_DB_DSN", "GOPILOT_LOG_LEVEL", "GOPILOT_VAULT_KEY",
		"GOPILOT_MASTER_URL", "GOPILOT_TOKEN", "GOPILOT_CONFIG_FILE",
	} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}

	cfg, err := Load(nil)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.WebAddr != DefaultWebAddr {
		t.Errorf("WebAddr = %q, want %q", cfg.WebAddr, DefaultWebAddr)
	}
	if cfg.AgentAddr != DefaultAgentAddr {
		t.Errorf("AgentAddr = %q, want %q", cfg.AgentAddr, DefaultAgentAddr)
	}
	if cfg.LogLevel != DefaultLogLevel {
		t.Errorf("LogLevel = %q, want %q", cfg.LogLevel, DefaultLogLevel)
	}
}

// TestLoad_EnvPrecedenceOverDefaults verifies env vars override defaults.
func TestLoad_EnvPrecedenceOverDefaults(t *testing.T) {
	t.Setenv("GOPILOT_WEB_ADDR", ":9000")
	t.Setenv("GOPILOT_LOG_LEVEL", "debug")

	cfg, err := Load(nil)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.WebAddr != ":9000" {
		t.Errorf("WebAddr = %q, want :9000", cfg.WebAddr)
	}
	if cfg.LogLevel != "debug" {
		t.Errorf("LogLevel = %q, want debug", cfg.LogLevel)
	}
}

// TestLoad_FlagPrecedenceOverEnv verifies flags override env.
func TestLoad_FlagPrecedenceOverEnv(t *testing.T) {
	t.Setenv("GOPILOT_WEB_ADDR", ":9000")
	flags := map[string]string{"web-addr": ":7000"}

	cfg, err := Load(flags)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.WebAddr != ":7000" {
		t.Errorf("WebAddr = %q, want :7000 (flag should win)", cfg.WebAddr)
	}
}

// TestLoad_FilePrecedence verifies a config file is read and overridden by env.
func TestLoad_FilePrecedence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "gopilot.conf")
	content := "web_addr: \":6000\"\nlog_level: \"warn\"\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	// No env override: file value should be used.
	t.Setenv("GOPILOT_WEB_ADDR", "")
	os.Unsetenv("GOPILOT_WEB_ADDR")
	t.Setenv("GOPILOT_LOG_LEVEL", "")

	cfg, err := Load(map[string]string{"config-file": path})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.WebAddr != ":6000" {
		t.Errorf("WebAddr = %q, want :6000 from file", cfg.WebAddr)
	}
	if cfg.LogLevel != "warn" {
		t.Errorf("LogLevel = %q, want warn from file", cfg.LogLevel)
	}
}

// TestLoad_InvalidLogLevel verifies validation rejects bad log levels.
func TestLoad_InvalidLogLevel(t *testing.T) {
	t.Setenv("GOPILOT_LOG_LEVEL", "bogus")
	_, err := Load(nil)
	if err == nil {
		t.Fatal("expected error for invalid log level, got nil")
	}
}

// TestLoad_DerivesSQLiteDSN verifies that when no DB DSN is given, a SQLite
// path under DataDir is derived.
func TestLoad_DerivesSQLiteDSN(t *testing.T) {
	t.Setenv("GOPILOT_DATA_DIR", "/tmp/gopilot-test")
	t.Setenv("GOPILOT_DB_DSN", "")

	cfg, err := Load(nil)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := "file:/tmp/gopilot-test/gopilot.db"
	if cfg.DBDSN != want {
		t.Errorf("DBDSN = %q, want %q", cfg.DBDSN, want)
	}
}

// TestExpandHome verifies ~ expansion.
func TestExpandHome(t *testing.T) {
	home, _ := os.UserHomeDir()
	if got := expandHome("~/foo"); got != filepath.Join(home, "foo") {
		t.Errorf("expandHome(~/foo) = %q, want %q", got, filepath.Join(home, "foo"))
	}
	if got := expandHome("/abs/foo"); got != "/abs/foo" {
		t.Errorf("expandHome(/abs/foo) = %q, want /abs/foo", got)
	}
}
