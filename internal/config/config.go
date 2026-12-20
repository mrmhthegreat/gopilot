// Package config loads GoPilot configuration with a clear precedence:
//
//  1. Command-line flags (highest)
//  2. Environment variables (prefix GOPILOT_)
//  3. Config file (YAML, optional)
//  4. Built-in defaults (lowest)
//
// This package is deliberately small and dependency-free so it can be used
// by every other package without import cycles.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Defaults baked into the binary. These are the "lowest precedence" values.
const (
	DefaultWebAddr    = ":8443" // HTTPS listener for web UI / API
	DefaultAgentAddr  = ":8444" // mTLS listener for Agents (never behind a proxy)
	DefaultLogLevel   = "info"
	DefaultDataDir    = ".gopilot"
	DefaultDBFilename = "gopilot.db"
	// DefaultMasterPublicURL is the base URL the SSH bootstrapper writes
	// into the agent's env file (GOPILOT_MASTER_URL). It must point at the
	// AGENT listener (:8444) as reachable from the managed servers.
	DefaultMasterPublicURL = "https://localhost:8444"
	// DefaultAgentBinaryName is the filename of the agent binary inside
	// DataDir when agent_binary_path is not set explicitly.
	DefaultAgentBinaryName = "gopilot-agent"
)

// Config holds all Master configuration.
type Config struct {
	WebAddr    string // :8443 — web UI / API HTTPS listener
	AgentAddr  string // :8444 — Agent mTLS listener (direct, no proxy)
	DataDir    string // ~/.gopilot by default
	DBDSN      string // SQLite path or Postgres DSN
	LogLevel   string // debug | info | warn | error
	VaultKey   string // base64 32-byte key (optional; else passphrase at unseal)
	MasterURL  string // used by the CLI
	Token      string // used by the CLI (GOPILOT_TOKEN)
	ConfigFile string // path to YAML config file (optional)

	// M-05 fix: when true, the Strict-Transport-Security header includes the
	// "preload" directive. Set via GOPILOT_HSTS_PRELOAD=1 or hsts_preload in
	// the config file. Only enable after you've committed to the preload list
	// (https://hstspreload.org).
	HSTSPreload bool

	// H-09 fix: trusted reverse-proxy CIDRs. When empty, Gin ignores
	// X-Forwarded-For and ClientIP() returns the direct peer (correct for a
	// direct-internet deployment). Set via GOPILOT_TRUSTED_PROXIES (comma-
	// separated) or trusted_proxies in the config file.
	TrustedProxies []string

	// MasterPublicURL is the agent-facing base URL (e.g.
	// "https://master.example.com:8444") that gets written to the
	// bootstrapped agent's GOPILOT_MASTER_URL. Set via
	// GOPILOT_MASTER_PUBLIC_URL or master_public_url in the config file.
	MasterPublicURL string

	// AgentBinaryPath is the local gopilot-agent binary the SSH
	// bootstrapper uploads to managed servers. Set via
	// GOPILOT_AGENT_BINARY_PATH or agent_binary_path in the config file;
	// defaults to <DataDir>/gopilot-agent.
	AgentBinaryPath string
}

// Load builds a Config by applying precedence:
// defaults -> file -> env -> flags.
//
// flags is a map of flag-name -> value for flags explicitly set on the
// command line. This keeps the package free of a flag-library dependency.
func Load(flags map[string]string) (*Config, error) {
	cfg := &Config{
		WebAddr:   DefaultWebAddr,
		AgentAddr: DefaultAgentAddr,
		DataDir:   defaultDataDir(),
		LogLevel:  DefaultLogLevel,

		MasterPublicURL: DefaultMasterPublicURL,
	}

	// 1. Config file (lowest real precedence, after defaults).
	if path := firstSet(flags["config-file"], os.Getenv("GOPILOT_CONFIG_FILE")); path != "" {
		cfg.ConfigFile = path
		if err := loadFile(cfg, path); err != nil {
			return nil, fmt.Errorf("config file %s: %w", path, err)
		}
	}

	// 2. Environment variables.
	applyEnv(cfg)

	// 3. Flags (highest precedence).
	applyFlags(cfg, flags)

	if err := cfg.validate(); err != nil {
		return nil, err
	}

	// Derive the SQLite DSN if none was set.
	if cfg.DBDSN == "" {
		cfg.DBDSN = "file:" + filepath.Join(cfg.DataDir, DefaultDBFilename)
	}

	// Derive the agent binary path if none was set: <DataDir>/gopilot-agent.
	if cfg.AgentBinaryPath == "" {
		cfg.AgentBinaryPath = findAgentBinary(cfg.DataDir)
	}

	return cfg, nil
}

// validate checks that the config is internally consistent.
func (c *Config) validate() error {
	if c.WebAddr == "" {
		return fmt.Errorf("web_addr must not be empty")
	}
	if c.AgentAddr == "" {
		return fmt.Errorf("agent_addr must not be empty")
	}
	if c.DataDir == "" {
		return fmt.Errorf("data_dir must not be empty")
	}
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("log_level must be one of debug|info|warn|error, got %q", c.LogLevel)
	}
	return nil
}

// applyEnv overlays environment variables on top of the current config.
func applyEnv(cfg *Config) {
	if v := os.Getenv("GOPILOT_WEB_ADDR"); v != "" {
		cfg.WebAddr = v
	}
	if v := os.Getenv("GOPILOT_AGENT_ADDR"); v != "" {
		cfg.AgentAddr = v
	}
	if v := os.Getenv("GOPILOT_DATA_DIR"); v != "" {
		cfg.DataDir = expandHome(v)
	}
	if v := os.Getenv("GOPILOT_DB_DSN"); v != "" {
		cfg.DBDSN = v
	}
	if v := os.Getenv("GOPILOT_LOG_LEVEL"); v != "" {
		cfg.LogLevel = v
	}
	if v := os.Getenv("GOPILOT_VAULT_KEY"); v != "" {
		cfg.VaultKey = v
	}
	if v := os.Getenv("GOPILOT_MASTER_URL"); v != "" {
		cfg.MasterURL = v
	}
	if v := os.Getenv("GOPILOT_TOKEN"); v != "" {
		cfg.Token = v
	}
	if v := os.Getenv("GOPILOT_HSTS_PRELOAD"); v != "" {
		cfg.HSTSPreload = ParseBool(v)
	}
	if v := os.Getenv("GOPILOT_TRUSTED_PROXIES"); v != "" {
		cfg.TrustedProxies = SplitCSV(v)
	}
	if v := os.Getenv("GOPILOT_MASTER_PUBLIC_URL"); v != "" {
		cfg.MasterPublicURL = v
	}
	if v := os.Getenv("GOPILOT_AGENT_BINARY_PATH"); v != "" {
		cfg.AgentBinaryPath = expandHome(v)
	}
}

// applyFlags overlays explicitly-set flags (highest precedence).
func applyFlags(cfg *Config, flags map[string]string) {
	if v, ok := flags["web-addr"]; ok && v != "" {
		cfg.WebAddr = v
	}
	if v, ok := flags["agent-addr"]; ok && v != "" {
		cfg.AgentAddr = v
	}
	if v, ok := flags["data-dir"]; ok && v != "" {
		cfg.DataDir = expandHome(v)
	}
	if v, ok := flags["db-dsn"]; ok && v != "" {
		cfg.DBDSN = v
	}
	if v, ok := flags["log-level"]; ok && v != "" {
		cfg.LogLevel = v
	}
	if v, ok := flags["vault-key"]; ok && v != "" {
		cfg.VaultKey = v
	}
	if v, ok := flags["master-url"]; ok && v != "" {
		cfg.MasterURL = v
	}
	if v, ok := flags["master-public-url"]; ok && v != "" {
		cfg.MasterPublicURL = v
	}
	if v, ok := flags["agent-binary-path"]; ok && v != "" {
		cfg.AgentBinaryPath = expandHome(v)
	}
}

// firstSet returns the first non-empty argument.
func firstSet(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func defaultDataDir() string {
	return expandHome(filepath.Join("~", DefaultDataDir))
}

// expandHome replaces a leading ~ with the home directory.
func expandHome(path string) string {
	if !strings.HasPrefix(path, "~") {
		return path
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return path
	}
	if path == "~" {
		return home
	}
	if strings.HasPrefix(path, "~/") {
		return filepath.Join(home, path[2:])
	}
	return path
}

// Atoi is a small helper for parsing numeric env vars with a fallback.
func Atoi(s string, def int) int {
	if s == "" {
		return def
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	return n
}

// ParseBool parses a truthy string. Accepts 1/true/yes/on (case-insensitive).
// Anything else (including "") is false. Used for the hsts_preload flag.
func ParseBool(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// SplitCSV splits a comma-separated string into trimmed, non-empty parts.
// Used for the trusted_proxies config. Returns nil if the input is empty.
func SplitCSV(v string) []string {
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// findAgentBinary locates the Agent that "Add server" uploads: the data
// directory first (an explicit override), then beside the running Master,
// where the installer and the Docker image put it.
func findAgentBinary(dataDir string) string {
	inData := filepath.Join(dataDir, DefaultAgentBinaryName)
	if _, err := os.Stat(inData); err == nil {
		return inData
	}
	if exe, err := os.Executable(); err == nil {
		beside := filepath.Join(filepath.Dir(exe), DefaultAgentBinaryName)
		if _, err := os.Stat(beside); err == nil {
			return beside
		}
	}
	return inData
}
