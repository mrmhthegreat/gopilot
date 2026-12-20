package config

// loadFile loads a YAML config file. To keep this package dependency-free in
// we support a minimal "key: value" line format (good enough for the
// common case). A full YAML parser can be added in a later milestone without
// changing the Config struct.
//
// The file format is:
//   web_addr: ":8443"
//   agent_addr: ":8444"
//   data_dir: "~/.gopilot"
//   db_dsn: ""
//   log_level: "info"
//   vault_key: ""
//   master_url: ""
//   master_public_url: "https://master.example.com:8444"  # agent-facing URL written by the SSH bootstrapper
//   agent_binary_path: "~/.gopilot/gopilot-agent"          # gopilot-agent binary the SSH bootstrapper uploads
//   hsts_preload: "1"            # M-05 fix: enable HSTS preload directive
//   trusted_proxies: "10.0.0.0/8,192.168.0.0/16"  # H-09 fix

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

func loadFile(cfg *Config, path string) error {
	f, err := os.Open(path) // #nosec G703 -- path comes from the -config-file flag set by the local operator, not from any request
	if err != nil {
		return err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Split on the first colon.
		idx := strings.Index(line, ":")
		if idx < 0 {
			continue // ignore malformed lines
		}
		key := strings.TrimSpace(line[:idx])
		val := strings.TrimSpace(line[idx+1:])
		// Strip surrounding quotes if present.
		val = strings.Trim(val, `"'`)
		if err := applyKey(cfg, key, val); err != nil {
			return err
		}
	}
	return scanner.Err()
}

// applyKey sets a single config field from a string key/value pair.
func applyKey(cfg *Config, key, val string) error {
	switch key {
	case "web_addr":
		cfg.WebAddr = val
	case "agent_addr":
		cfg.AgentAddr = val
	case "data_dir":
		cfg.DataDir = expandHome(val)
	case "db_dsn":
		cfg.DBDSN = val
	case "log_level":
		cfg.LogLevel = val
	case "vault_key":
		cfg.VaultKey = val
	case "master_url":
		cfg.MasterURL = val
	case "master_public_url":
		cfg.MasterPublicURL = val
	case "agent_binary_path":
		cfg.AgentBinaryPath = expandHome(val)
	case "hsts_preload":
		cfg.HSTSPreload = ParseBool(val)
	case "trusted_proxies":
		cfg.TrustedProxies = SplitCSV(val)
	default:
		// Unknown keys are ignored, not fatal, so the file can grow.
		return nil
	}
	return nil
}

// ensure the fmt import is used (for future richer error messages).
var _ = fmt.Sprintf
