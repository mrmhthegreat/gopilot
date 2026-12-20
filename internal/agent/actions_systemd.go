package agent

// actions_systemd.go: systemd service management.
//
// v0.1.1: systemd.write-unit no longer accepts raw unit content. The C-08
// directive denylist used to reject ANY ExecStart= in caller content —
// including the deploy wizards' templates, which meant every unit write
// failed end-to-end. The agent now CONSTRUCTS the [Service] stanza itself
// from small validated fields (exec, workdir, env_file, read_write_paths,
// description) and still prepends its own hardening stanza, so a malicious
// master can never smuggle in User=/ExecStart=/ProtectSystem=false lines.
//
// v0.1.3 (review round 4): the exec line must start with "/" or an ASCII
// letter. systemd treats a leading "+", "!", "@", "-" or ":" as a special
// Exec prefix — "+" runs the command with full privileges and ignores
// User=/Group= and the sandbox stanza below, i.e. the project would run as
// root. The master enforces the same rule (deploy.validateStartCommand);
// this is the agent-side defense in depth.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var unitNameRe = regexp.MustCompile(`^[a-zA-Z0-9@_.-]+\.service$`)

// systemdUnitNameReStrict is the stricter validator used by systemd.write-unit.
// It restricts unit basenames to lowercase alphanumerics plus -_.@ (the set
// that is also safe to embed in a per-project system username and a file
// path) and forbids leading dots, slashes, traversal, etc.
var systemdUnitNameReStrict = regexp.MustCompile(`^[a-z0-9][a-z0-9@_.-]*\.service$`)

// execLineRe validates the `exec` param of systemd.write-unit: a single
// line of printable ASCII, max 512 bytes. The "%" specifier check is done
// separately in code because Go's regexp (RE2) has no character-class
// intersection to express "printable minus %".
var execLineRe = regexp.MustCompile(`^[\x20-\x7e]{1,512}$`)

// systemdControl returns a handler for systemctl start/stop/restart.
func (e *Executor) systemdControl(action string) ActionHandler {
	return func(ctx context.Context, params map[string]any) (any, error) {
		unit := getString(params, "unit")
		if !unitNameRe.MatchString(unit) {
			return nil, fmt.Errorf("invalid unit name %q", unit)
		}
		out, err := runCommand(ctx, "systemctl", action, unit)
		if err != nil {
			return nil, fmt.Errorf("systemctl %s %s: %w", action, unit, err)
		}
		return map[string]any{"output": out}, nil
	}
}

// systemdWriteUnit writes a hardened systemd unit file under
// /etc/systemd/system/gopilot-<name>.service and reloads the daemon.
//
// C-08: this handler used to accept arbitrary `content`, a direct root-RCE
// vector. The v0.1.1 API takes structured, validated fields instead:
//
//   - name        unit basename (validated; forced into the gopilot- namespace)
//   - exec        the ExecStart line (single printable line, no % specifiers)
//   - workdir     WorkingDirectory (must pass validatePath)
//   - env_file    EnvironmentFile (optional; must pass validatePath; the "-"
//     prefix systemd "file may be missing" marker is added here)
//   - read_write_paths  optional list; each must pass validatePath
//   - description optional single-line Description (control chars stripped)
//
// The agent builds the ENTIRE unit text: hardening stanza first, then the
// caller's fields. Callers cannot inject User=/Group=/ExecStart*=/
// ProtectSystem= or any other directive — everything is templated here.
func (e *Executor) systemdWriteUnit(ctx context.Context, params map[string]any) (any, error) {
	name := getString(params, "name")
	if !systemdUnitNameReStrict.MatchString(name) {
		return nil, fmt.Errorf("invalid unit name %q (must match ^[a-z0-9][a-z0-9@_.-]*\\.service$)", name)
	}
	exec := getString(params, "exec")
	if !execLineRe.MatchString(exec) || strings.Contains(exec, "%") {
		return nil, fmt.Errorf("invalid exec line %q (single printable line, max 512 bytes, no '%%' specifiers)", exec)
	}
	// v0.1.3: reject the systemd special Exec prefixes and any first
	// character that is not a command (see the package comment).
	// execLineRe guarantees a non-empty string, so exec[0] is safe.
	switch exec[0] {
	case '+', '!', '@', '-', ':':
		return nil, fmt.Errorf("invalid exec line %q (leading %q is a systemd Exec prefix: '+' would run the command as root with the sandbox disabled)", exec, string(exec[0]))
	}
	if c := exec[0]; c != '/' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
		return nil, fmt.Errorf("invalid exec line %q (must begin with an absolute path or a simple command name)", exec)
	}
	workdir := getString(params, "workdir")
	if workdir == "" {
		return nil, fmt.Errorf("workdir is required")
	}
	if err := validatePath(workdir); err != nil {
		return nil, fmt.Errorf("workdir: %w", err)
	}
	description := sanitizeUnitText(getString(params, "description"), 160)
	if description == "" {
		description = "GoPilot managed unit " + name
	}

	// env_file is optional; validate it when present.
	envFile := getString(params, "env_file")
	if envFile != "" {
		if err := validateManagedPath(envFile); err != nil {
			return nil, fmt.Errorf("env_file: %w", err)
		}
	}

	// read_write_paths is an optional string array; validate every entry.
	readWrite := []string{}
	if raw, ok := params["read_write_paths"].([]any); ok {
		for _, p := range raw {
			s, ok := p.(string)
			if !ok {
				return nil, fmt.Errorf("read_write_paths must be strings")
			}
			if err := validatePath(s); err != nil {
				return nil, fmt.Errorf("read_write_paths: %w", err)
			}
			readWrite = append(readWrite, s)
		}
	}

	// Derive the project name from the caller's unit name: strip the
	// .service suffix and any "gopilot-" prefix so the final on-disk unit
	// name is always /etc/systemd/system/gopilot-<project>.service.
	base := strings.TrimSuffix(name, ".service")
	base = strings.TrimPrefix(base, "gopilot-")
	if base == "" {
		return nil, fmt.Errorf("invalid unit name %q (empty project after normalization)", name)
	}
	finalUnitName := "gopilot-" + base + ".service"
	unitPath := filepath.Join("/etc/systemd/system", finalUnitName)

	// Build the unit text. The hardening stanza runs FIRST so its
	// User=/Group= directives always win.
	var b strings.Builder
	b.WriteString("[Unit]\n")
	fmt.Fprintf(&b, "Description=%s\n", description)
	b.WriteString("After=network.target\n\n")

	b.WriteString("[Service]\n")
	b.WriteString("Type=simple\n")
	// HARDENING (prepended section — callers have no way to override these).
	fmt.Fprintf(&b, "User=gopilot-%s\n", base)
	fmt.Fprintf(&b, "Group=gopilot-%s\n", base)
	b.WriteString("NoNewPrivileges=true\n")
	b.WriteString("ProtectSystem=strict\n")
	b.WriteString("ProtectHome=true\n")
	b.WriteString("PrivateTmp=true\n")
	// Caller-controlled fields, all validated above.
	fmt.Fprintf(&b, "WorkingDirectory=%s\n", workdir)
	if envFile != "" {
		// "-" prefix: apps without env vars (empty .env) still start.
		fmt.Fprintf(&b, "EnvironmentFile=-%s\n", envFile)
	}
	if len(readWrite) > 0 {
		// ProtectSystem=strict makes the whole FS read-only except
		// /dev, /proc, /sys; ReadWritePaths reopens exactly the
		// project tree (previously the app could not write at all).
		fmt.Fprintf(&b, "ReadWritePaths=%s\n", strings.Join(readWrite, " "))
	}
	fmt.Fprintf(&b, "ExecStart=%s\n", exec)
	b.WriteString("Restart=on-failure\n\n")

	b.WriteString("[Install]\nWantedBy=multi-user.target\n")

	if err := os.WriteFile(unitPath, []byte(b.String()), 0644); err != nil {
		return nil, fmt.Errorf("write unit: %w", err)
	}
	if _, err := runCommand(ctx, "systemctl", "daemon-reload"); err != nil {
		return nil, fmt.Errorf("daemon-reload: %w", err)
	}
	return map[string]any{"unit_path": unitPath}, nil
}

// sanitizeUnitText strips everything that could turn a single-line unit
// directive into two directives: control characters, newlines, leading
// whitespace, and the %-specifiers systemd would expand.
func sanitizeUnitText(s string, max int) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r < 0x20 || r == 0x7f:
			// dropped
		case r == '%':
			// dropped: systemd specifier
		default:
			b.WriteRune(r)
		}
	}
	out := strings.TrimSpace(b.String())
	if len(out) > max {
		out = out[:max]
	}
	return out
}

// systemdAddUser creates a per-project unprivileged system user.
func (e *Executor) systemdAddUser(ctx context.Context, params map[string]any) (any, error) {
	name := getString(params, "name")
	if !safeNameRegex.MatchString(name) {
		return nil, fmt.Errorf("invalid user name %q", name)
	}
	// useradd with --system (no login shell), --no-create-home, --shell /usr/sbin/nologin.
	out, err := runCommand(ctx, "useradd", "--system", "--no-create-home",
		"--shell", "/usr/sbin/nologin", "--home", "/var/lib/gopilot/projects/"+name, name)
	if err != nil {
		// If the user already exists, that's fine.
		return map[string]any{"output": out, "exists": true}, nil
	}
	return map[string]any{"output": out, "created": true}, nil
}
