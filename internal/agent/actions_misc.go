package agent

// actions_misc.go: SSL, database, monitor, security, keep-alive, and
// health actions.
//
// Honesty rules enforced in this file:
//   - Actions that are not implemented return an explicit ERROR naming the
//     limitation; they never return a fabricated success payload.
//   - Every command result is checked; partial failures are surfaced with
//     the real command output.

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"time"
)

// --- SSL ---

// acmeEmailRe validates the ACME account email for certbot. Let's Encrypt
// REJECTS placeholder addresses like admin@gopilot.local (they fail issuance
// at the account-registration step), so the email is now a REQUIRED,
// validated parameter supplied per-issuance by the master.
var acmeEmailRe = regexp.MustCompile(`^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$`)

// sslIssue runs certbot to issue a certificate.
//
// v0.1.1 fix: the email is REQUIRED (previously hardcoded to
// admin@gopilot.local, which Let's Encrypt rejects, so issuance always
// failed). The webroot stays /var/www/html — every nginx template generated
// by GoPilot now ships a ^~ /.well-known/acme-challenge/ location that
// serves that exact directory, so HTTP-01 actually resolves.
func (e *Executor) sslIssue(ctx context.Context, params map[string]any) (any, error) {
	domain := getString(params, "domain")
	email := getString(params, "email")
	if err := validateDomain(domain); err != nil {
		return nil, err
	}
	if !acmeEmailRe.MatchString(email) {
		return nil, fmt.Errorf("a valid ACME account email is required (got %q); set it in Settings \u2192 SSL, then retry issuance", email)
	}
	out, err := runCommand(ctx, "certbot", "certonly", "--webroot", "-w", "/var/www/html",
		"-d", domain, "--non-interactive", "--agree-tos", "-m", email)
	if err != nil {
		return nil, fmt.Errorf("certbot: %w", err)
	}
	return map[string]any{
		"output":    out,
		"cert_path": "/etc/letsencrypt/live/" + domain + "/fullchain.pem",
		"key_path":  "/etc/letsencrypt/live/" + domain + "/privkey.pem",
	}, nil
}

// sslRenew runs certbot renew for a specific domain. certbot itself decides
// whether the cert is due (it renews at <30 days remaining).
func (e *Executor) sslRenew(ctx context.Context, params map[string]any) (any, error) {
	domain := getString(params, "domain")
	if err := validateDomain(domain); err != nil {
		return nil, err
	}
	out, err := runCommand(ctx, "certbot", "renew", "--cert-name", domain)
	if err != nil {
		return nil, fmt.Errorf("certbot renew: %w", err)
	}
	return map[string]any{"output": out}, nil
}

// --- Databases ---

// dbInstall installs a database server package.
func (e *Executor) dbInstall(ctx context.Context, params map[string]any) (any, error) {
	dbType := getString(params, "type")
	switch dbType {
	case "mysql", "postgres", "mongodb", "redis":
	default:
		return nil, fmt.Errorf("invalid db type %q", dbType)
	}
	pkg := map[string]string{
		"mysql":    "mysql-server",
		"postgres": "postgresql",
		"mongodb":  "mongodb-org",
		"redis":    "redis-server",
	}[dbType]
	out, err := runCommand(ctx, "apt-get", "install", "-y", pkg)
	if err != nil {
		return nil, fmt.Errorf("apt install: %w", err)
	}
	return map[string]any{"output": out, "type": dbType}, nil
}

// dbCreate creates a database + user with a strong random password.
//
// Engines (v0.1.1 — all four are REAL now; previously only PostgreSQL was
// implemented and the others returned fake successes):
//   - postgres: psql via sudo -u postgres (every result checked)
//   - mysql:    mysql CLI as root (auth_socket on a default install);
//     CREATE DATABASE + CREATE USER + GRANT, every result checked
//   - mongodb:  mongosh createUser on the sibling DB
//   - redis:    ACL SETUSER (Redis 6+)
//
// C-09: the password is 32 random bytes, base64-URL-encoded (43 chars over
// [A-Za-z0-9_-]). Identifiers are validated against engine-specific regexes
// because CREATE USER/CREATE DATABASE do not accept bind parameters.
func (e *Executor) dbCreate(ctx context.Context, params map[string]any) (any, error) {
	dbType := getString(params, "type")
	name := getString(params, "name")
	username := getString(params, "username")
	switch dbType {
	case "postgres", "mysql", "mongodb", "redis":
	default:
		return nil, fmt.Errorf("invalid db type %q", dbType)
	}
	if !dbNameRegex.MatchString(name) {
		return nil, fmt.Errorf("invalid db name %q", name)
	}
	if !pgUsernameRegex.MatchString(username) {
		return nil, fmt.Errorf("invalid username %q (must match ^[a-z_][a-z0-9_]*$)", username)
	}
	pwBytes := make([]byte, 32)
	if _, err := rand.Read(pwBytes); err != nil {
		return nil, fmt.Errorf("generate password: %w", err)
	}
	password := base64.RawURLEncoding.EncodeToString(pwBytes)

	switch dbType {
	case "postgres":
		out, err := runCommand(ctx, "sudo", "-u", "postgres", "psql", "-c",
			fmt.Sprintf("CREATE DATABASE %s;", name))
		if err != nil {
			return nil, fmt.Errorf("create db: %w", err)
		}
		out2, err := runCommand(ctx, "sudo", "-u", "postgres", "psql", "-c",
			fmt.Sprintf("CREATE USER %s WITH PASSWORD '%s';", username, password))
		if err != nil {
			return nil, fmt.Errorf("create user (database %q was created; drop it manually or retry with a new username): %w", name, err)
		}
		out3, err := runCommand(ctx, "sudo", "-u", "postgres", "psql", "-c",
			fmt.Sprintf("GRANT ALL PRIVILEGES ON DATABASE %s TO %s;", name, username))
		if err != nil {
			return nil, fmt.Errorf("grant privileges (database %q and user %q exist): %w", name, username, err)
		}
		return map[string]any{"output": out + out2 + out3, "password": password}, nil

	case "mysql":
		// On a default Debian/Ubuntu install, mysql root authenticates
		// via auth_socket as the OS root user — which the agent is.
		out, err := runCommand(ctx, "mysql", "-u", "root", "-e",
			fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s` CHARACTER SET utf8mb4;", name))
		if err != nil {
			return nil, fmt.Errorf("create db (is mysql-server installed and running?): %w", err)
		}
		out2, err := runCommand(ctx, "mysql", "-u", "root", "-e",
			fmt.Sprintf("CREATE USER IF NOT EXISTS '%s'@'localhost' IDENTIFIED BY '%s';", username, password))
		if err != nil {
			return nil, fmt.Errorf("create user (database %q was created): %w", name, err)
		}
		out3, err := runCommand(ctx, "mysql", "-u", "root", "-e",
			fmt.Sprintf("GRANT ALL PRIVILEGES ON `%s`.* TO '%s'@'localhost'; FLUSH PRIVILEGES;", name, username))
		if err != nil {
			return nil, fmt.Errorf("grant privileges (database %q and user %q exist): %w", name, username, err)
		}
		return map[string]any{"output": out + out2 + out3, "password": password}, nil

	case "mongodb":
		// mongosh createUser on the sibling DB grants the user access to
		// exactly that database. Single-quoted JS string with the
		// base64-URL password (no quotes in that alphabet, so safe).
		script := fmt.Sprintf(
			"db = db.getSiblingDB('%s'); db.createUser({user: '%s', pwd: '%s', roles: [{role: 'readWrite', db: '%s'}]});",
			name, username, password, name)
		out, err := runCommand(ctx, "mongosh", "--quiet", "--eval", script)
		if err != nil {
			return nil, fmt.Errorf("mongosh createUser (is mongodb installed and running?): %w", err)
		}
		return map[string]any{"output": out, "password": password}, nil

	default: // redis
		// Redis has no named databases; the GoPilot "instance" maps to
		// an ACL user restricted to a key prefix (<name>:*).
		out, err := runCommand(ctx, "redis-cli", "ACL", "SETUSER", username,
			"on", ">"+password, "~"+name+":*", "+@all")
		if err != nil {
			return nil, fmt.Errorf("redis ACL SETUSER (is Redis 6+ installed and running?): %w", err)
		}
		return map[string]any{"output": out, "password": password, "key_prefix": name + ":"}, nil
	}
}

// dbNameRegex accepts postgres-safe database identifiers for db.create /
// db.drop (lowercase letters, digits, underscore; leading letter or
// underscore).
var dbNameRegex = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// osWriteFileSecure writes a file with explicit permissions (used for the
// apt auto-updates config).
func osWriteFileSecure(path string, content []byte, mode os.FileMode) error {
	return os.WriteFile(path, content, mode)
}

// dbDrop drops a database (and optionally its user).
//
// v0.1.1: postgres, mysql, mongodb and redis are all implemented; a
// server-level drop (no name) is an explicit error explaining that package
// removal must be done manually. The master only deletes its rows when the
// agent succeeds.
func (e *Executor) dbDrop(ctx context.Context, params map[string]any) (any, error) {
	confirm := getString(params, "confirm")
	dbType := getString(params, "type")
	name := getString(params, "name")
	username := getString(params, "username")
	if confirm != "YES" {
		return nil, fmt.Errorf("confirm is required (YES)")
	}
	switch dbType {
	case "postgres", "mysql", "mongodb", "redis":
	default:
		return nil, fmt.Errorf("invalid db type %q", dbType)
	}
	if !dbNameRegex.MatchString(name) {
		return nil, fmt.Errorf("a database name is required for db.drop (server-level package removal must be done manually); got %q", name)
	}
	if username != "" && !pgUsernameRegex.MatchString(username) {
		return nil, fmt.Errorf("invalid username %q (must match ^[a-z_][a-z0-9_]*$)", username)
	}

	var outputs string
	switch dbType {
	case "postgres":
		out, err := runCommand(ctx, "sudo", "-u", "postgres", "psql", "-c",
			fmt.Sprintf("DROP DATABASE %s;", name))
		if err != nil {
			return nil, fmt.Errorf("drop db: %w", err)
		}
		outputs = out
		if username != "" {
			out2, err2 := runCommand(ctx, "sudo", "-u", "postgres", "psql", "-c",
				fmt.Sprintf("DROP USER %s;", username))
			if err2 != nil {
				return nil, fmt.Errorf("database %q was dropped but dropping user %q failed: %w", name, username, err2)
			}
			outputs += out2
		}
	case "mysql":
		out, err := runCommand(ctx, "mysql", "-u", "root", "-e",
			fmt.Sprintf("DROP DATABASE IF EXISTS `%s`;", name))
		if err != nil {
			return nil, fmt.Errorf("drop db: %w", err)
		}
		outputs = out
		if username != "" {
			out2, err2 := runCommand(ctx, "mysql", "-u", "root", "-e",
				fmt.Sprintf("DROP USER IF EXISTS '%s'@'localhost'; FLUSH PRIVILEGES;", username))
			if err2 != nil {
				return nil, fmt.Errorf("database %q was dropped but dropping user %q failed: %w", name, username, err2)
			}
			outputs += out2
		}
	case "mongodb":
		script := fmt.Sprintf("db = db.getSiblingDB('%s'); db.dropDatabase();", name)
		out, err := runCommand(ctx, "mongosh", "--quiet", "--eval", script)
		if err != nil {
			return nil, fmt.Errorf("mongosh dropDatabase: %w", err)
		}
		outputs = out
		if username != "" {
			// Drop the user from the admin DB.
			script2 := fmt.Sprintf("db = db.getSiblingDB('admin'); db.dropUser('%s');", username)
			out2, err2 := runCommand(ctx, "mongosh", "--quiet", "--eval", script2)
			if err2 != nil {
				return nil, fmt.Errorf("database %q was dropped but dropping user %q failed: %w", name, username, err2)
			}
			outputs += out2
		}
	default: // redis
		if username == "" {
			return nil, fmt.Errorf("redis drops operate on ACL users; a username is required")
		}
		out, err := runCommand(ctx, "redis-cli", "ACL", "DELUSER", username)
		if err != nil {
			return nil, fmt.Errorf("redis ACL DELUSER: %w", err)
		}
		outputs = out
	}
	return map[string]any{"output": outputs, "dropped": name}, nil
}

// --- Monitor ---

// errMetricsRequiresLinux is returned by monitor.collect on non-Linux
// platforms (see metrics_stub.go). Defined here, outside the build-tagged
// files, so both builds see the same sentinel.
var errMetricsRequiresLinux = errors.New("monitoring requires linux")

// monitorCollect reads the real /proc (and statfs(2)) and returns the
// machine's actual metrics. The collectors live in metrics_linux.go (Linux)
// and metrics_stub.go (everything else, which fails loudly instead of
// inventing numbers). The response keys are the wire contract parsed by the
// Master's internal/monitor service — see the comment at the top of
// metrics_linux.go.
func (e *Executor) monitorCollect(ctx context.Context, params map[string]any) (any, error) {
	return collectMetrics(ctx)
}

// --- Security ---

// securityUFW toggles the firewall.
//
// Fixes:
//   - `ufw enable` is run with --force (plain enable prompts for
//     confirmation on stdin, which would hang the agent's non-interactive
//     command).
//   - Before enabling, SSH (22/tcp) is explicitly allowed, so the operator
//     is not locked out. The preview text now says exactly that instead of
//     the old wishful "except 22".
func (e *Executor) securityUFW(ctx context.Context, params map[string]any) (any, error) {
	enabled, _ := params["enabled"].(bool)
	preview, _ := params["preview"].(bool)
	if preview {
		if enabled {
			return map[string]any{"preview": "will run: ufw allow 22/tcp, then ufw --force enable. All ports except SSH (22/tcp) will be closed."}, nil
		}
		return map[string]any{"preview": "will run: ufw --force disable. All ports will be open."}, nil
	}
	if enabled {
		// Allow SSH FIRST; if this fails, refuse to enable so the operator
		// cannot be locked out by an interactive prompt or a ufw error.
		out, err := runCommand(ctx, "ufw", "allow", "22/tcp")
		if err != nil {
			return nil, fmt.Errorf("ufw allow 22/tcp (refusing to enable without an SSH rule): %w", err)
		}
		out2, err := runCommand(ctx, "ufw", "--force", "enable")
		if err != nil {
			return nil, fmt.Errorf("ufw enable: %w", err)
		}
		return map[string]any{"output": out + out2}, nil
	}
	out, err := runCommand(ctx, "ufw", "--force", "disable")
	if err != nil {
		return nil, fmt.Errorf("ufw disable: %w", err)
	}
	return map[string]any{"output": out}, nil
}

// securityPort opens or closes a single port.
func (e *Executor) securityPort(ctx context.Context, params map[string]any) (any, error) {
	port := getInt(params, "port")
	protocol := getString(params, "protocol")
	action := getString(params, "action")
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid port %d", port)
	}
	if protocol != "tcp" && protocol != "udp" {
		return nil, fmt.Errorf("invalid protocol %q", protocol)
	}
	ufwAction := "allow"
	if action == "close" {
		ufwAction = "deny"
	}
	out, err := runCommand(ctx, "ufw", ufwAction, fmt.Sprintf("%d/%s", port, protocol))
	if err != nil {
		return nil, fmt.Errorf("ufw: %w", err)
	}
	return map[string]any{"output": out}, nil
}

// securitySSHPort changes the SSH port in /etc/ssh/sshd_config for real
// (see actions_security_ssh.go) and arms a 5-minute rollback timer: unless
// security.rollback-confirm arrives in time, the config is restored and
// sshd restarted, so a lost connection cannot permanently lock the operator
// out.
func (e *Executor) securitySSHPort(ctx context.Context, params map[string]any) (any, error) {
	newPort := getInt(params, "new_port")
	confirm := getString(params, "confirm")
	if newPort < 1 || newPort > 65535 || newPort == 22 {
		return nil, fmt.Errorf("invalid SSH port %d", newPort)
	}
	// Open the new port in UFW before changing the config (best-effort: some
	// hosts do not use ufw at all).
	_, _ = runCommand(ctx, "ufw", "allow", fmt.Sprintf("%d/tcp", newPort))
	deadline, err := applySSHConfigChange(ctx, "Port", fmt.Sprintf("%d", newPort), confirm == "YES")
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"ok":          true,
		"new_port":    newPort,
		"rollback_at": deadline.Format(time.RFC3339),
		"message":     "SSH port changed; confirm within 5 minutes or the change is reverted",
	}, nil
}

// securityRootPasswordLogin toggles PermitRootLogin in /etc/ssh/sshd_config
// for real, with the same 5-minute rollback timer as security.ssh-port.
func (e *Executor) securityRootPasswordLogin(ctx context.Context, params map[string]any) (any, error) {
	enabled, _ := params["enabled"].(bool)
	confirm := getString(params, "confirm")
	value := "no"
	if enabled {
		value = "yes"
	}
	deadline, err := applySSHConfigChange(ctx, "PermitRootLogin", value, confirm == "YES")
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"ok":                true,
		"permit_root_login": enabled,
		"rollback_at":       deadline.Format(time.RFC3339),
		"message":           "PermitRootLogin changed; confirm within 5 minutes or the change is reverted",
	}, nil
}

// securityRollbackConfirm confirms a pending SSH config change: the backup
// is kept but the 5-minute auto-revert is cancelled.
func (e *Executor) securityRollbackConfirm(ctx context.Context, params map[string]any) (any, error) {
	pending, err := confirmSSHConfigChange()
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "had_pending": pending}, nil
}

// securityFail2Ban starts/stops fail2ban. Errors are surfaced; a host
// without fail2ban installed reports the real systemctl failure.
func (e *Executor) securityFail2Ban(ctx context.Context, params map[string]any) (any, error) {
	enabled, _ := params["enabled"].(bool)
	action := "stop"
	if enabled {
		action = "start"
	}
	out, err := runCommand(ctx, "systemctl", action, "fail2ban")
	if err != nil {
		return nil, fmt.Errorf("fail2ban %s: %w", action, err)
	}
	return map[string]any{"ok": true, "output": out}, nil
}

// securityAutoUpdates enables unattended security upgrades by installing the
// package AND writing /etc/apt/apt.conf.d/20auto-upgrades with the two
// standard periodic settings — a real, verifiable effect. Disabling writes
// zeros. Errors are surfaced.
func (e *Executor) securityAutoUpdates(ctx context.Context, params map[string]any) (any, error) {
	enabled, _ := params["enabled"].(bool)
	if enabled {
		out, err := runCommand(ctx, "apt-get", "install", "-y", "unattended-upgrades")
		if err != nil {
			return nil, fmt.Errorf("apt install unattended-upgrades: %w", err)
		}
		_ = out
	}
	val := "0"
	if enabled {
		val = "1"
	}
	content := fmt.Sprintf("APT::Periodic::Update-Package-Lists \"%s\";\nAPT::Periodic::Unattended-Upgrade \"%s\";\n", val, val)
	if err := osWriteFileSecure("/etc/apt/apt.conf.d/20auto-upgrades", []byte(content), 0644); err != nil {
		return nil, fmt.Errorf("write 20auto-upgrades: %w", err)
	}
	return map[string]any{"ok": true, "auto_updates": enabled}, nil
}

// --- Keep-Alive ---

// keepaliveRun runs the keep-alive job's CPU duty-cycle load, targeting the
// requested 25-30% total CPU. It runs at nice 19, enforces the hard max
// runtime, and stops as soon as ctx is cancelled (master abort, agent
// shutdown, or the user disabling the toggle).
//
// Duty cycling: each 10s window burns CPU for target_cpu_pct% of the window
// and sleeps the remainder, which approximates the target CPU load without
// ever pinning all cores. The burn process is `yes > /dev/null` under
// `nice -n 19`.
//
// SECURITY: this uses bash -c with a FIXED CONSTANT command string
// ("yes > /dev/null") — the classic `yes > /dev/null` burner, which cannot be
// expressed as an exec argument array without a shell redirect. The string is
// NOT user-controlled: the only inputs (duration_minutes, target_cpu_pct)
// are validated integers that parameterize the loop timing, never the
// command.
func (e *Executor) keepaliveRun(ctx context.Context, params map[string]any) (any, error) {
	durationMin := getInt(params, "duration_minutes")
	targetCPU := getInt(params, "target_cpu_pct")
	if durationMin < 1 || durationMin > 30 {
		return nil, fmt.Errorf("duration_minutes must be 1-30")
	}
	if targetCPU < 25 || targetCPU > 30 {
		return nil, fmt.Errorf("target_cpu_pct must be 25-30")
	}
	start := time.Now()
	deadline := start.Add(time.Duration(durationMin) * time.Minute)

	// Duty-cycle window and burn slice. e.g. target 25% -> burn 2.5s,
	// sleep 7.5s per 10s window; target 30% -> 3s burn, 7s sleep.
	const window = 10 * time.Second
	burn := time.Duration(float64(window) * float64(targetCPU) / 100.0)
	if burn <= 0 {
		burn = time.Second // degenerate target; still visibly run
	}

	windows := 0
	for {
		if ctx.Err() != nil {
			break
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		// Don't overshoot the deadline on the final partial window.
		runFor := burn
		if remaining < runFor {
			runFor = remaining
		}
		// Burn: `nice -n 19 bash -c "yes > /dev/null"` (constant
		// string — NOT built from user input; see the SECURITY note
		// above), killed by a sub-context after runFor.
		burnCtx, cancel := context.WithTimeout(ctx, runFor)
		cmd := exec.CommandContext(burnCtx, "nice", "-n", "19", "bash", "-c", "yes > /dev/null")
		_ = cmd.Run() // exit error from the timeout kill is expected
		cancel()
		windows++

		// Sleep the remainder of the window (cancellable, capped at
		// the deadline so we never run past duration_minutes).
		sleepFor := window - runFor
		if maxSleep := time.Until(deadline); sleepFor > maxSleep {
			sleepFor = maxSleep
		}
		if sleepFor > 0 {
			select {
			case <-ctx.Done():
			case <-time.After(sleepFor):
			}
		}
	}

	ranFor := time.Since(start).Seconds()
	return map[string]any{
		"ok":          true,
		"started":     start.Format(time.RFC3339),
		"duration":    ranFor,
		"ran_for_sec": int(ranFor), // whole seconds actually spent
		"target":      targetCPU,
		"windows":     windows,
		"message":     "Keep-Alive check completed at " + time.Now().Format(time.RFC3339),
	}, nil
}

// --- Health ---

// healthCheck hits a URL and returns the status.
//
// H-13: the URL must match healthURLRegex — only http://127.0.0.1:<port> —
// so the master can only ask the agent to probe its OWN loopback services
// (SSRF to cloud metadata / internal networks is blocked).
func (e *Executor) healthCheck(ctx context.Context, params map[string]any) (any, error) {
	url := getString(params, "url")
	if url == "" {
		return nil, fmt.Errorf("url is required")
	}
	if !healthURLRegex.MatchString(url) {
		return nil, fmt.Errorf("invalid url %q (must be http://127.0.0.1:<port>[/path]; SSRF blocked)", url)
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return map[string]any{"ok": false, "error": err.Error()}, nil
	}
	defer resp.Body.Close()
	return map[string]any{"ok": resp.StatusCode < 400, "status": resp.StatusCode, "url": url}, nil
}

// ping is a no-op.
func (e *Executor) ping(ctx context.Context, params map[string]any) (any, error) {
	return map[string]any{"pong": true}, nil
}
