# GoPilot Architecture

## 1. Overview

GoPilot has three binaries and a web UI:

```
  +-----------+  HTTPS/WSS :8443  +---------+  mTLS :8444 (outbound)  +-------+   exec    +------------------+
  | Browser   |------------------>|         |------------------------->|       |--------->| Nginx, Docker,   |
  | (Web UI)  |                   | Master  |                          | Agent |          | DBs, files,      |
  +-----------+                   |         |<-------------------------|       |          | logs, etc.       |
                                  |  :8443  |   heartbeats, events     +-------+          +------------------+
  +-----------+  HTTPS :8443      |  :8444  |                             |
  | CLI       |------------------>|         |                             | sandboxed
  | (gopilot) |                   +---------+                             | build worker
  +-----------+                       |                                    | (per-project
                                      | reads/writes                       |  unprivileged
                                      v                                    |  user)
                              +---------------+
                              | SQLite/PG DB  |
                              | Vault         |
                              | Audit Journal |
                              | Internal CA   |
                              +---------------+
```

- **Master:** Single Go binary. Two listeners: `:8443` (web/API/WebSockets, HTTPS) and `:8444` (Agent mTLS, direct, no proxy). Holds the DB, vault, internal CA, and audit journal.
- **Agent:** Lightweight Go binary on each managed server. Connects **outbound** to `:8444` over mTLS. Generates its own keypair (CSR flow). Split into a privileged core and a sandboxed build worker. Executes **typed actions only**.
- **CLI (`gopilot`):** Cobra-based. Token in OS keyring (fallback: encrypted file). `gopilot server ssh` is Admin-only.

---

## 2. Component Design

### 2.1 Master

**Packages (internal/):**

| Package | Responsibility |
|---|---|
| `config` | Config loading (flag > env `GOPILOT_` > file > defaults) |
| `server` | Gin server, two listeners (`:8443`, `:8444`), middleware, graceful shutdown |
| `auth` | Registration (setup token), login, 2FA, JWT, refresh tokens, brute-force (capped), roles |
| `vault` | Envelope encryption, master key, **sealed/unsealed state** |
| `audit` | Hash-chained append-only journal |
| `ca` | Internal CA (Ed25519), CSR signing, CRL |
| `proto` | Message types, Ed25519 command signing, **persisted nonce** verification |
| `agenthub` | Manages Agent connections on `:8444`, routes commands |
| `nginx`, `ssl`, `deploy`, `docker`, `database`, `files`, `logs`, `backup`, `monitor`, `security`, `keepalive` | Domain logic; each builds typed actions for the Agent |

**Master data stores:**
- **Main DB:** SQLite (default) or PostgreSQL. Users, servers, projects, audit, vault entries, CA state, signing keys.
- **Metrics DB:** Separate SQLite file.
- **Vault:** Encrypted secrets in the main DB. Master key in memory only when unsealed.

**Master first-run sequence:**
1. Generate internal CA (Ed25519), stored encrypted in the vault.
2. Generate Master TLS cert (signed by CA) for both `:8443` and `:8444`.
3. Generate the **one-time setup token**, print to stdout, write to `~/.gopilot/setup-token` (mode 0600).
4. Start sealed. The web UI serves only `/api/admin/vault/unseal` and `/healthz` until unsealed.
5. Operator unseals (passphrase or `GOPILOT_VAULT_KEY`).
6. Start `:8443` (web/API) and `:8444` (Agent mTLS).
7. First admin registers using the setup token (or `gopilot-master init-admin` was used).

### 2.2 Agent (privileged core + sandboxed build worker)

**Fix:** The Agent is split into two processes:

```
  +-----------------------------------+
  | Agent privileged core (root)      |
  | - mTLS connection to Master :8444 |
  | - Ed25519 signature verification  |
  | - persisted nonce store           |
  | - command dispatch                |
  | - systemd unit management         |
  | - network/firewall actions        |
  +-----------------------------------+
        |  spawn per-project
        v
  +-----------------------------------+
  | Build worker (per-project user)   |
  | - runs git.clone, pip.install,    |
  |   npm.install, cargo.build,       |
  |   go.build, composer.install      |
  | - NoNewPrivileges, ProtectSystem, |
  |   PrivateTmp, RestrictNamespaces  |
  | - drops to per-project user       |
  +-----------------------------------+
        |  systemd unit
        v
  +-----------------------------------+
  | App runtime (per-project user)    |
  | - the deployed app itself         |
  | - systemd-hardened service unit   |
  +-----------------------------------+
```

- **Privileged core:** runs as root (or a dedicated `gopilot` user with specific capabilities). Handles network, signature verification, systemd. It does **not** run build/app code.
- **Build worker:** a short-lived child process the core spawns for build/deploy actions. It drops to the **per-project unprivileged user** (e.g., `gopilot-mysite`) before executing any build tool. systemd hardening (NoNewPrivileges=yes, ProtectSystem=strict, PrivateTmp=yes, RestrictNamespaces=yes, RestrictSUIDSGID=yes) is applied to both the worker and the app's runtime unit.
- **App runtime:** the deployed app runs as the same per-project user under a systemd unit generated by the Agent. The unit has the same hardening. It is not root.
- **Per-project users:** created by the Agent via the `systemd.add-user` typed action (validated `name` regex). One user per project. The user has no shell, no password, only a home dir under `/var/lib/gopilot/projects/<name>/`.

**Agent does NOT:**
- Listen on any inbound port.
- Accept shell strings.
- Run build/app code as root.
- Trust the Master blindly (verifies signatures).
- Hold Master secrets.
- Communicate with other Agents.
- Retain its private key anywhere but locally (CSR flow).

### 2.3 CLI

**Structure:**
```
gopilot login [--master URL]
gopilot logout
gopilot server list
gopilot server add --ip X --key ~/.ssh/id_rsa [--name N] [--port 22] [--user root]
gopilot server use <name|id>
gopilot server ssh <name|id>          # Admin-only; short-lived token
gopilot server remove <name|id>       # requires --confirm "YES"
gopilot site list | create | delete | reload
gopilot deploy <project> [--rollback]
gopilot audit list | verify
...
```

**CLI auth:**
- `gopilot login` prompts for Master URL, username, password, 2FA code.
- Master returns a scoped API token.
- **Token stored in the OS keyring** (`zalando/go-keyring`: libsecret on Linux, Keychain on macOS, Credential Manager on Windows).
- Fallback when no keyring is available: encrypted file `~/.gopilot/token` (mode 0600), documented as obfuscation rather than strong protection.
- `GOPILOT_TOKEN` env var for CI (documented as less safe).
- Token revocable from the UI.

---

## 3. Transport Security

### 3.1 Browser/CLI to Master (web/API, :8443)

- HTTPS only, TLS 1.3.
- Master self-signed TLS cert (signed by internal CA) by default. Operator shown the CA fingerprint (TOFU).
- Optional Let's Encrypt cert for the Master's own domain (opt-in; requires public port 80 for HTTP-01 — see 5.7).
- HSTS: `max-age=63072000; includeSubDomains` by default. `preload` is **opt-in** (off by default; risky on IP:8443).

### 3.2 Agent to Master (:8444, separate listener, no proxy)

- The Agent connects outbound to `:8444` over WSS.
- `:8444` is a **separate listener** that performs mTLS directly. It is **never** behind a TLS-terminating proxy.
- An optional Nginx/Caddy proxy in front of `:8443` (web/API) is supported, but it **must not** proxy `:8444` or `/agent`. The proxy config rejects `/agent` (`location /agent { return 444; }`).
- mTLS: Agent presents its client cert (per-server, CA-signed). Master verifies against CA + CRL.
- Master verifies Agent identity: cert CN/SAN = server UUID.
- **Command signing**: every command is Ed25519-signed with nonce + timestamp. Agent verifies signature against pinned public key, checks timestamp (±60s), checks the **persisted nonce store**.
- No AES-GCM stacking on mTLS.
- Cert rotation: 24h nominal, 72h grace if Master unreachable (section 5.6).

### 3.3 Internal CA

- Ed25519, generated on first run. Private key in the vault.
- Signs Master TLS cert and Agent client certs (via CSR).
- CRL checked on every Agent connection.

### 3.4 Command Signing, Nonces, Replay Protection

```
Command {
  server_id:     string
  command_id:    string
  action:        string
  params:        map<string,any>   // validated against the action's schema
  nonce:         string            // random 128-bit hex
  timestamp:     int64             // unix seconds
  key_id:        string            // which signing key (for rotation overlap)
  signature:     []byte            // Ed25519 over canonical encoding
}
```

- **Canonical encoding:** JSON with sorted keys, no whitespace.
- **Persisted nonce store (Agent-side):** `/var/lib/gopilot/nonces.db`, table `seen_nonces(nonce TEXT PRIMARY KEY, ts INTEGER)`. On every command, the Agent checks the store and inserts the nonce. Pruned to 2× the replay window (120s) on each write. **Agent restart does not reopen the replay window.**
- **Session counter (defense against nonce-store rollback):** the Agent also maintains a monotonic counter in a separate file (`/var/lib/gopilot/session-counter`), incremented on each accepted command. The Master includes the expected next counter value in each command. A rollback of the nonce store (e.g., restoring an old copy) is detected because the counter won't match.
- **Why Ed25519:** Agents hold only the public key. Compromising an Agent yields no signing capability. (The "non-repudiation" framing is dropped as irrelevant.)

### 3.5 Signing-Key Rotation

- `signing_keys` table: `id, public_key, private_key_wrapped, created_at, retired_at, status`.
- Rotation is an Admin action (`POST /api/admin/signing-keys/rotate`), 2FA-gated.
- On rotation: new keypair generated; old key retired; both public keys delivered to Agents on next cert handshake; Agents accept both for 7 days, then only the new.
- The command's `key_id` field tells the Agent which key verified the signature.

### 3.6 Cert Grace Period

- Agent certs: 24h nominal.
- If Master unreachable, Agent continues for 72h using its last-known-good cert and last-known signing public key(s).
- During grace: local autonomous functions (monitoring, keep-alive, scheduled backups) continue; new commands that require a fresh signing key are refused (the Agent logs "Master unreachable, refusing command").
- After 72h: degraded mode (local functions only).

---

## 4. Authentication and Sessions

### 4.1 Registration (setup token)

- First admin registration requires a **one-time setup token**.
- The token is printed to stdout at first start and written to `~/.gopilot/setup-token` (mode 0600).
- Single-use, 15-min expiry.
- `POST /api/auth/register` checks: (a) no admin exists, AND (b) valid setup token. Both must hold.
- Alternatively, `gopilot-master init-admin` creates the admin locally (no HTTP).
- Once an admin exists, registration is closed.

### 4.2 Login

1. `POST /api/auth/login` with `{username, password, totp?}`.
2. Brute-force checks (per-account capped backoff, per-IP block).
3. Argon2id password verification (constant-time).
4. If 2FA enabled: verify TOTP, or return `202` with a challenge token.
5. Issue JWT (15 min) + refresh token (rotating, reuse detection).
6. Cookies: `HttpOnly; Secure; SameSite=Strict`.
7. CSRF token in response body; expected as `X-CSRF-Token` header on state-changing requests.

### 4.3 JWT and Refresh Tokens

- JWT: EdDSA (Ed25519). Claims: `sub, role, exp (15min), iat, jti`. Signing key in vault.
- Refresh: random 256-bit, SHA-256 hashed in DB, rotating, reuse detection (chain revoked on double-use).

### 4.4 2FA TOTP and Recovery Codes

- TOTP secret: 20+ bytes base32, encrypted at rest (vault data key).
- **Recovery codes: 10 codes, 16 chars base32 (≈80 bits), Argon2id-hashed with per-code salt.** Shown once.
- TOTP replay protection: last used timestep tracked.

### 4.5 Brute-Force (capped backoff)

- Per-account: exponential backoff 1s, 2s, 4s, ... **capped at 15 min**. Resets on success.
- Per-IP: 5 failures → 30-min block. IP-based, so the real admin (different IP) is unaffected.
- `X-Forwarded-For` trusted only from configured proxies.
- Fail2Ban via structured log file + sample `jail.conf`.

### 4.6 Roles

| Role | Permissions |
|---|---|
| **Admin** | Everything: web terminal, server delete, user mgmt, vault mgmt, `gopilot server ssh`, signing-key rotation, vault seal/unseal, security panel. |
| **Developer** | Everything except: delete server, delete project, web terminal, `gopilot server ssh`, user mgmt, vault mgmt, security panel, signing-key rotation, vault seal/unseal. |
| **Viewer** | Read-only: dashboards, logs, metrics, audit. |

Server-side enforcement on every endpoint.

### 4.7 CLI / API Tokens

- Scoped (per-server, per-action, read-only). SHA-256 hashed. Shown once. Revocable.
- CLI storage: **OS keyring** preferred (`zalando/go-keyring`). Encrypted file fallback (documented as obfuscation).
- `GOPILOT_TOKEN` env for CI (documented as less safe).

---

## 5. Agent Enrollment (CSR flow)

### 5.1 Bootstrap

1. Admin: "+ Add Server" → enter IP, SSH port, user, SSH key (or one-time password).
2. Master SSH-connects, verifies host key (TOFU, fingerprint shown).
3. Master installs Agent binary + systemd unit via SSH.
4. Master creates a **single-use enrollment token** (15-min expiry) and places it on the server (`/etc/gopilot/enrollment-token`, mode 0600) via SSH.
5. Master starts the Agent service via SSH.
6. **Master deletes the bootstrap SSH key from the vault** (unless `retain_ssh_key=true`).

### 5.2 CSR

1. Agent reads enrollment token, generates an **Ed25519 keypair locally**.
2. Agent connects to Master `:8444`, sends CSR (server UUID + public key) authenticated by the enrollment token.
3. Master verifies token (single-use, unexpired), signs CSR with CA, returns **certificate only**.
4. Agent stores private key locally (`/etc/gopilot/agent.key`, mode 0600). Never transmitted.
5. Master stores cert + serial + public key (for revocation). No private key.

### 5.3 Post-Enrollment

- Agent maintains WSS to `:8444`, sends heartbeats every 30s.
- Receives signed commands, verifies, executes typed actions.
- Auto-rotates cert before expiry (new CSR).
- If Master unreachable: 72h grace (section 3.6).

---

## 6. Vault: Sealed/Unsealed

### 6.1 Envelope Encryption

```
                    passphrase (TL3) or GOPILOT_VAULT_KEY or KMS(future)
                         |
                    Argon2id KDF (passphrase path)
                         |
                         v
                   Master Key (32 bytes, in memory only when unsealed)
                         |
              +----------+----------+
              |                     |
        wrap (AES-256-GCM)     wrap (AES-256-GCM)
              |                     |
         Data Key 1            Data Key 2   ...
              |
        encrypt (AES-256-GCM)
              |
         Secret Value
```

### 6.2 States

- **Sealed:** master key not in memory. DB on disk (secrets encrypted). UI serves only `/api/admin/vault/unseal` and `/healthz`. All else → `503`.
- **Unsealed:** master key in memory. Normal operation.

### 6.3 Unseal

- Console: `gopilot-master unseal --passphrase` (interactive prompt).
- API: `POST /api/admin/vault/unseal {passphrase, totp?}` (2FA if enabled).
- Env: `GOPILOT_VAULT_KEY` (base64 32-byte key) — CI/automation convenience, weaker at-rest, documented.
- Verification: decrypt a stored key-wrap verification token; if fail, passphrase wrong.
- On success: master key in memory, zeroed on shutdown.

### 6.4 Re-seal

- `POST /api/admin/vault/seal` (Admin, 2FA). Clears master key from memory.

### 6.5 Unattended Restarts

- (a) `GOPILOT_VAULT_KEY` in a root-readable file (mode 0400) referenced by systemd — convenience, weaker.
- (b) Sealed Master, manual unseal after reboot — stronger, not unattended.
- (c) Future: external KMS. Planned.
- Documented trade-off in `DEPLOY.md`. No silent default.

### 6.6 Log Masking

Custom `slog.Handler` redacts fields tagged `secret:"true"` or named password/token/key/secret/credential. Central enforcement for I2.

---

## 7. Agent Command Protocol

### 7.1 Message Types (internal/proto)

```
Command { server_id, command_id, action, params, nonce, timestamp, key_id, signature []byte }
Response { command_id, ok bool, result any, error string }
Event    { server_id, type, payload any }
```

### 7.2 Typed Actions (complete, consistent allowlist)

The Agent accepts **ONLY** these actions. Each has a strict schema. Unknown actions are rejected. **No `shell.exec` or `cmd.run` exists.**

**Nginx / Sites:**
| Action | Params | Notes |
|---|---|---|
| `nginx.reload` | `{}` | `nginx -s reload` |
| `nginx.test` | `{}` | `nginx -t` |
| `site.create` | `{domain, root, template}` | Write config from template |
| `site.delete` | `{domain}` | Remove config |
| `site.stop` | `{domain}` | Remove symlink, reload |
| `site.start` | `{domain}` | Add symlink, reload |

**Docker:**
| Action | Params | Notes |
|---|---|---|
| `docker.run` | `{image, digest?, name, ports[], env{}, mem_limit, cpu_limit, pid_limit, restart_policy, health_check?, read_only_root, network}` | Ports bind 127.0.0.1 |
| `docker.stop` | `{name}` | |
| `docker.remove` | `{name}` | |
| `docker.pull` | `{image, digest?}` | **Digest policy:** if a digest is provided, pull exactly that; if not, pull by tag and return the resolved digest; subsequent deploys pin the digest unless the operator re-pins. |
| `docker.build` | `{context_path, dockerfile_path, name, mem_limit, cpu_limit}` | Sandboxed build |
| `docker.login` | `{registry, username, password_stdin}` | password via stdin, temp DOCKER_CONFIG |
| `docker.scan` | `{image, digest}` | Optional Trivy |

**Deploy (each runs in the sandboxed build worker as the per-project user):**
| Action | Params | Notes |
|---|---|---|
| `git.clone` | `{url, ref, dest, commit?}` | Validated URL, dest within project root |
| `git.pull` | `{path}` | Within project root |
| `pip.install` | `{venv_path, requirements_path}` | |
| `npm.install` | `{path, package_manager: npm\|pnpm}` | |
| `npm.build` | `{path, script}` | script ∈ {build, ...} |
| `cargo.build` | `{path, release bool}` | |
| `go.build` | `{path, output, ldflags?}` | |
| `composer.install` | `{path}` | |
| `systemd.start` | `{unit}` | unit name validated |
| `systemd.stop` | `{unit}` | |
| `systemd.restart` | `{unit}` | |
| `systemd.add-user` | `{name}` | Create per-project user |
| `systemd.write-unit` | `{name, exec, workdir, env_file?, read_write_paths?[], description?}` | agent builds the unit itself; exec must begin with an absolute path or a command name (systemd Exec prefixes `+ ! @ - :` rejected) |
| `file.write` | `{path, content}` | path within project root |
| `file.symlink` | `{target, link}` | atomic `ln -sfn` |
| `health.check` | `{url, timeout}` | For zero-downtime swap |
| `deploy.python` | `{repo_url, version, env{}}` | Orchestrates the above steps |
| `deploy.node` | `{repo_url, version, package_manager, env{}}` | |
| `deploy.go` | `{repo_url, env{}}` | |
| `deploy.rust` | `{repo_url, env{}}` | |
| `deploy.laravel` | `{repo_url, version, env{}}` | |

**Databases:**
| Action | Params | Notes |
|---|---|---|
| `db.install` | `{type, version, port, bind}` | |
| `db.create` | `{type, name, username, password_stdin}` | password via stdin |
| `db.drop` | `{type, name, confirm}` | |
| `db.dump` | `{type, name, output_path}` | |

**Files:**
| Action | Params | Notes |
|---|---|---|
| `file.read` | `{path}` | Within allowed base |
| `file.list` | `{path}` | Within allowed base |
| `file.delete` | `{path, confirm}` | Within allowed base |
| `file.extract` | `{zip_path, dest}` | Zip-slip protected |
| `file.git-pull` | `{path}` | |

**Backup:**
| Action | Params | Notes |
|---|---|---|
| `backup.create` | `{type, target, encryption, key_vault_id}` | tar + zstd + age/AES-256-GCM |
| `backup.restore` | `{path, encryption, key_vault_id}` | |
| `backup.verify` | `{path, checksum}` | |

**Monitor:**
| Action | Params | Notes |
|---|---|---|
| `monitor.collect` | `{}` | Read /proc, compute deltas |
| `monitor.buffer` | `{metrics[]}` | Backfill buffered metrics |

**Security:**
| Action | Params | Notes |
|---|---|---|
| `security.ufw` | `{enabled}` | With preview + rollback timer |
| `security.port` | `{port, protocol, action}` | |
| `security.ssh-port` | `{new_port}` | With rollback timer |
| `security.ssh-key` | `{public_key, action: add\|remove}` | For short-lived `gopilot server ssh` keys |
| `security.fail2ban` | `{enabled}` | |
| `security.root-password-login` | `{enabled}` | Verifies key login first |
| `security.auto-updates` | `{enabled}` | Security-only |

**Keep-Alive:**
| Action | Params | Notes |
|---|---|---|
| `keepalive.run` | `{duration_minutes, target_cpu_pct}` | nice 19 / cgroup quota |

**Terminal:**
| Action | Params | Notes |
|---|---|---|
| `terminal.session` | `{}` | Admin-only, OFF by default, 2FA re-auth, audited, recorded. Opens PTY stream over the signed channel. |

### 7.3 Input Validation

Every parameter is validated before execution:
- `domain`: `^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$`.
- `path`/`root`/`dest`: must resolve (after symlink resolution) within the allowed base.
- `image`: valid image ref regex; digest pinning per the policy in `docker.pull`.
- `ports`: integer 1-65535, bound to `127.0.0.1` only.
- `name` (container/site/user): `^[a-z0-9-]+$`, max 64.
- `unit` (systemd): `^[a-zA-Z0-9@_-]+\.service$`.
- No parameter is passed to a shell. All are exec arguments.
- `confirm` fields are required for destructive actions and validated server-side.

---

## 8. Web UI Architecture

### 8.1 Stack

HTMX, Tailwind (built locally), Alpine.js (CSP build), xterm.js, uPlot. All bundled locally. No CDN.

### 8.2 Layout

Sidebar (server list, groups, search), top bar (context, user menu, theme), main area, responsive, dark mode default.

### 8.3 Security Headers

```
Content-Security-Policy:
  default-src 'self';
  script-src 'self' 'nonce-{random}';
  style-src 'self' 'nonce-{random}';
  img-src 'self' data:;
  connect-src 'self';
  font-src 'self';
  object-src 'none';
  base-uri 'self';
  frame-ancestors 'none';
  form-action 'self'
Strict-Transport-Security: max-age=63072000; includeSubDomains
X-Frame-Options: DENY
X-Content-Type-Options: nosniff
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: geolocation=(), microphone=(), camera=()
```

- `connect-src 'self'` — covers WSS to the same origin. No `wss:` scheme-source.
- HSTS `preload` opt-in (off by default).

### 8.4 WebSocket Endpoints

| Endpoint | Listener | Auth | Notes |
|---|---|---|---|
| `/agent` | `:8444` | mTLS (Agent cert) | Agent connection |
| `/ws/terminal/:server_id` | `:8443` | Admin, 2FA re-auth | OFF by default |
| `/ws/logs/:server_id` | `:8443` | Admin, Developer | Live logs |
| `/ws/metrics/:server_id` | `:8443` | Admin, Developer, Viewer | Live metrics |
| `/ws/deploy/:project_id` | `:8443` | Admin, Developer | Deploy progress |

---

## 9. Data Flow Examples

### 9.1 First-Run + First Admin

```
Master first start -> generate CA, TLS cert, setup token (printed + file)
Master starts sealed -> serves /healthz and /api/admin/vault/unseal only
Operator -> unseal (passphrase or env)
Operator -> POST /api/auth/register {setup_token, username, password}
Master  -> verify setup token (single-use, unexpired), verify no admin exists
Master  -> create admin (Argon2id hash), mark setup token used
Master  -> registration closed
```

### 9.2 Agent Enrollment (CSR)

```
Admin -> UI: "+ Add Server" -> SSH key, IP
Master -> SSH, verify host key (TOFU)
Master -> install Agent binary + systemd unit
Master -> place enrollment token (single-use, 15min) on server
Master -> start Agent service
Master -> delete bootstrap SSH key from vault (default)
Agent  -> generate Ed25519 keypair locally
Agent  -> connect :8444, send CSR + enrollment token
Master -> verify token, sign CSR, return cert (no private key)
Agent  -> store private key locally (mode 0600)
Agent  -> WSS heartbeat, ready
UI     -> green dot
```

### 9.3 Command Execution

```
Admin -> UI: "Reload Nginx" on Server-1
Master -> Command{server_id=1, action=nginx.reload, nonce, timestamp, key_id}
Master -> sign with active signing key (Ed25519)
Master -> send to Agent over :8444 (mTLS)
Agent  -> verify mTLS cert
Agent  -> verify Ed25519 signature (key_id -> pinned public key)
Agent  -> verify timestamp (±60s)
Agent  -> check persisted nonce store (not seen)
Agent  -> increment session counter, check matches expected
Agent  -> exec("nginx", "-s", "reload")
Agent  -> insert nonce into store
Agent  -> Response{ok=true}
Master -> audit entry: "Admin reloaded Nginx on Server-1 at 2:30 PM"
UI     -> success
```

### 9.4 Deploy (sandboxed)

```
Developer -> UI: Deploy "mysite" (Python)
Master -> background deployment row + live step log (202)
Agent privileged core -> spawn build worker as per-project user "gopilot-mysite"
Build worker (dropped privileges, systemd hardening):
  1. git.clone {url, dest}
  2. pip.install {venv, requirements}
  3. file.write {<root>/.env, vault-decrypted, 0600}
  4. systemd.write-unit {gopilot-mysite.service, exec=<root>/current/..., workdir=<root>/current, env_file=<root>/.env, read_write_paths=<root>}
Master:
  5. file.symlink {<root>/releases/<release> -> <root>/current}  (atomic swap)
  6. systemd.restart {gopilot-mysite.service}                   (unit runs through current/)
  7. health.check {http://127.0.0.1:PORT/healthz}                (gates the NEW release)
     -> unhealthy: roll the symlink back to the previous release, restart
Master -> audit entry
```

---

## 10. Deployment Topology

### 10.1 Master

- systemd `gopilot-master.service`: runs Master, config `/etc/gopilot/master.yaml`, data `/var/lib/gopilot/`.
- Listeners: `:8443` (web/API, may be behind Nginx), `:8444` (Agent mTLS, direct, NOT behind Nginx).
- Optional docker-compose (Master + Nginx + Certbot) for the web listener only.

### 10.2 Agent

- systemd `gopilot-agent.service`: privileged core. Spawns build workers as per-project users.
- Config `/etc/gopilot/agent.yaml`, cert `/etc/gopilot/agent.crt`, key `/etc/gopilot/agent.key` (mode 0600), nonce store `/var/lib/gopilot/nonces.db`.

### 10.3 CLI

- Binary `gopilot` in PATH. Config `~/.gopilot/`. Token in OS keyring.

---

## 11. Build and Release

```bash
CGO_ENABLED=0 go build -ldflags="-s -w" -o gopilot-master ./cmd/master
CGO_ENABLED=0 go build -ldflags="-s -w" -o gopilot-agent   ./cmd/agent
CGO_ENABLED=0 go build -ldflags="-s -w" -o gopilot          ./cmd/cli
```

- Agent < 20 MB.
- Signed releases (cosign), SHA256, SBOM, govulncheck, gosec, golangci-lint, pinned deps, Dependabot.
- install.sh verifies checksum + signature.

---

## 12. Configuration Precedence

1. Flags. 2. Env (`GOPILOT_`). 3. File (YAML). 4. Defaults.

---

## 13. Graceful Shutdown

- Master: SIGTERM → stop accepting, drain (30s), close DB, zero vault key, exit.
- Agent: SIGTERM → close WSS, flush nonce store, flush metric buffer, exit.
- CLI: SIGINT → cancel, exit.

---

## 14. Health Checks

- `GET /healthz` → 200 if alive.
- `GET /readyz` → 200 if unsealed + DB + CA loaded; else 503.

---
