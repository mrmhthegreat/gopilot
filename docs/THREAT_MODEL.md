# GoPilot Threat Model

## 1. Purpose and Scope

This document defines the threat model for GoPilot. It is the foundation for every design and implementation decision in GoPilot. Mitigations are labelled `SC-x.x.x` (Security Control); risks are labelled `R…`.

### 1.1 What GoPilot Is

GoPilot is a single Go binary (the Master) that manages many remote Linux servers through a web UI and a CLI. A lightweight Agent on each server executes typed, validated actions over an mTLS channel. The Master handles Nginx, domains, SSL, databases, deployments, files, backups, monitoring, and security hardening.

### 1.2 In Scope

- The Master process and its storage (SQLite/PostgreSQL, vault, audit journal, internal CA).
- The Agent process and its outbound connection to the Master.
- The CLI binary and its local credential storage.
- The web UI and all HTTP/WS endpoints.
- The transport between every component.
- The build and release pipeline.

### 1.3 Out of Scope

- Vulnerabilities in the user's own application code or Dockerfile contents (noted where they intersect).
- Vulnerabilities in the underlying OS or kernel of managed servers.
- Social engineering of the maintainer or users.
- Physical access to the Master host.

---

## 2. Security Philosophy

"100% secure" is not achievable and GoPilot does not claim it. The design follows three principles:

1. **Secure defaults.** Every feature ships in its safest state. Dangerous features (web terminal, root password disable, keep-alive) are OFF by default.
2. **Least privilege.** Each component, token, and role has the minimum authority needed. Agents cannot command each other. Developers cannot delete servers. Viewers see only dashboards.
3. **Defense in depth.** A single failure (a stolen JWT, a compromised Agent, a leaked webhook secret) must not be sufficient to compromise the system. Multiple independent controls protect each asset.

If a feature cannot be done safely, it is not built. The threat model names those features and proposes safer alternatives.

---

## 3. Assumptions

- **A1.** The Master host is hardened: OS patched, firewall on, no unneeded services, disk encrypted at rest (recommended).
- **A2.** The admin chooses a strong master passphrase and protects the recovery codes.
- **A3.** The network between the admin's browser/CLI and the Master may be hostile (internet), so TLS 1.3 is mandatory.
- **A4.** Agent servers are individually untrusted. Any one of them may be compromised.
- **A5.** The build and release pipeline (GitHub Actions) is trusted up to the point of dependency supply chain, which is itself defended (pinned deps, cosign, SBOM).
- **A6.** Time is approximately correct across Master and Agents (within minutes). Command timestamps have replay windows to tolerate skew.
- **A7.** The Master host's console output (where the setup token is printed) is accessible only to the operator. If the console is shared or logged, the token must be rotated or the `init-admin` subcommand used instead.

---

## 4. First-Run Bootstrapping (Registration Race Fix)

**Fix:** Two-layer protection.

### 4.1 One-Time Setup Token

- On first start, if no admin exists, the Master generates a **one-time setup token** (32 bytes, base64url).
- The token is **printed to the console (stdout)** and also written to a file `~/.gopilot/setup-token` (mode 0600) for scripted setup.
- The token is **single-use**: the first successful registration consumes it.
- The token **expires after 15 minutes**. If unused, a new one must be generated via `gopilot-master init-admin` or by restarting the Master.
- `/api/auth/register` returns `403 Forbidden` unless a valid, unexpired, unused setup token is supplied in the request body (`{setup_token, username, password}`).

### 4.2 `gopilot-master init-admin` Subcommand

- A local subcommand that creates the first admin directly in the DB, bypassing the HTTP endpoint entirely.
- Intended for automated/provisioned installs where the operator never wants the HTTP registration endpoint exposed at all.
- After `init-admin`, the registration endpoint is permanently closed (no admin-less state).

### 4.3 Registration Endpoint Lifecycle

- The endpoint `POST /api/auth/register` exists and accepts requests **only** when:
  1. No admin user exists in the DB, AND
  2. A valid setup token is supplied.
- Once an admin exists, the endpoint returns `403` unconditionally (the setup token is irrelevant).
- This means: even if a scanner reaches `/api/auth/register` first, it cannot register without the setup token, which it does not have (the token is only on the Master's console / local file, never sent over the network except in the registration request itself).

---

## 5. Transport and Component Boundaries

### 5.1 Browser/CLI to Master (Web/API)

- HTTPS only, TLS 1.3. The web/API listener (default `:8443`) serves the UI, REST API, and web WebSockets.
- Optional localhost-only HTTP redirect on `:80` is **disabled by default**. It exists solely for Certbot HTTP-01 challenges (see 5.7) and is enabled only when the operator explicitly turns on Let's Encrypt for the Master's own domain. Even then, the redirect listener binds to `0.0.0.0:80` (HTTP-01 requires a public port 80 — see Certbot fix in 5.7), not localhost-only.

### 5.2 Agent to Master (separate listener, no TLS-terminating proxy)

**Fix:** The Agent connection uses a **separate listener** (`:8444` by default) that is **never** placed behind a TLS-terminating proxy.

- The Master's `:8444` listener performs mTLS directly: it requires and verifies the Agent's client certificate against the internal CA and CRL.
- An optional Nginx/Caddy reverse proxy in front of the web UI (`:8443`) is supported for the **web/API traffic only**. That proxy **must not** proxy `/agent`; the `:8444` listener is directly exposed (or not exposed, since Agents connect outbound).
- Concretely: the proxy config must `location /agent { return 444; }` (or simply not listen on 8444). Agents dial `https://master:8444/agent` directly.
- This preserves the Agent client certificate end-to-end.

### 5.3 Internal CA and Certificate Lifecycle

- Ed25519 CA generated on first run. Private key stored in the vault (sealed at rest; see section 7).
- The CA signs: the Master's own TLS cert (for both `:8443` and `:8444`), and Agent client certs (issued via CSR — see 5.4).
- **CRL** (revocation list) checked on every Agent connection.

### 5.4 Agent Enrollment via CSR (private key never leaves the server)

**Fix:** Single flow, CSR-based.

1. The Master creates a **single-use enrollment token** (15-min expiry) and places it on the server via SSH during bootstrap.
2. The Agent **generates its own Ed25519 keypair locally** on first run.
3. The Agent sends a **CSR** (containing its server UUID and public key) to the Master, authenticated by the enrollment token, over TLS.
4. The Master verifies the enrollment token (single-use, unexpired), signs the CSR with the CA, and returns the **certificate only** (not a private key).
5. The Agent stores its private key locally (`/etc/gopilot/agent.key`, mode 0600), never transmitted.
6. The Master stores only the certificate and the cert's serial/public key (for revocation). It never holds the Agent's private key.

### 5.5 Command Signing, Nonces, and Replay Protection

- Every command from Master to Agent is signed with the Master's **Ed25519 command-signing key** (separate from the CA key).
- The Agent verifies the signature against the **pinned public key** (delivered with the cert at enrollment; rotated via the cert rotation flow — see 5.6).
- The command includes a `nonce` (128-bit random) and `timestamp` (unix seconds). The Agent rejects commands whose timestamp is outside ±60s of the Agent's clock.
- **Replay protection — persisted nonce store:** the Agent persists every accepted nonce to a small local SQLite file (`/var/lib/gopilot/nonces.db`, table `seen_nonces`). On every command, the Agent checks this store. A reused nonce is rejected. The store is pruned of entries older than 2× the replay window (120s) on each write. An Agent restart no longer reopens the replay window. (A secondary per-session monotonic counter guards against nonce-store rollback; see ARCHITECTURE 3.4.)
- **Why Ed25519 (not HMAC):** the real benefit is that **Agents hold only a public key** — compromising an Agent does not yield a signing capability.

### 5.6 Signing-Key Rotation and Cert Grace Period

**Fix:**

- **Signing-key rotation:** the Master maintains a small `signing_keys` table (id, public_key, private_key_wrapped, created_at, retired_at, status=`active|retired|revoked`). Rotation is an Admin action (`POST /api/admin/signing-keys/rotate`). On rotation:
  1. A new Ed25519 keypair is generated.
  2. Both the old (retired) and new (active) public keys are delivered to Agents on their next cert-rotation handshake.
  3. Agents accept commands signed by either key for a **grace period of 7 days**, then only the new key.
  4. The old private key is retired (kept wrapped in the vault for audit; never used to sign again).
- **Cert grace period:** Agent client certs are issued with a **24h nominal lifetime** but the Agent is allowed a **grace-period continued operation** of up to 72h if the Master is unreachable: the Agent keeps running and serving its local server using its last-known-good cert, while attempting reconnection with exponential backoff. During the grace period, the Agent refuses new commands it cannot verify (it has no new signing key) but continues local autonomous functions (monitoring, keep-alive if enabled, scheduled backups). After 72h, the Agent enters a degraded mode (local functions only, no command execution) until the Master returns.

### 5.7 Certbot (HTTP-01 needs public port 80)

**Fix:**

- Certbot HTTP-01 challenges require a **publicly reachable port 80**. A localhost-only redirect cannot satisfy the challenge.
- For the **Master's own domain** (optional Let's Encrypt cert instead of self-signed):
  - The operator enables `master_tls = letsencrypt` and sets `master_domain`.
  - The Master opens a temporary `:80` listener (bound to `0.0.0.0`) only for the duration of the ACME challenge, then closes it. Or the operator runs a real Nginx on `:80` that serves `/.well-known/acme-challenge/` and redirects everything else to `:8443`.
  - This is **opt-in and documented**. By default the Master uses its self-signed CA cert.
- For **managed servers' domains** (the common case): the Agent runs `certbot --webroot` or `certbot --standalone` on the managed server, which has its own port 80. This is unaffected.

---

## 6. Authentication, Sessions, and Roles

### 6.1 Registration — see section 4 (setup token).

### 6.2 Login, JWT, Refresh Rotation

- Argon2id password verification (64 MB, 3 iterations, 4 threads, unique salt, optional pepper from the vault key).
- Access token (JWT, EdDSA/Ed25519) 15 min. Refresh token rotating with reuse detection (chain revoked on double-use).
- Tokens in `HttpOnly; Secure; SameSite=Strict` cookies, never localStorage.
- CSRF token for all HTMX state-changing requests.

### 6.3 2FA, Recovery Codes, and the Honest I3

- **TOTP** secret encrypted at rest (vault data key). 10 one-time **recovery codes**.
- **Recovery codes are Argon2id-hashed** (not SHA-256) with a per-code salt, because short codes are weak if the DB leaks. Codes are 16 chars base32 (≈80 bits), making brute force infeasible even offline. (See R-recovery in section 10.)
- **Replay protection:** last used TOTP timestep tracked per user.

**Honest I3 (reworded):** see section 6.3 of the Invariants below. Deployments run untrusted repo code (npm install, pip install, cargo build, go build, composer install all execute build scripts). This is **not** "no arbitrary commands." The protection is sandboxing: builds and apps run as **per-project unprivileged system users** with systemd hardening (NoNewPrivileges, ProtectSystem, PrivateTmp, etc.), and the Agent is split into a **privileged core** (network, signed-command verify) and a **sandboxed build worker** (drops privileges, runs build/deploy actions). See ARCHITECTURE 2.2.

### 6.4 Brute-Force Protection (capped backoff)

**Fix:**

- Per-account counter: exponential backoff starting at 1s, doubling, **capped at 15 minutes**. A successful login resets the counter. The cap means an attacker cannot drive the delay to hours/days.
- Per-IP counter: after 5 failures from an IP (across accounts), the IP is blocked for 30 min. The block is on the IP, so the real admin (different IP) is not locked out.
- After the IP block, the per-account counter continues from where it was, but the cap still applies.
- `X-Forwarded-For` trusted only from configured proxy IPs.
- Fail2Ban integration via structured log file.

### 6.5 Roles

| Role | Permissions |
|---|---|
| **Admin** | Everything, including web terminal, server delete, user management, vault management, `gopilot server ssh`. |
| **Developer** | Everything except: delete server, delete project, web terminal, `gopilot server ssh`, user management, vault management, security panel, signing-key rotation, vault seal/unseal. |
| **Viewer** | Read-only: dashboards, logs, metrics, audit journal. |

Enforced server-side on every endpoint.

### 6.6 CLI / API Tokens and OS Keyring

- Scoped API tokens (per-server, per-action, read-only option). SHA-256 hashed in DB. Shown once. Revocable from the UI.
- **CLI token storage prefers the OS keyring** (libsecret/secret-tool on Linux, Keychain on macOS, Credential Manager on Windows) via `zalando/go-keyring`. An encrypted-file fallback is used only when no keyring is available; it is obfuscation rather than strong protection, and is documented as such.
- `GOPILOT_TOKEN` env var supported for CI, documented as less safe (visible in `/proc`).
- `gopilot server ssh` is **Admin-only** (matches the web terminal rule). It returns a short-lived SSH token, no password.

---

## 7. Vault: Sealed/Unsealed State

**Fix:** Explicit sealed/unsealed state with a defined unlock procedure.

### 7.1 States

- **Sealed:** the Master process is running but the vault master key is **not in memory**. The DB is on disk (encrypted secrets remain encrypted). The web UI shows a "Vault sealed" banner and serves **only** `/api/admin/vault/unseal` and `/healthz`. All other endpoints return `503 Service Unavailable, vault sealed`.
- **Unsealed:** the master key is loaded into memory. Normal operation.

### 7.2 Unseal Procedure

1. On start, the Master is sealed.
2. An Admin (or the operator via console) provides the passphrase via:
   - The console (`gopilot-master unseal --passphrase` or interactive prompt), OR
   - `POST /api/admin/vault/unseal` with `{passphrase, totp?}` (2FA required if the Admin account has 2FA), OR
   - `GOPILOT_VAULT_KEY` env var (base64 32-byte key) — **documented as a CI/automation convenience that weakens the at-rest story**; the passphrase path is preferred for interactive deployments.
3. The Master derives the master key (Argon2id from passphrase, or uses the env key directly), attempts to decrypt a stored **key-wrap verification token** (a known plaintext encrypted with the master key). If verification fails, the passphrase is wrong.
4. On success, the Master is unsealed. The master key lives in memory only; it is zeroed on shutdown.

### 7.3 Unattended Restarts

- For deployments that need unattended restarts (e.g., a small VPS that reboots), the operator must choose between:
  - **(a)** `GOPILOT_VAULT_KEY` in a root-readable file (mode 0400, e.g., `/etc/gopilot/vault-key`) referenced by the systemd unit — convenience, weaker at-rest.
  - **(b)** A sealed Master that requires manual unseal after every reboot — stronger, but not unattended.
  - **(c) Future:** external KMS (AWS KMS, GCP KMS, HashiCorp Vault Transit) — unseal on start without a local passphrase. Planned (R3.c).
- The trade-off is documented in `DEPLOY.md`. There is no silent default that hides it.

### 7.4 Re-seal

- An Admin can re-seal the vault (`POST /api/admin/vault/seal`) to clear the master key from memory (e.g., before maintenance). The Master returns to the sealed state.

---

## 8. Web Security Headers (fixed)

### 8.1 CSP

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
```

- **`connect-src 'self'`** (not `'self' wss:`). The `'self'` keyword already covers WSS to the same origin. A bare `wss:` scheme-source would allow any host, so it is not used.
- Scripts/styles use per-request nonces. No `unsafe-inline`.

### 8.2 HSTS (preload opt-in)

```
Strict-Transport-Security: max-age=63072000; includeSubDomains
```

- **`preload` is opt-in** and off by default. The Master is often reached by `IP:8443` or a local hostname; preloading such an origin is irreversible and risky. An operator who has a stable public domain and wants preload can enable it via `master_hsts_preload = true`.
- `max-age` and `includeSubDomains` are on by default (safe and reversible within the max-age window).

### 8.3 Other Headers

- `X-Frame-Options: DENY` (and `frame-ancestors 'none'` in CSP, defense in depth).
- `X-Content-Type-Options: nosniff`.
- `Referrer-Policy: strict-origin-when-cross-origin`.
- `Permissions-Policy: geolocation=(), microphone=(), camera=()`.

---

## 9. Audit Journal (honest protection)

### 9.1 Structure

Append-only, hash-chained (HMAC-SHA256, keyed with a key derived from the vault master key). Each entry: `seq, prev_hash, hash, who, when, what, server_id, source_ip, result`. See DATA_MODEL 2.20.

### 9.2 Tamper-Evidence — Honest Claim

**What this means:**

- The HMAC-keyed chain protects against an attacker who compromises the **DB file** but not the Master process or the vault key (e.g., a stolen DB backup, or a DB-read-only SQL injection). Such an attacker cannot forge a consistent chain.
- The chain does **not** protect against an attacker who compromises the **Master process** (which holds the HMAC key in memory) **and** has write access to the DB (which can drop the trigger and rewrite the chain). This is an inherent limit of any self-hosted audit log.
- **The honest protection against full Master compromise is external log shipping** (R9.b, planned): audit events are streamed in real time to an external append-only sink (separate hardened syslog server, or a cloud log service) that the Master cannot rewrite. Until that ships, the chain is "tamper-evident against DB-only attacks, not against full Master compromise."

### 9.3 DB-Level Append-Only

- Application never UPDATEs/DELETEs.
- SQLite triggers block UPDATE/DELETE (raise abort).
- A verification tool (`gopilot audit verify`) recomputes the chain and reports breaks.
- The triggers are a tripwire, not a hard boundary (an attacker with DB write can drop them). External shipping is the real boundary.

### 9.4 Recovery Codes (Argon2id)

- 10 one-time codes, 16 chars base32 (≈80 bits), Argon2id-hashed with per-code salt.
- Shown once at setup. Each code's hash is stored; the plaintext is discarded.
- On use, the code is verified (Argon2id) and marked used.

### 9.5 Brute-Force Backoff Cap

See section 6.4. Per-account backoff capped at 15 min.

---

## 10. Attackers

### 10.1 Internet Scanner / Brute-Forcer

**Profile:** Automated bots scanning public IPs, attempting common credentials.

**Mitigations (SC-10.1.x):**
- SC-10.1.1. HTTPS-only, TLS 1.3 (web listener `:8443`).
- SC-10.1.2. Argon2id password hashing (64 MB, 3 iterations, 4 threads).
- SC-10.1.3. Per-account brute-force counter, exponential backoff **capped at 15 min** (section 6.4).
- SC-10.1.4. Per-IP block after 5 failures (30 min). Block is on IP, not account.
- SC-10.1.5. X-Forwarded-For trusted only from configured proxies.
- SC-10.1.6. Fail2Ban via structured log file.
- SC-10.1.7. All API endpoints rate-limited.
- SC-10.1.8. No default credentials. First admin requires a **one-time setup token** (section 4).
- SC-10.1.9. CSP, HSTS (preload opt-in), X-Frame-Options DENY.
- SC-10.1.10. 2FA TOTP on admin accounts.

**Residual risk:** Distributed password guessing is mitigated by rate limits and 2FA, not fully eliminated. The setup token closes the first-admin race.

---

### 10.2 Stolen JWT or API Token

**Profile:** Attacker obtains a valid token (leaked CLI config, compromised dev machine, browser extension).

**Mitigations (SC-10.2.x):**
- SC-10.2.1. JWT 15-min lifetime.
- SC-10.2.2. Refresh rotation with reuse detection (chain revoked on double-use).
- SC-10.2.3. HttpOnly, Secure, SameSite=Strict cookies.
- SC-10.2.4. CSRF token on state-changing HTMX.
- SC-10.2.5. Scoped API tokens (per-server, per-action, read-only).
- SC-10.2.6. Tokens revocable from UI.
- SC-10.2.7. CLI token in OS keyring (fallback: encrypted file).
- SC-10.2.8. `GOPILOT_TOKEN` env documented as less safe.
- SC-10.2.9. Audit journal records every token use.
- SC-10.2.10. 2FA re-auth for dangerous actions (delete server, enable web terminal, signing-key rotation, vault seal/unseal).

**Residual risk:** A stolen JWT is valid up to 15 min. Detection relies on refresh-reuse detection and audit review.

---

### 10.3 Malicious or Careless Team Member

**Profile:** A valid user (Admin/Developer/Viewer) who exceeds authority or errs.

**Mitigations (SC-10.3.x):**
- SC-10.3.1. RBAC enforced server-side on every endpoint (section 6.5).
- SC-10.3.2. Developers cannot delete servers, use the web terminal, use `gopilot server ssh`, or manage users/vault.
- SC-10.3.3. Viewers: read-only.
- SC-10.3.4. Destructive actions require typing the exact name or "YES"; backend enforces a confirmation token.
- SC-10.3.5. Audit journal records who/when/what/server/IP/result.
- SC-10.3.6. 2FA on all accounts.
- SC-10.3.7. Secrets shown once, never again.
- SC-10.3.8. Web terminal: Admin-only, OFF by default, audited, optional recording, idle timeout, hard session cap, 2FA re-auth per session.

**Residual risk:** A malicious Admin can do anything by design. Audit provides after-the-fact detection. Recommend external audit shipping for high-security deployments.

---

### 10.4 Compromised Agent or Server

**Profile:** One managed server is fully compromised (root).

**Mitigations (Invariant I1 — SC-10.4.x):**
- SC-10.4.1. Agents connect only outbound to the Master; no mesh, no peer discovery.
- SC-10.4.2. Agent certs are per-server (CN = server UUID) and revocable.
- SC-10.4.3. mTLS with CRL check on every connection.
- SC-10.4.4. Commands signed by the Master's Ed25519 key; Agent verifies against pinned public key. A compromised Agent cannot forge commands for other Agents (it lacks the signing key).
- SC-10.4.5. Agent authority is scoped to its own server. The Master rejects any Agent-A message targeting Agent-B.
- SC-10.4.6. Agent cannot elevate to Master (Agent cert ≠ admin session).
- SC-10.4.7. Revocation: Admin revokes the compromised Agent's cert; next connection refused.
- SC-10.4.8. No Master secrets on the Agent (no vault key, no JWT key, no CA private key, no other Agents' certs, **no signing private key** — only the pinned public key).
- SC-10.4.9. **Agent private key never left the server** (CSR flow, section 5.4). Compromising the Master does not yield Agent private keys.

**Residual risk:** A compromised Agent can still perform any typed action on its own server. The typed-action allowlist and per-project sandboxing limit the blast radius, but a compromised server's own data is lost regardless.

---

### 10.5 Compromised Master — Honest R3.d

**What this means:**

- If the Master is compromised, the attacker can command all Agents. The typed-action allowlist does **not** prevent this — `deploy.*`, `docker.run`, and `file.write` are RCE-class actions (a malicious repo's build scripts run during deploy; a malicious image runs in a container; a written file can be a cron job or a service override).
- The real defenses against Master compromise are:
  - **R3.a-b.** Master host hardening + passphrase-derived vault key (safe if host stolen powered-off).
  - **R3.e.** External audit shipping (future) — the attacker cannot rewrite the external copy.
  - **Per-project sandboxing (section 6.3):** builds/apps run as unprivileged per-project users. A compromised Master can deploy a malicious project, but that project is sandboxed on the server — it does not get root on the Agent server unless the Agent's privileged core is also exploited (a separate, harder target).
  - **Bootstrap SSH key deletion (R12):** the Master does not retain root SSH keys, so a compromised Master cannot SSH into servers as root (only the Agent channel remains, which is audited and typed).
- The honest summary: "Master compromise is catastrophic for confidentiality of secrets in the vault and for coordinated malicious deploys. Per-project sandboxing and lack of retained root SSH keys limit (but do not eliminate) the lateral movement to Agent servers."

---

### 10.6 Malicious Uploaded Dockerfile or Repo

Mitigations: (build isolation, no secrets in build args, runtime hardening, per-project network, 127.0.0.1 port binding, no docker.sock, digest pinning, Trivy, zip-slip protection, rollback, retention).

**Added (from I3 honesty):** build scripts (npm install, pip install, cargo build, go build, composer install) run **untrusted repo code** during deploy. These run as the **per-project unprivileged user** in the sandboxed build worker, not as root. See ARCHITECTURE 2.2.

---

### 10.7 Supply-Chain Attack

Mitigations: pinned deps, govulncheck, gosec, golangci-lint, cosign, SHA256, SBOM, install.sh verification, CGO_ENABLED=0, reproducible builds, minimal deps.

---

## 11. Invariants (reworded)

### I1: One compromised Agent must never give access to other servers or to the Master.

Enforced by SC-10.4.1 through SC-10.4.9. Covered by integration tests.

### I2: Secrets never appear in logs, process arguments, or UI after being saved.

Enforced by:
- Central log masking (slog handler redacts `secret:"true"`-tagged fields and password/token/key/secret/credential names).
- Show-once policy for vault entries and API tokens.
- `docker login --password-stdin` with temporary DOCKER_CONFIG (never args).
- Argon2id pepper from vault, not in DB.
- OS keyring for CLI token (fallback: encrypted file, documented as obfuscation).
- `GOPILOT_TOKEN` documented as less safe (visible in /proc).

Tested by unit + integration tests.

### I3 (reworded honestly): No arbitrary shell, but deploys run untrusted code, sandboxed.

**Honest statement:** A normal user can never run an **arbitrary shell command** on a server. The Agent accepts only typed actions validated against strict schemas; there is no `shell.exec` action, and the web terminal (the only shell path) is Admin-only, OFF by default, audited, and 2FA-gated per session.

**However**, deployments run **untrusted repo code** (build scripts, containers, app runtimes). This is inherent to what a deployment tool does. The protections are:
- Builds and apps run as **per-project unprivileged system users** (not root, not the Agent's user).
- The Agent is split into a **privileged core** (network, signature verification, command dispatch) and a **sandboxed build worker** (drops to the per-project user, applies systemd hardening: NoNewPrivileges, ProtectSystem, PrivateTmp, etc.).
- Docker containers run non-root, cap-drop ALL, no-new-privileges, no privileged, no host network, read-only root where possible, resource limits.
- The web terminal remains the only interactive shell, tightly gated.

Tested by: unit tests (Agent rejects unknown actions; every typed action validates inputs); integration test (Developer cannot access web terminal); integration test (a deployed project's process runs as the per-project user, not root).

---

## 12. Additional Risks Identified in Review

### R11: First-Admin Registration Race (fixed)

See section 4. Fixed by the one-time setup token + `init-admin` subcommand. The `/api/auth/register` endpoint requires a valid setup token and is closed once any admin exists.

### R12: Master Retaining Root SSH Keys Contradicts I1 (fixed)

**Problem:** "The assets table keeps SSH private keys that give root on managed servers. A compromised Master then owns every server."

**Fix:**
- SSH is used **only to bootstrap** the Agent (place the enrollment token + Agent binary, enable systemd).
- After the Agent is online and verified, the **bootstrap SSH key is deleted from the vault by default**.
- A per-server setting `retain_ssh_key` (default `false`) allows the operator to keep the key if they want ongoing SSH access via `gopilot server ssh`. If `false`, the key is wiped from the vault and the `servers.ssh_key_vault_id` column is set to NULL.
- The Master's SSH capability (for `gopilot server ssh`, Admin-only) then uses a **short-lived SSH key generated on demand**, placed on the server via the Agent's typed `security.ssh-key` action, used for the session, and removed afterwards. No long-lived root key is stored.
- This means a compromised Master cannot SSH into servers as root. It can only send typed Agent commands (which are audited and sandboxed).

### R-recovery: Recovery Codes (fixed)

See section 9.4. Argon2id-hashed, 16-char base32 codes.

### R-backoff: Brute-Force Lockout (fixed)

See section 6.4. Capped at 15 min.

### R-nonce: Nonce Replay on Agent Restart (fixed)

See section 5.5. Nonces persisted to a local SQLite store; Agent restart does not reopen the window.

### R-rotate: Signing-Key Rotation (fixed)

See section 5.6. Rotation is an Admin action with a 7-day overlap grace period.

### R-cert: 24h Certs vs. Master Downtime (fixed)

See section 5.6. 72h grace-period continued operation for Agents when the Master is unreachable.

### R-certbot: Certbot HTTP-01 (fixed)

See section 5.7. Public port 80 required; opt-in; documented.

### R-csp: CSP connect-src (fixed)

See section 8.1. `'self'` only.

### R-hsts: HSTS preload (fixed)

See section 8.2. Opt-in only.

### R-csr: Enrollment Private Key Travel (fixed)

See section 5.4. CSR-based; private key never leaves the Agent.

### R-proxy: Nginx Breaking mTLS (fixed)

See section 5.2. Separate `:8444` listener; no TLS-terminating proxy for `/agent`.

### R-vault: Vault Passphrase vs. Reboots (fixed)

See section 7. Explicit sealed/unsealed state with a defined unlock procedure.

### R-cli: CLI Token Obfuscation (fixed)

See section 6.6. OS keyring preferred; encrypted file is a documented fallback.

### R-ssh-role: `gopilot server ssh` Role (fixed)

See section 6.5. Admin-only.

### R-allowlist: Incomplete/Inconsistent Allowlist (fixed)

See ARCHITECTURE 7.2. The allowlist now includes all actions used by the deployment flows (`git.clone`, `pip.install`, `npm.install`, `cargo.build`, `composer.install`, `systemd.start`, etc.), and the digest policy is stated once: "pull by tag, then pin by digest after first successful pull; subsequent deploys use the digest unless the operator explicitly re-pins."

### R-ids: Mitigation ID Collision with Milestones (fixed)

---

## 13. STRIDE Analysis (updated)

| Threat | Category | Where | Mitigation |
|---|---|---|---|
| Forged Agent command | Spoofing | Agent channel | mTLS + Ed25519 command signature + persisted nonce/timestamp (SC-10.4.4, 5.5) |
| Stolen JWT | Spoofing | Web API | 15-min lifetime, refresh rotation with reuse detection, revocation (SC-10.2) |
| Replay of old command | Replay | Agent channel | Persisted nonce store + timestamp window (5.5) |
| First-admin race | Spoofing | Registration | One-time setup token, `init-admin`, closed once admin exists (section 4) |
| Tampered audit log | Tampering | Master DB | HMAC-keyed chain (DB-only attacks); external shipping for Master compromise (9.2) |
| Tampered vault entry | Tampering | Master DB | AES-256-GCM (7) |
| Agent accesses another server | Info disclosure | Agent channel | Per-server cert scope, Master-side authorization (SC-10.4) |
| Secret in log | Info disclosure | Logs | Central masking (I2) |
| Secret in process args | Info disclosure | Process list | --password-stdin, env, no args (I2) |
| DoS via brute force | DoS | Login API | Rate limit, IP block, **capped** backoff, Argon2id cost (6.4) |
| DoS via lockout (attacker locks admin) | DoS | Login API | Backoff cap 15 min, IP-based block (6.4) |
| Malicious Dockerfile/repo | EoP | Build/Container | Sandboxed build worker, per-project user, runtime hardening, no docker.sock (10.6, 6.3) |
| Compromised dependency | Supply chain | Build/Release | Pinned deps, cosign, SBOM, govulncheck (10.7) |
| CSRF | Spoofing | Web API | CSRF token, SameSite=Strict (SC-10.2.4) |
| XSS | Spoofing/injection | Web UI | CSP `connect-src 'self'`, nonces, auto-escaping (8.1) |
| Path traversal | EoP | Files API | Base path enforcement, path cleaning |
| Zip slip | EoP | Deploy/Files | Path validation on extraction (10.6) |
| Master compromise → lateral to servers | EoP | All | No retained root SSH keys (R12); per-project sandboxing; typed actions audited (10.5) |

---

## 14. Reporting Vulnerabilities

Vulnerabilities are reported to **mrmhthegreat@gmail.com** or via **GitHub private vulnerability reporting** at https://github.com/mhmhthegreat/gopilot/security/advisories/new.

**Response time goals:**
- Acknowledgment: within 48 hours.
- Initial assessment: within 5 business days.
- Fix/mitigation: critical 7 days, high 14 days, medium 30 days, low best-effort.
- Public disclosure: after a fix is released, or after 90 days if no fix (coordinated disclosure).

**Do NOT open a public GitHub issue for security vulnerabilities.**

See [SECURITY.md](../SECURITY.md) for the full policy.

---

## 15. Supported Versions

| Version | Supported | Notes |
|---|---|---|
| Latest release | Yes | Active support |
| Previous minor | Yes | Security fixes only |
| Older | No | Upgrade required |

---

## 16. Keeping this document current

This threat model is revised alongside the code. A change that alters a security invariant, a trust boundary or a mitigation must update this document in the same pull request.
