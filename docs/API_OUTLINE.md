# GoPilot API Outline

All endpoints are under `/api`. HTTPS only (TLS 1.3). Authentication is via JWT cookie (browser) or scoped API token (CLI, `Authorization: Bearer <token>`). Role enforcement on every endpoint. All endpoints are rate-limited.

Dangerous actions (delete server/site/project/database) require a confirmation token in the request body: `{confirm: "<exact name>"}` or `{confirm: "YES"}`. The backend validates this, not just the UI.

---

## 1. Auth

### POST /api/auth/register
First admin only (when no admin exists) **AND** a valid one-time setup token is supplied. The setup token is printed to the Master console at first start (or created via `gopilot-master init-admin`). Single-use, 15-min expiry. This closes the first-admin registration race (a scanner that reaches the endpoint first cannot register without the token).
- **Request:** `{setup_token, username, password}`
- **Response:** `201 {id, username, role}` or `403` (registration closed or invalid/expired/used token)

### POST /api/auth/login
- **Request:** `{username, password, totp?}`
- **Response:** `200 {csrf_token}` + cookies, or `401`, or `429` (rate limited), or `202 {challenge_token}` (2FA required)

### POST /api/auth/2fa/verify
- **Request:** `{challenge_token, totp_code}`
- **Response:** `200 {csrf_token}` + cookies

### POST /api/auth/2fa/recovery
- **Request:** `{challenge_token, recovery_code}`
- **Response:** `200 {csrf_token}` + cookies

### POST /api/auth/refresh
Rotates refresh token. Reuse detection: if a used refresh token is presented, the chain is revoked.
- **Response:** `200` + new cookies, or `401` (chain revoked)

### POST /api/auth/logout
- **Response:** `200`, clears cookies

### GET /api/auth/me
- **Response:** `200 {id, username, role, totp_enabled}`

### POST /api/auth/password
Change password. Requires current password.
- **Request:** `{current_password, new_password}`
- **Response:** `200`

### POST /api/auth/2fa/setup
Generate TOTP secret and recovery codes. Admin/Developer only.
- **Response:** `200 {secret, qr_url, recovery_codes[]}` (shown once)

### POST /api/auth/2fa/disable
- **Request:** `{password, totp_code}`
- **Response:** `200`

---

## 2. Users (Admin only)

### GET /api/users
List all users.
- **Response:** `200 [{id, username, role, totp_enabled, created_at}]`

### POST /api/users
- **Request:** `{username, password, role}`
- **Response:** `201 {id, username, role}`

### PUT /api/users/:id
Change role or reset password.
- **Request:** `{role?, password?}`
- **Response:** `200`

### DELETE /api/users/:id
Requires confirmation.
- **Request:** `{confirm: "YES"}`
- **Response:** `200`

---

## 3. API Tokens

### GET /api/tokens
List current user's tokens.
- **Response:** `200 [{id, name, scope_servers, scope_actions, read_only, expires_at, last_used_at, created_at}]`

### POST /api/tokens
- **Request:** `{name, scope_servers, scope_actions, read_only, expires_at?}`
- **Response:** `201 {id, token}` (token shown once)

### DELETE /api/tokens/:id
- **Response:** `200`

---

## 4. Servers

### GET /api/servers
List servers (with status, stats).
- **Query:** `?group=&search=&status=`
- **Response:** `200 [{id, uuid, name, ip, region, status, cpu_pct, ram_pct, disk_pct, group_id}]`

### GET /api/servers/overview
All-servers overview: total, sites, CPU/RAM aggregates.
- **Response:** `200 {total_servers, total_sites, total_cpu_pct, total_ram_pct, offline_count}`

### POST /api/servers/existing
Add existing server via SSH.
- **Request:** `{name, ip, ssh_port, ssh_user, ssh_key?, ssh_password?, group_id?, harden?}`
- **Response:** `202 {server_id, enrollment_id}` (async, progress via WebSocket `/ws/enroll/:enrollment_id`)

### POST /api/servers/provider
Create new server from provider.
- **Request:** `{provider, api_token_vault_id, region, size, os, name, group_id?}`
- **Response:** `202 {server_id, enrollment_id}` (async)

### GET /api/servers/:id
- **Response:** `200 {id, uuid, name, ip, ssh_port, ssh_user, region, provider, group_id, status, last_seen_at, ...}`

### PUT /api/servers/:id
- **Request:** `{name?, group_id?}`
- **Response:** `200`

### DELETE /api/servers/:id
Requires confirmation.
- **Request:** `{confirm: "<server_name>"}`
- **Response:** `200`

### POST /api/servers/:id/agent/revoke
Revoke Agent certificate. The compromised Agent's next connection is refused.
- **Response:** `200`

### POST /api/servers/:id/agent/reinstall
Reinstall the Agent (re-run SSH enrollment).
- **Response:** `202`

---

## 5. Server Groups

### GET /api/server-groups
- **Response:** `200 [{id, name, color, server_count}]`

### POST /api/server-groups
- **Request:** `{name, color?}`
- **Response:** `201 {id}`

### PUT /api/server-groups/:id
- **Request:** `{name?, color?}`
- **Response:** `200`

### DELETE /api/server-groups/:id
- **Response:** `200`

---

## 6. Nginx / Sites

### GET /api/servers/:id/sites
- **Response:** `200 [{id, domain, root, template, ssl_enabled, status}]`

### POST /api/servers/:id/sites
- **Request:** `{domain, root, template}`
- **Response:** `201 {id, config_path}` (runs `nginx -t`, rolls back on failure)

### GET /api/servers/:id/sites/:siteId
- **Response:** `200 {id, domain, root, template, config_path, ssl_enabled, status, config_content}`

### PUT /api/servers/:id/sites/:siteId
Edit config (generated from template fields, not raw string concat).
- **Request:** `{root?, template?}`
- **Response:** `200`

### DELETE /api/servers/:id/sites/:siteId
Requires confirmation.
- **Request:** `{confirm: "<domain>"}`
- **Response:** `200`

### POST /api/servers/:id/sites/:siteId/reload
- **Response:** `200` (runs `nginx -t` first, rolls back on failure)

### POST /api/servers/:id/sites/:siteId/test
- **Response:** `200 {ok, output}` (runs `nginx -t`)

### POST /api/servers/:id/sites/:siteId/stop
Remove symlink, reload.
- **Response:** `200`

---

## 7. Domains

### GET /api/servers/:id/domains
- **Response:** `200 [{domain, dns_resolves, dns_ip, ssl_expiry, health_status}]`

### GET /api/servers/:id/domains/:domain/check
DNS check, SSL expiry, domain health.
- **Response:** `200 {domain, dns_ip, expected_ip, dns_ok, ssl_expiry, ssl_days_left, http_status, health_ok}`

---

## 8. SSL

> **Certbot note:** HTTP-01 challenges require a **publicly reachable port 80**. For the **Master's own domain** (optional Let's Encrypt instead of self-signed), the operator enables `master_tls = letsencrypt` and the Master opens a temporary `:80` listener (bound to `0.0.0.0`) for the challenge, or runs Nginx on `:80` serving `/.well-known/acme-challenge/`. This is opt-in. For **managed servers' domains** (the common case here), the Agent runs `certbot --webroot`/`--standalone` on the managed server, which has its own port 80.

### POST /api/servers/:id/ssl/issue
1-click Certbot (runs on the managed server via the Agent).
- **Request:** `{domain, site_id?}`
- **Response:** `202 {job_id}` (async, progress via WebSocket)

### GET /api/servers/:id/ssl
- **Response:** `200 [{id, domain, provider, expires_at, auto_renew, days_left}]`

### GET /api/servers/:id/ssl/:certId
- **Response:** `200 {id, domain, provider, cert_path, key_path, expires_at, auto_renew}`

### POST /api/servers/:id/ssl/:certId/renew
- **Response:** `202 {job_id}`

### GET /api/servers/:id/ssl/expiring
Certificates expiring within 7 days.
- **Response:** `200 [{id, domain, expires_at, days_left}]`

---

## 9. Deploy

### GET /api/servers/:id/projects
- **Response:** `200 [{id, name, deploy_mode, runtime, status, current_release, port}]`

### POST /api/servers/:id/projects
- **Request:** `{name, deploy_mode, runtime, runtime_version?, source_type, source_url?, port?, env?}`
- **Response:** `201 {id}`

### GET /api/servers/:id/projects/:projectId
- **Response:** `200 {id, name, deploy_mode, runtime, ...}`

### PUT /api/servers/:id/projects/:projectId
- **Request:** `{name?, env?, webhook_enabled?}`
- **Response:** `200`

### DELETE /api/servers/:id/projects/:projectId
Requires confirmation.
- **Request:** `{confirm: "<project_name>"}`
- **Response:** `200`

### POST /api/servers/:id/projects/:projectId/deploy
Triggers deployment. Progress via WebSocket `/ws/deploy/:projectId`.
- **Response:** `202 {deployment_id}`

### POST /api/servers/:id/projects/:projectId/rollback
Rollback to previous release.
- **Response:** `202 {deployment_id}`

### GET /api/servers/:id/projects/:projectId/deployments
Deployment history.
- **Response:** `200 [{id, release, commit, status, started_at, finished_at, triggered_by}]`

### GET /api/servers/:id/projects/:projectId/deployments/:depId/log
- **Response:** `200 {log}` (deployment log content)

### POST /api/servers/:id/projects/:projectId/webhook
GitHub webhook. Not under `/api` auth; uses per-project webhook secret (HMAC-SHA256 verified). Optional IP allowlisting (R6.a).
- **Headers:** `X-Hub-Signature-256`, `X-GitHub-Event`
- **Response:** `200` (triggers deployment if push to configured branch)

### POST /api/servers/:id/projects/:projectId/env
Set env vars (vault-encrypted). Shown once if new values.
- **Request:** `{env: {KEY: VALUE, ...}}`
- **Response:** `200`

---

## 10. Docker (extends projects)

### GET /api/servers/:id/projects/:projectId/docker
- **Response:** `200 {image, image_digest, container_name, network_name, mem_limit, cpu_limit, restart_policy, health_check, read_only_root, status, ram_usage, cpu_usage, port}`

### PUT /api/servers/:id/projects/:projectId/docker
- **Request:** `{image?, dockerfile_path?, mem_limit?, cpu_limit?, restart_policy?, health_check?, read_only_root?}`
- **Response:** `200`

### POST /api/servers/:id/projects/:projectId/docker/scan
Optional Trivy scan.
- **Response:** `202 {job_id}`

### GET /api/servers/:id/projects/:projectId/docker/scans/:jobId
- **Response:** `200 {status, vulnerabilities}`

### GET /api/servers/:id/docker/settings
Docker Hub credentials (vault ID only, no secret).
- **Response:** `200 {hub_username, has_token}`

### PUT /api/servers/:id/docker/settings
- **Request:** `{hub_username?, hub_token?}` (token stored in vault, shown once)
- **Response:** `200`

---

## 11. Databases

### GET /api/servers/:id/databases
- **Response:** `200 [{id, type, version, port, bind, status}]`

### POST /api/servers/:id/databases
Install a DB server.
- **Request:** `{type, version, bind}`
- **Response:** `202 {job_id}` (async)

### GET /api/servers/:id/databases/:dbId
- **Response:** `200 {id, type, version, port, bind, status, instances: [...]}`

### DELETE /api/servers/:id/databases/:dbId
Requires confirmation.
- **Request:** `{confirm: "<type>"}`
- **Response:** `200`

### POST /api/servers/:id/databases/:dbId/instances
Create a per-project DB + user.
- **Request:** `{name, project_id?}`
- **Response:** `201 {id, name, username, password}` (password shown once)

### DELETE /api/servers/:id/databases/:dbId/instances/:instId
- **Request:** `{confirm: "<db_name>"}`
- **Response:** `200`

### GET /api/servers/:id/databases/:dbId/backups
- **Response:** `200 [{id, path, size, created_at}]`

### POST /api/servers/:id/databases/:dbId/backup
- **Response:** `202 {backup_file_id}`

---

## 12. Files

### GET /api/servers/:id/files
List files in a path (path-traversal protected; path must resolve within allowed bases).
- **Query:** `?path=`
- **Response:** `200 [{name, size, is_dir, mode, mod_time}]`

### POST /api/servers/:id/files/upload
- **Query:** `?path=` (multipart upload)
- **Request:** multipart form data
- **Response:** `201 {name, size}`

### GET /api/servers/:id/files/download
- **Query:** `?path=`
- **Response:** file stream

### PUT /api/servers/:id/files
Edit a text file.
- **Request:** `{path, content}`
- **Response:** `200`

### DELETE /api/servers/:id/files
Requires confirmation.
- **Query:** `?path=`
- **Request:** `{confirm: "YES"}`
- **Response:** `200`

### POST /api/servers/:id/files/extract
Zip extraction (zip-slip protected).
- **Request:** `{path, zip_name}`
- **Response:** `200 {extracted: N}`

### POST /api/servers/:id/files/git-pull
- **Query:** `?path=`
- **Response:** `200 {output}`

### GET /api/servers/:id/files/env
Get .env keys (values not shown).
- **Query:** `?path=`
- **Response:** `200 {keys: [KEY1, KEY2, ...]}`

### PUT /api/servers/:id/files/env
Set .env values (vault-encrypted). Values shown once if newly set.
- **Request:** `{path, env: {KEY: VALUE, ...}}`
- **Response:** `200`

---

## 13. Backups

### GET /api/backups
- **Query:** `?server_id=`
- **Response:** `200 [{id, server_id, type, target, schedule, retention_count, encryption, last_run_at, next_run_at}]`

### POST /api/backups
- **Request:** `{server_id, type, target, schedule, retention_count, encryption, target_type?, target_config?}`
- **Response:** `201 {id}`

### GET /api/backups/:id
- **Response:** `200 {id, server_id, type, target, ...}`

### PUT /api/backups/:id
- **Request:** `{schedule?, retention_count?}`
- **Response:** `200`

### DELETE /api/backups/:id
- **Response:** `200`

### GET /api/backups/:id/files
- **Response:** `200 [{id, path, size, checksum, created_at}]`

### POST /api/backups/:id/restore
One-click restore with confirmation.
- **Request:** `{file_id, confirm: "YES"}`
- **Response:** `202 {job_id}`

### POST /api/backups/:id/test-restore
Automatic restore test (verify backup integrity).
- **Response:** `202 {job_id}`

---

## 14. Cron

### GET /api/servers/:id/cron
- **Response:** `200 [{id, name, schedule, job_type, enabled, last_run_at, last_status}]`

### POST /api/servers/:id/cron
- **Request:** `{name, schedule, job_type, params, enabled}`
- **Response:** `201 {id}`

### PUT /api/servers/:id/cron/:jobId
- **Request:** `{name?, schedule?, params?, enabled?}`
- **Response:** `200`

### DELETE /api/servers/:id/cron/:jobId
- **Response:** `200`

---

## 15. Monitor

### GET /api/servers/:id/monitor
- **Response:** `200 {enabled, mode, interval_sec, ssh_user, thresholds, alert_channels}`

### PUT /api/servers/:id/monitor
- **Request:** `{enabled, mode, interval_sec?, ssh_user?, ssh_key_vault_id?, thresholds?, alert_channels?}`
- **Response:** `200`

### GET /api/servers/:id/monitor/metrics
Historical metrics.
- **Query:** `?from=&to=&resolution=10s|1m|5m`
- **Response:** `200 [{ts, cpu_pct, ram_used, ram_total, disk_used, disk_total, net_up, net_down, load1, load5, load15}]`

### WS /ws/metrics/:server_id
Live metrics stream (pushes every interval).

### GET /api/alerts
- **Query:** `?server_id=&acknowledged=`
- **Response:** `200 [{id, server_id, type, message, severity, acknowledged, triggered_at, resolved_at}]`

### POST /api/alerts/:id/acknowledge
- **Response:** `200`

---

## 16. Security

### GET /api/servers/:id/security
- **Response:** `200 {ufw_enabled, ufw_rules, ssh_port, root_password_login, fail2ban_enabled, auto_updates, rollback_timer_active}`

### POST /api/servers/:id/security/ufw
- **Request:** `{enabled}` (returns preview before applying)
- **Response:** `200 {preview}` or `202` (applied with rollback timer)

### POST /api/servers/:id/security/port
- **Request:** `{port, protocol, action: "open"|"close"}`
- **Response:** `200`

### POST /api/servers/:id/security/ssh-port
Change SSH port (with rollback timer: auto-revert if connection lost).
- **Request:** `{new_port}`
- **Response:** `202 {rollback_at}`

### POST /api/servers/:id/security/ssh-key
- **Request:** `{public_key}`
- **Response:** `200`

### POST /api/servers/:id/security/fail2ban
- **Request:** `{enabled}`
- **Response:** `200`

### POST /api/servers/:id/security/root-password-login
Disable root password login (verifies key login works first, keeps current SSH port open, rollback timer).
- **Request:** `{enabled: false}`
- **Response:** `202 {rollback_at}`

### POST /api/servers/:id/security/auto-updates
- **Request:** `{enabled}`
- **Response:** `200` (security-only by default, R5.a)

### POST /api/servers/:id/security/rollback/cancel
Cancel a pending rollback (confirms the change worked).
- **Response:** `200`

---

## 17. Keep-Alive

### GET /api/servers/:id/keepalive
- **Response:** `200 {enabled, interval_hours, duration_minutes, target_cpu_pct, last_run_at, last_run_duration}`

### PUT /api/servers/:id/keepalive
- **Request:** `{enabled, interval_hours?, duration_minutes?, target_cpu_pct?}`
- **Response:** `200`

---

## 18. Audit

### GET /api/audit
- **Query:** `?who=&server=&from=&to=&result=&limit=&offset=`
- **Response:** `200 [{seq, who, when, what, server_id, source_ip, result}]`

### GET /api/audit/verify
Verifies the hash chain integrity.
- **Response:** `200 {valid: true, entries: N, breaks: []}` or `200 {valid: false, breaks: [{seq, reason}]}`

---

## 19. Logs

### WS /ws/logs/:server_id
Live log stream (Nginx access/error, app logs, system journal).
- **Query:** `?type=nginx_access|nginx_error|app|journal&follow=true&lines=100`
- Server sends log lines as they arrive.

### GET /api/servers/:id/logs
Fetch historical log lines.
- **Query:** `?type=&from=&to=&limit=`
- **Response:** `200 {lines: [...]}`

---

## 20. Web Terminal

### WS /ws/terminal/:server_id
Admin-only. OFF by default (requires `allow_web_terminal = true` in settings). Requires 2FA re-auth to start (R1.a). Session recording ON by default (R1.d). Idle timeout (e.g., 5 min). Hard cap (e.g., 30 min).

- Client sends: `{type: "start", totp_code}` -> server validates 2FA, opens PTY on Agent via `terminal.session` action.
- Client sends: `{type: "input", data}` -> server relays to Agent PTY.
- Server sends: `{type: "output", data}` -> client renders in xterm.js.
- Server sends: `{type: "ended", reason}` -> session closed.

---

## 21. Health

### GET /healthz
Liveness probe.
- **Response:** `200 {status: "ok"}`

### GET /readyz
Readiness probe.
- **Response:** `200 {status: "ready"}` or `503 {status: "not ready", reason: "..."}`

---

## 22. CLI

### POST /api/cli/login
- **Request:** `{username, password, totp?, token_name, scope_servers, scope_actions, read_only, expires_at?}`
- **Response:** `200 {token}` (shown once)

### GET /api/cli/servers
(Token-auth, scoped to servers.)
- **Response:** `200 [{id, name, ip, status}]`

### POST /api/cli/servers/add
- **Request:** `{name, ip, port, user, ssh_key?}`
- **Response:** `202 {server_id, enrollment_id}`

### POST /api/cli/servers/:id/ssh
**Admin-only** (matches the web terminal rule). Returns a short-lived SSH session: the Master generates a temporary SSH key, asks the Agent to install its public key via the typed `security.ssh-key` action, returns the command + private key (shown once), and removes the key from the server when the session ends. No long-lived root key is stored on the Master (R12).
- **Response:** `200 {command, private_key, expires_at}` (private_key shown once)

---

## 23. Admin (vault + signing keys)

### GET /api/admin/vault/state
- **Response:** `200 {sealed: bool, initialized: bool}`

### POST /api/admin/vault/unseal
Unseal the vault. Available even when sealed (this is one of the two endpoints served in the sealed state, alongside `/healthz`). 2FA required if the Admin account has 2FA.
- **Request:** `{passphrase?, vault_key?}` (passphrase via Argon2id, or base64 `vault_key` from `GOPILOT_VAULT_KEY`)
- **Response:** `200 {sealed: false}` or `401` (wrong passphrase/key)

### POST /api/admin/vault/seal
Re-seal the vault (clears the master key from memory). Admin, 2FA-gated.
- **Response:** `200 {sealed: true}`

### GET /api/admin/signing-keys
List command-signing keys (rotation history).
- **Response:** `200 [{id, key_id, status, created_at, retired_at, grace_until}]` (no private keys)

### POST /api/admin/signing-keys/rotate
Rotate the active Ed25519 command-signing key. Admin, 2FA-gated. Generates a new keypair; the old key enters a 7-day grace (Agents accept both); after grace, only the new key.
- **Response:** `200 {old_key_id, new_key_id, grace_until}`

### POST /api/admin/signing-keys/:id/revoke
Immediately revoke a key (e.g., suspected compromise). Agents are notified on next connection.
- **Response:** `200`

### GET /api/admin/setup-token
(Admin) Generate a new one-time setup token (e.g., if the first admin was created via `init-admin` and a second bootstrap is needed, or to re-open registration in a disaster). Single-use, 15-min.
- **Response:** `200 {setup_token, expires_at}` (shown once)

---

## 24. Role Matrix

| Endpoint group | Admin | Developer | Viewer |
|---|---|---|---|
| Auth (login, logout, me, password) | Yes | Yes | Yes |
| 2FA setup/disable | Yes | Yes | Yes |
| Users (list, create, delete) | Yes | No | No |
| API Tokens (own) | Yes | Yes | Yes |
| Servers (read) | Yes | Yes | Yes |
| Servers (write, delete) | Yes | No | No |
| Server Groups (write, delete) | Yes | No | No |
| Sites (read) | Yes | Yes | Yes |
| Sites (write, delete) | Yes | Yes | No |
| Domains (check) | Yes | Yes | Yes |
| SSL (issue, renew) | Yes | Yes | No |
| Projects (read) | Yes | Yes | Yes |
| Projects (write) | Yes | Yes | No |
| Projects (delete) | Yes | No | No |
| Deploy (trigger, rollback) | Yes | Yes | No |
| Docker (read) | Yes | Yes | Yes |
| Docker (write) | Yes | Yes | No |
| Databases (read) | Yes | Yes | Yes |
| Databases (write, delete) | Yes | Yes | No |
| Files (read) | Yes | Yes | Yes |
| Files (write, delete) | Yes | Yes | No |
| Backups (read) | Yes | Yes | Yes |
| Backups (write, restore) | Yes | Yes | No |
| Cron (read) | Yes | Yes | Yes |
| Cron (write, delete) | Yes | Yes | No |
| Monitor (read) | Yes | Yes | Yes |
| Monitor (write) | Yes | Yes | No |
| Alerts (read, acknowledge) | Yes | Yes | Yes |
| Security (read) | Yes | Yes | No |
| Security (write) | Yes | No | No |
| Keep-Alive (read) | Yes | Yes | Yes |
| Keep-Alive (write) | Yes | Yes | No |
| Audit (read) | Yes | Yes | Yes |
| Audit (verify) | Yes | No | No |
| Logs (read) | Yes | Yes | Yes |
| Web Terminal | Yes | No | No |
| `gopilot server ssh` (CLI) | Yes | No | No |
| Vault (read entries) | Yes | No | No |
| Vault seal/unseal | Yes | No | No |
| Signing-key rotation/revoke | Yes | No | No |
| Setup token generation | Yes | No | No |
| Settings (global) | Yes | No | No |

---

## 25. Error Format

All errors return a consistent JSON body:

```json
{
  "error": {
    "code": "invalid_input",
    "message": "Domain must match the pattern ^([a-z0-9-]+\\.)+[a-z]{2,}$",
    "details": {}
  }
}
```

HTTP status codes:
- `200` OK
- `201` Created
- `202` Accepted (async job)
- `204` No Content
- `400` Bad Request (validation error)
- `401` Unauthorized
- `403` Forbidden (role/permission denied)
- `404` Not Found
- `409` Conflict (e.g., duplicate domain)
- `429` Too Many Requests (rate limited)
- `500` Internal Server Error

---

## 26. Rate Limiting

- Global: 100 req/min per IP (configurable).
- Login: 5 req/min per IP, 10 req/min per account.
- API token auth: 60 req/min per token.
- WebSocket: 1 connection per user per endpoint.

Rate limit headers: `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`.

---

## 27. OpenAPI Specification

The OpenAPI 3.1 specification is `docs/openapi.yaml`. An identical copy is embedded in the Master (`internal/openapi/openapi.yaml`) and CI fails if the two drift apart. The spec is the source of truth for request and response schemas.
