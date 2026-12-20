# Changelog

All notable changes to GoPilot are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.3] — 2026-12-20

Security hardening and robustness fixes. All are covered by tests.

### Fixed (security)

- **Start commands can no longer escape the per-project user.** A
  `start_command` beginning with `+` (or `!`, `@`, `-`, `:`) is a special
  systemd Exec prefix — `+` runs the command with FULL privileges,
  silently ignoring the unit's `User=` and every sandbox option, so
  `start_command: "+/bin/sh -c ..."` would have run the project as root.
  `deploy.validateStartCommand` now requires the first character to be an
  absolute path (`/...`) or a simple command name (ASCII letter) and
  rejects the five special prefixes; the stored value is re-validated at
  deploy time, and the agent's `systemd.write-unit` enforces the same rule
  on its `exec` field as defense in depth (a compromised master must not
  be able to smuggle the prefix past the master-side check). Tested per
  prefix at both layers. Found in external review; semantics confirmed
  against systemd.service(5).

### Fixed (robustness)

- **SSH bootstrap commands run under a per-command timeout** (60 s; the
  agent-binary upload gets 10 minutes). Previously only the TCP/SSH dial
  had a timeout, so a remote command that never exited (tee blocked on a
  full disk, a stalled link mid-upload) hung the bootstrap goroutine
  forever.
- **Values written into `/etc/gopilot/agent.env` are validated** before
  connecting: a newline in the master URL, signing pubkey/key id, cert
  fingerprint or server UUID would have injected an extra `GOPILOT_*`
  assignment line into the agent's environment.
- **A panicking scheduled job can no longer crash the master.** Every
  scheduler job goroutine (keepalive runs, metric collection, cron jobs,
  scheduled backups, alert delivery) runs under panic recovery: the panic
  is logged with a stack trace and audited, and the process survives.
- **A failed refresh-token purge is retried on the next sweep.** The old
  code stamped the 24-hour timestamp BEFORE the DELETE, so one failure
  silently slept for a day; the timestamp is now advanced only on success
  (and the state moved from a package-level global into the Scheduler).
- **Failed cron runs are audited as errors.** They used to be recorded
  with result "success", the failure buried in the message text.

### Tooling / hygiene

- `gofmt -l .` is empty again — the scheduler package had drifted to
  space indentation after v0.1.2.
- Verification rerun on this tree: `go build ./...`, `go vet ./...`,
  `go test -race -count=1 ./...` (22 packages, all green), and
  `gosec -tests=false -conf .gosec.config ./...` (Issues: 0).
- No migrations in this release; drop-in upgrade from v0.1.2. A project
  whose STORED start command begins with a special prefix now fails fast
  at deploy time with a clear error until the command is corrected.

## [0.1.2] — 2026-12-20

Fixes for twelve security and correctness issues, plus new features (listed under Added). New features work end to end and never return placeholder success responses.

### Fixed (correctness / security)

- **Refresh tokens now expire on the server.** `Refresh()` matches on
  `created_at > now − 7 days`, so a stolen token (and its whole rotation
  chain) dies with its lifetime instead of working forever. A daily
  scheduler job purges stale rows.
- **Zip/extract can no longer create setuid files.** Both extractors
  (`deploy/zip_slip.go`, agent `file.extract`) create files with
  `Mode().Perm()` instead of the archive's raw mode (which happily shipped
  4755 setuid binaries), and enforce a total-size cap (1 GiB) and an
  entry-count cap (10,000) in addition to the existing per-entry limit.
- **Rollback works.** Units now reference `<root>/current/...` (the symlink
  the deploy swaps) for `ExecStart`/`WorkingDirectory`, so the symlink swap
  actually changes the running code — previously `ExecStart` pointed at the
  release directory and rolling "back" did nothing.
- **The health check gates the NEW release.** Order is now build → symlink
  swap → restart → health check → (on failure) automatic symlink rollback
  and restart, with the rollback result reported. Previously the check ran
  before the swap and always tested the OLD release, making it decorative.
- **Laravel deploys actually restart.** The unit is `gopilot-<name>.service`
  (it was written as `gopilot-<name>-fpm.service` while the deploy restarted
  the bare name — never a match), and `artisan serve` binds the project's
  configured port instead of a hardcoded 8000.
- **`docker.run` cannot be bypassed.** The agent now walks the argument
  array and rejects `--privileged`, `--cap-add`, `--device`, host/none
  networking, `--pid/--ipc host`, bind mounts (named volumes only),
  root users, non-`no-new-privileges` `--security-opt`, and non-loopback
  `--publish` — instead of the old two substring checks that `--privileged
  -v /:/host` sailed through. `BuildRunArgs` validates the network name
  (`host` rejected).
- **SSL issuance can actually succeed.** The ACME account email is a
  required, validated parameter (Let's Encrypt rejects the hardcoded
  `admin@gopilot.local`), and every nginx template now serves
  `^~ /.well-known/acme-challenge/` from the certbot webroot, which no
  template previously exposed.
- **`install.sh` cosign verification works.** `--certificate-identity`
  now uses a regexp anchored at the GitHub Actions workflow URL (the old
  `mhmhthegreat@github` literal never matched any OIDC subject) and the
  correct issuer.
- **Viewers can no longer read arbitrary files.** `/api/servers/:id/files/read`
  and `/download` require Developer/Admin; Viewers keep the directory
  listing only.
- **Global request body limit (1 MiB)** on the web/API surface, exempting
  the two routes that enforce their own larger limits (zip upload, GitHub
  webhook). An oversized login payload is now a 413 instead of unbounded
  buffering.
- **Brute-force backoff can no longer overflow.** The exponent is capped
  before shifting — previously ~35 consecutive failures made
  `1<<(n-1) * time.Second` wrap negative and the lock silently disappeared.
- **Units get `EnvironmentFile` and `ReadWritePaths`.** `ProtectSystem=strict`
  previously made the whole filesystem read-only for the app (nothing could
  write anywhere) and the `.env` file was written but never loaded. The
  start command is now per-project (`start_command`, validated: single
  printable line) with sane per-runtime defaults instead of hardcoded
  entry points (`app.py`, `dist/server.js`, `target/release/app`).
- **Session resumption cannot skip TOFU pinning.** The agent's TLS config
  disables session caching, so `VerifyPeerCertificate` (the CA-fingerprint
  pin check) runs on every connection.

### Added

- **Background deploys with live build logs.** Deploy runs outside the
  HTTP request (202 + deployment id); each step streams to the
  notifications WebSocket and `GET .../deployments/{id}/log`, and the full
  log persists on the deployment row.
- **Environment variable manager with vault-encrypted values.** `Env` from
  project create is actually stored now (sealed per var in `project_env` —
  the old code wrote a plaintext JSON blob and never used it), plus
  GET/PUT/DELETE `/projects/{id}/env` (list returns names only), rendered
  into `.env` at deploy time with 0600.
- **Git: branch + commit choice, private repos, branch-matched auto-deploy.**
  Per-project `branch` (webhook pushes to other branches get a 200
  "ignored" instead of deploying), optional commit pinning, per-project
  ed25519 deploy keys (private half vault-sealed) for SSH repos, and
  `git.clone` now runs as the per-project user instead of root.
- **Databases: MySQL, MongoDB and Redis are real.** `db.create`/`db.drop`
  run actual `mysql`/`mongosh createUser`/`redis-cli ACL` commands with
  every result checked (previously: honest 501s; before that: fake
  successes).
- **Nginx site edit** (`PUT /api/servers/:id/sites/:siteId`: root +
  template, SSL state preserved) plus HTTP→HTTPS redirect on port 80 when
  SSL is on, security headers (HSTS/nosniff/DENY/referrer) and gzip in the
  templates.
- **Backups: retention pruning and verified test restore.** Each run prunes
  archives beyond `retention_count` (rows AND files on the server);
  `POST /api/backups/{id}/files/{fileId}/test-restore` decrypts + extracts
  into a scratch dir, reports the file count/size, then cleans up — proving
  the backup is good before you need it.
- **Alerts: Slack, Telegram and email.** `notify.NotifyAlert` pushes
  server-offline, SSL-renew-failure and monitor alerts to every configured
  channel (admin settings keys `alert_slack_webhook`,
  `alert_telegram_token`+`alert_telegram_chat`, `alert_email`).
- **Audit export and log shipping.** `GET /api/audit/export?format=csv|json`
  (admin) streams the full hash-chained journal for compliance or external
  ingestion.
- **Require-2FA policy.** With `require_2fa=1` in admin settings, sessions
  without 2FA are locked to the enrollment flow until they enroll.
- **UI: dark mode** (persisted toggle), **command palette** (Ctrl/Cmd+K,
  keyboard-navigable, built from the live sidebar), **CSV export** on the
  servers/sites/projects/audit tables, **mobile drawer navigation** +
  responsive tables, deploy-log viewer, env-var manager UI, site edit modal,
  server-name breadcrumbs, and the ACME email field on the SSL form.

### Tooling / hygiene

- Toolchain unified at **Go 1.26.12** across go.mod, CI and Dockerfile;
  `x/net` and `quic-go` upgraded — `govulncheck ./...` reports **no
  reachable vulnerabilities**.
- gosec runs with a checked-in `.gosec.config`; the suppressed rules and
  the reason for each are documented in SECURITY.md. All findings that
  remain active are individually annotated with `#nosec` justifications
  (TOFU pinning, RFC 6238 SHA-1, scheduling jitter, …).
- OpenAPI spec updated to 0.1.2 and synced between `docs/` and
  `internal/openapi/` (CI fails on drift).
- All test suites pass (`go test -race ./...`, 22 packages).

## [0.1.1] — 2026-12-18

A stabilisation release: many bug and security fixes across the web panel, agents and the deploy pipeline. Features that were placeholders are now either implemented or return an explicit "not implemented" error, a scheduler was added, and the fixes are covered by integration and Playwright end-to-end tests. Highlights:

- Scheduler loops (cron, backup schedules, keepalive, monitor collection with
  nobody watching, offline detection, SSL auto-renew).
- Real backup restore + AES-256-GCM encryption with vault-sealed keys;
  real SSH config changes with 5-minute auto-revert; real `ufw` flow that
  cannot lock out SSH.
- Agent symlink-escape fix (`EvalSymlinks` re-check), CA pinning instead of
  leaf pinning (ECDSA P-256 CA for browser compatibility), WebSocket origin
  validation, two-phase 2FA enrollment.
- Frontend: 401 refresh-and-retry, live notification feed, real dashboard
  activity, dead JS dependencies removed (~90 KB), file-manager
  upload/download/rename, accessibility pass.

## [0.1.0] — 2026-12-08

Initial public release.
