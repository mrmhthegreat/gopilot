# GoPilot Data Model

## 1. Overview

GORM with SQLite (default) or PostgreSQL (optional). Migrations by **golang-migrate** (not AutoMigrate alone). Main DB holds config, users, audit, vault. Separate metrics DB file for time-series.

Notation: PK = primary key, FK = foreign key, nullable = may be NULL.

---

## 2. Tables (Main DB)

### 2.1 users

| Field | Type | Constraints | Notes |
|---|---|---|---|
| id | uint | PK, auto-increment | |
| username | string(64) | unique, not null | |
| password_hash | string(128) | not null | Argon2id encoded |
| password_salt | string(32) | not null | Unique per user |
| password_pepper_vault_id | uint | FK -> vault_entries.id, nullable | Optional pepper |
| role | string(16) | not null | `admin`, `developer`, `viewer` |
| totp_secret | []byte | nullable | Encrypted (vault data key) |
| totp_enabled | bool | default false | |
| recovery_codes_argon2 | text | nullable | JSON array of `{salt, hash}` (Argon2id) |
| last_totp_timestep | int64 | nullable | Replay protection |
| failed_login_count | int | default 0 | Per-account counter |
| locked_until | timestamp | nullable | **Capped** at 15 min from last failure |
| created_at | timestamp | | |
| updated_at | timestamp | | |

Indexes: `idx_users_username` (unique).

---

### 2.2 setup_tokens

One-time first-admin setup tokens.

| Field | Type | Constraints | Notes |
|---|---|---|---|
| id | uint | PK | |
| token_hash | string(64) | not null, unique | SHA-256 |
| expires_at | timestamp | not null | 15 min from creation |
| used | bool | default false | |
| used_at | timestamp | nullable | |
| created_at | timestamp | | |

Indexes: `idx_setup_tokens_token_hash` (unique).

---

### 2.3 api_tokens

| Field | Type | Constraints | Notes |
|---|---|---|---|
| id | uint | PK | |
| user_id | uint | FK -> users.id | |
| name | string(64) | not null | |
| token_hash | string(64) | not null, unique | SHA-256 |
| scope_servers | string(256) | nullable | Comma-separated IDs or `*` |
| scope_actions | string(256) | nullable | Comma-separated actions or `*` |
| read_only | bool | default false | |
| expires_at | timestamp | nullable | |
| last_used_at | timestamp | nullable | |
| created_at | timestamp | | |

Indexes: `idx_api_tokens_token_hash` (unique), `idx_api_tokens_user_id`.

---

### 2.4 refresh_tokens

Rotating, reuse-detection.

| Field | Type | Constraints | Notes |
|---|---|---|---|
| id | uint | PK | |
| user_id | uint | FK -> users.id | |
| token_hash | string(64) | not null, unique | SHA-256 |
| chain_id | string(36) | not null | UUID; groups a rotation chain |
| used | bool | default false | |
| revoked | bool | default false | Set on reuse detection |
| created_at | timestamp | | |
| used_at | timestamp | nullable | |

Indexes: `idx_refresh_tokens_token_hash` (unique), `idx_refresh_tokens_user_id`, `idx_refresh_tokens_chain_id`.

**Reuse detection:** a token with `used=true` presented again → entire chain `revoked=true`.

---

### 2.5 servers

| Field | Type | Constraints | Notes |
|---|---|---|---|
| id | uint | PK | |
| uuid | string(36) | unique, not null | Matches cert CN |
| name | string(64) | not null | |
| ip | string(45) | not null | |
| ssh_port | int | default 22 | |
| ssh_user | string(32) | default `root` | |
| ssh_key_vault_id | uint | FK -> vault_entries.id, nullable | **NULL after bootstrap key deletion (R12)** |
| ssh_key_deleted | bool | default false | True after bootstrap key wiped |
| retain_ssh_key | bool | default false | Operator opt-in to keep the key |
| ssh_host_key | string(256) | nullable | Pinned (TOFU) |
| region | string(32) | nullable | |
| provider | string(16) | nullable | `hetzner`, `digitalocean`, `vultr`, `existing` |
| provider_id | string(64) | nullable | |
| group_id | uint | FK -> server_groups.id, nullable | |
| status | string(16) | not null | `online`, `offline`, `enrolling`, `error` |
| status_message | string(256) | nullable | |
| last_seen_at | timestamp | nullable | |
| agent_cert_serial | string(64) | nullable | |
| agent_cert_expires_at | timestamp | nullable | |
| agent_pinned_signing_key_ids | string(128) | nullable | Comma-separated; for rotation overlap |
| created_at | timestamp | | |
| updated_at | timestamp | | |

Indexes: `idx_servers_uuid` (unique), `idx_servers_name`, `idx_servers_group_id`, `idx_servers_status`.

---

### 2.6 server_groups

| Field | Type | Constraints | Notes |
|---|---|---|---|
| id | uint | PK | |
| name | string(32) | not null | |
| color | string(7) | nullable | |
| created_at | timestamp | | |

Indexes: `idx_server_groups_name` (unique).

---

### 2.7 agent_enrollments

| Field | Type | Constraints | Notes |
|---|---|---|---|
| id | uint | PK | |
| server_id | uint | FK -> servers.id | |
| token_hash | string(64) | not null, unique | |
| expires_at | timestamp | not null | 15 min |
| used | bool | default false | |
| used_at | timestamp | nullable | |
| created_at | timestamp | | |

Indexes: `idx_agent_enrollments_token_hash` (unique), `idx_agent_enrollments_server_id`.

---

### 2.8 agent_certificates

**CSR flow:** the Master stores the cert + public key only. **No private key column.**

| Field | Type | Constraints | Notes |
|---|---|---|---|
| id | uint | PK | |
| server_id | uint | FK -> servers.id | |
| serial | string(64) | unique, not null | |
| public_key | []byte | not null | Agent's Ed25519 public key (from CSR) |
| csr | []byte | nullable | Stored for audit |
| cert_pem | []byte | not null | The signed certificate |
| issued_at | timestamp | not null | |
| expires_at | timestamp | not null | 24h nominal |
| revoked | bool | default false | |
| revoked_at | timestamp | nullable | |

Indexes: `idx_agent_certs_server_id`, `idx_agent_certs_serial` (unique), `idx_agent_certs_expires_at`.

---

### 2.9 ca_revoked_certs

| Field | Type | Constraints | Notes |
|---|---|---|---|
| serial | string(64) | PK | |
| revoked_at | timestamp | not null | |

---

### 2.10 signing_keys

Ed25519 command-signing key rotation history.

| Field | Type | Constraints | Notes |
|---|---|---|---|
| id | uint | PK | |
| key_id | string(16) | unique, not null | Short ID included in Command.key_id |
| public_key | []byte | not null | Ed25519 public key |
| private_key_wrapped | []byte | not null | AES-256-GCM wrapped with vault master key |
| status | string(16) | not null | `active`, `retired`, `revoked` |
| created_at | timestamp | | |
| retired_at | timestamp | nullable | |
| grace_until | timestamp | nullable | 7 days after retirement; Agents accept both keys until this |

Indexes: `idx_signing_keys_key_id` (unique), `idx_signing_keys_status`.

---

### 2.11 agent_nonces (optional Master-side tracking)

The authoritative nonce store is Agent-side (`/var/lib/gopilot/nonces.db`). This table is optional, used if the Master also wants to track issued command nonces for forensics.

| Field | Type | Constraints | Notes |
|---|---|---|---|
| id | uint | PK | |
| server_id | uint | FK -> servers.id | |
| nonce | string(32) | not null | 128-bit hex |
| command_id | string(36) | not null | |
| issued_at | timestamp | not null | |

Indexes: `idx_agent_nonces_server_nonce` (server_id, nonce), `idx_agent_nonces_issued_at`.

---

### 2.12 sites (Nginx)

| Field | Type | Constraints | Notes |
|---|---|---|---|
| id | uint | PK | |
| server_id | uint | FK -> servers.id | |
| domain | string(255) | not null | |
| root | string(255) | not null | |
| template | string(16) | not null | `static`, `php`, `node`, `python`, `go`, `laravel` |
| config_path | string(255) | not null | |
| ssl_enabled | bool | default false | |
| ssl_cert_id | uint | FK -> ssl_certificates.id, nullable | |
| status | string(16) | not null | `active`, `stopped`, `error` |
| created_at | timestamp | | |
| updated_at | timestamp | | |

Indexes: `idx_sites_server_id`, `idx_sites_domain`, `idx_sites_server_domain` (unique).

---

### 2.13 ssl_certificates

| Field | Type | Constraints | Notes |
|---|---|---|---|
| id | uint | PK | |
| server_id | uint | FK -> servers.id | |
| domain | string(255) | not null | |
| provider | string(16) | default `letsencrypt` | |
| cert_path | string(255) | | |
| key_path | string(255) | | |
| chain_path | string(255) | nullable | |
| expires_at | timestamp | | |
| auto_renew | bool | default true | |
| last_renewed_at | timestamp | nullable | |
| created_at | timestamp | | |

Indexes: `idx_ssl_certs_expires_at`, `idx_ssl_certs_server_domain`.

---

### 2.14 projects

| Field | Type | Constraints | Notes |
|---|---|---|---|
| id | uint | PK | |
| server_id | uint | FK -> servers.id | |
| name | string(64) | not null | |
| deploy_mode | string(16) | not null | `direct_go`, `docker` |
| runtime | string(16) | nullable | `python`, `node`, `go`, `rust`, `laravel`, `docker` |
| runtime_version | string(16) | nullable | |
| source_type | string(16) | not null | `git`, `zip`, `dockerfile`, `docker_image` |
| source_url | string(512) | nullable | |
| root_path | string(255) | not null | |
| port | int | nullable | Container port (Docker) |
| system_user | string(32) | nullable | Per-project unprivileged user (e.g., `gopilot-mysite`) |
| env_vault_ids | string(256) | nullable | Comma-separated vault entry IDs |
| webhook_secret_hash | string(64) | nullable | |
| webhook_enabled | bool | default false | |
| current_release | string(64) | nullable | |
| status | string(16) | not null | `running`, `stopped`, `error`, `deploying` |
| created_at | timestamp | | |
| updated_at | timestamp | | |

Indexes: `idx_projects_server_id`, `idx_projects_name`, `idx_projects_server_name` (unique).

---

### 2.15 deployments

| Field | Type | Constraints | Notes |
|---|---|---|---|
| id | uint | PK | |
| project_id | uint | FK -> projects.id | |
| release | string(64) | not null | |
| commit | string(40) | nullable | |
| status | string(16) | not null | `running`, `success`, `failed`, `rolled_back` |
| started_at | timestamp | | |
| finished_at | timestamp | nullable | |
| log_path | string(255) | nullable | |
| triggered_by | string(64) | not null | `user:<id>`, `webhook`, `cron` |
| trigger_ip | string(45) | nullable | |
| created_at | timestamp | | |

Indexes: `idx_deployments_project_id`, `idx_deployments_status`.

---

### 2.16 databases

| Field | Type | Constraints | Notes |
|---|---|---|---|
| id | uint | PK | |
| server_id | uint | FK -> servers.id | |
| type | string(16) | not null | `mysql`, `postgres`, `mongodb`, `redis` |
| version | string(16) | | |
| port | int | | |
| root_password_vault_id | uint | FK -> vault_entries.id | |
| bind | string(16) | default `localhost` | `localhost` or `internal` |
| container_name | string(64) | nullable | |
| status | string(16) | | |
| created_at | timestamp | | |

Indexes: `idx_databases_server_id`, `idx_databases_server_type` (unique).

---

### 2.17 database_instances

| Field | Type | Constraints | Notes |
|---|---|---|---|
| id | uint | PK | |
| database_id | uint | FK -> databases.id | |
| project_id | uint | FK -> projects.id, nullable | |
| name | string(64) | | |
| username | string(64) | | |
| password_vault_id | uint | FK -> vault_entries.id | |
| created_at | timestamp | | |

Indexes: `idx_db_instances_database_id`, `idx_db_instances_project_id`.

---

### 2.18 backups

| Field | Type | Constraints | Notes |
|---|---|---|---|
| id | uint | PK | |
| server_id | uint | FK -> servers.id | |
| type | string(16) | not null | `site`, `database`, `full` |
| target | string(128) | | |
| schedule | string(32) | | Cron or `daily`/`weekly` |
| retention_count | int | default 7 | |
| encryption | string(16) | default `age` | `age`, `aes256gcm` |
| target_type | string(16) | default `local` | `local`, `s3`, `sftp` |
| target_config | text | nullable | JSON |
| last_run_at | timestamp | nullable | |
| next_run_at | timestamp | nullable | |
| created_at | timestamp | | |

Indexes: `idx_backups_server_id`, `idx_backups_next_run_at`.

---

### 2.19 backup_files

| Field | Type | Constraints | Notes |
|---|---|---|---|
| id | uint | PK | |
| backup_id | uint | FK -> backups.id | |
| path | string(512) | | |
| size | int64 | | |
| checksum | string(64) | | SHA-256 |
| encryption_key_vault_id | uint | FK -> vault_entries.id, nullable | |
| created_at | timestamp | | |

Indexes: `idx_backup_files_backup_id`.

---

### 2.20 cron_jobs

| Field | Type | Constraints | Notes |
|---|---|---|---|
| id | uint | PK | |
| server_id | uint | FK -> servers.id | |
| name | string(64) | | |
| schedule | string(32) | | Cron |
| job_type | string(32) | not null | Allowlisted type (no raw shell) |
| params | text | | JSON, validated per job_type |
| enabled | bool | default true | |
| last_run_at | timestamp | nullable | |
| last_status | string(16) | nullable | |
| created_at | timestamp | | |

Indexes: `idx_cron_jobs_server_id`.

---

### 2.21 monitor_settings

| Field | Type | Constraints | Notes |
|---|---|---|---|
| id | uint | PK | |
| server_id | uint | FK -> servers.id, unique | |
| enabled | bool | default false | |
| mode | string(16) | default `agent` | `agent`, `agentless` |
| interval_sec | int | default 10 | Min 10 (agent), 30 (agentless) |
| ssh_user | string(32) | nullable | Agentless mode |
| ssh_key_vault_id | uint | FK -> vault_entries.id, nullable | |
| thresholds | text | | JSON |
| alert_channels | text | nullable | JSON |
| created_at | timestamp | | |
| updated_at | timestamp | | |

---

### 2.22 alerts

| Field | Type | Constraints | Notes |
|---|---|---|---|
| id | uint | PK | |
| server_id | uint | FK -> servers.id | |
| type | string(32) | | `cpu`, `ram`, `disk`, `offline`, `site_down` |
| message | string(256) | | |
| severity | string(8) | | `warning`, `critical` |
| acknowledged | bool | default false | |
| acknowledged_by | uint | FK -> users.id, nullable | |
| triggered_at | timestamp | | |
| resolved_at | timestamp | nullable | |

Indexes: `idx_alerts_server_id`, `idx_alerts_triggered_at`, `idx_alerts_acknowledged`.

---

### 2.23 audit_entries

Hash-chained, append-only (see ARCHITECTURE 6.1).

| Field | Type | Constraints | Notes |
|---|---|---|---|
| id | uint | PK | |
| seq | int | unique, not null | Monotonic, gapless |
| prev_hash | string(64) | not null | |
| hash | string(64) | not null | HMAC-SHA256 (vault-keyed) |
| who | string(64) | not null | `user:<id>`, `system`, `agent:<uuid>` |
| when | timestamp | not null | |
| what | string(512) | not null | |
| server_id | uint | nullable | |
| source_ip | string(45) | nullable | |
| result | string(8) | not null | `success`, `failure`, `error` |

Indexes: `idx_audit_seq` (unique), `idx_audit_when`, `idx_audit_server_id`, `idx_audit_who`.

DB triggers (SQLite):
```sql
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_entries
BEGIN
  SELECT RAISE(ABORT, 'audit_entries is append-only');
END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_entries
BEGIN
  SELECT RAISE(ABORT, 'audit_entries is append-only');
END;
```

**Note:** these triggers are a tripwire, not a hard boundary. An attacker with DB write can drop them. External log shipping is the real boundary (planned).

---

### 2.24 vault_entries

| Field | Type | Constraints | Notes |
|---|---|---|---|
| id | uint | PK | |
| name | string(64) | not null | |
| type | string(32) | not null | `provider_token`, `ssh_key`, `db_password`, `env_var`, `docker_token`, `backup_key`, `signing_key_wrap` |
| wrapped_data_key | []byte | not null | AES-256-GCM wrapped with master key |
| encrypted_value | []byte | not null | |
| nonce | []byte | not null | |
| tags | string(256) | nullable | |
| high_privilege | bool | default false | 2FA re-auth to create/replace |
| created_at | timestamp | | |
| updated_at | timestamp | | |
| last_accessed_at | timestamp | nullable | |

Indexes: `idx_vault_name`, `idx_vault_type`.

---

### 2.25 docker_projects

| Field | Type | Constraints | Notes |
|---|---|---|---|
| id | uint | PK | |
| project_id | uint | FK -> projects.id, unique | |
| image | string(255) | nullable | |
| image_digest | string(71) | nullable | sha256 digest (pinning) |
| dockerfile_path | string(255) | nullable | |
| container_name | string(64) | | |
| network_name | string(64) | | Per-project network |
| mem_limit | string(16) | default `512m` | |
| cpu_limit | string(16) | default `1.0` | |
| pid_limit | int | default 100 | |
| restart_policy | string(16) | default `unless-stopped` | |
| health_check | string(128) | nullable | |
| read_only_root | bool | default true | |
| created_at | timestamp | | |
| updated_at | timestamp | | |

---

### 2.26 docker_settings

| Field | Type | Constraints | Notes |
|---|---|---|---|
| id | uint | PK | |
| server_id | uint | FK -> servers.id, unique | |
| hub_username | string(64) | nullable | |
| hub_token_vault_id | uint | FK -> vault_entries.id, nullable | Shown once |
| created_at | timestamp | | |
| updated_at | timestamp | | |

---

### 2.27 keepalive_settings

| Field | Type | Constraints | Notes |
|---|---|---|---|
| id | uint | PK | |
| server_id | uint | FK -> servers.id, unique | |
| enabled | bool | default false | |
| interval_hours | int | default 2 | |
| duration_minutes | int | default 10 | Max 30 |
| target_cpu_pct | int | default 25 | 25-30 |
| last_run_at | timestamp | nullable | |
| last_run_duration | int | nullable | Seconds |
| created_at | timestamp | | |
| updated_at | timestamp | | |

---

### 2.28 security_settings

| Field | Type | Constraints | Notes |
|---|---|---|---|
| id | uint | PK | |
| server_id | uint | FK -> servers.id, unique | |
| ufw_enabled | bool | default false | |
| ssh_port | int | default 22 | |
| root_password_login | bool | default true | |
| fail2ban_enabled | bool | default false | |
| auto_updates | bool | default false | Security-only |
| rollback_timer_active | bool | default false | |
| rollback_expires_at | timestamp | nullable | |
| created_at | timestamp | | |
| updated_at | timestamp | | |

---

### 2.29 settings

Global Master settings (key-value).

| Field | Type | Constraints | Notes |
|---|---|---|---|
| key | string(64) | PK | |
| value | text | | |
| updated_at | timestamp | | |

Example keys: `vault_sealed` (bool), `vault_initialized`, `ca_initialized`, `allow_web_terminal` (R1.c, default false), `active_signing_key_id`, `hsts_preload` (default false), `master_tls_mode` (`selfsigned` | `letsencrypt`), `master_domain`.

---

## 3. Metrics DB (separate SQLite file)

### 3.1 metrics_raw (10s, 24h)

| Field | Type |
|---|---|
| server_id | int |
| ts | int64 |
| cpu_pct | float |
| ram_used | int64 |
| ram_total | int64 |
| disk_used | int64 |
| disk_total | int64 |
| net_up | float |
| net_down | float |
| load1 | float |
| load5 | float |
| load15 | float |

Index: `idx_metrics_raw_server_ts` (server_id, ts).

### 3.2 metrics_1m (1m, 7d) — same fields, averaged.

### 3.3 metrics_5m (5m, 30d) — same fields, averaged.

### 3.4 Downsampling and Retention

- `metrics_raw` (10s) → `metrics_1m` (avg over 6).
- `metrics_1m` (1m) → `metrics_5m` (avg over 5).
- Retention: raw 24h, 1m 7d, 5m 30d.

### 3.5 metric_buffer (Agent-side, /var/lib/gopilot/metrics-buffer.db)

When Master unreachable, Agent buffers locally. On reconnect, backfills.

| Field | Type |
|---|---|
| ts | int64 |
| cpu_pct | float |
| ram_used | int64 |
| ram_total | int64 |
| disk_used | int64 |
| disk_total | int64 |
| net_up | float |
| net_down | float |
| load1 | float |
| load5 | float |
| load15 | float |

---

## 4. Agent-Side Local Stores (not in Master DB)

These live on the Agent host, not the Master DB:

| Path | Purpose |
|---|---|
| `/etc/gopilot/agent.yaml` | Config (Master URL, server UUID) |
| `/etc/gopilot/agent.crt` | Client cert (mode 0644) |
| `/etc/gopilot/agent.key` | **Private key (mode 0600, never transmitted)** |
| `/etc/gopilot/enrollment-token` | Single-use enrollment token (deleted after use) |
| `/var/lib/gopilot/nonces.db` | **Persisted nonce store** (SQLite) |
| `/var/lib/gopilot/session-counter` | Monotonic session counter (defense vs nonce-store rollback) |
| `/var/lib/gopilot/metrics-buffer.db` | Metric buffer for offline backfill |
| `/var/lib/gopilot/projects/<name>/` | Per-project home dirs |

---

## 5. Relationships Summary

```
users 1---* api_tokens
users 1---* refresh_tokens
setup_tokens (standalone, used once)

server_groups 1---* servers
servers 1---* sites
servers 1---* projects
servers 1---* databases
servers 1---* backups
servers 1---* cron_jobs
servers 1---1 monitor_settings
servers 1---1 keepalive_settings
servers 1---1 security_settings
servers 1---1 docker_settings
servers 1---* agent_enrollments
servers 1---* agent_certificates

signing_keys (standalone rotation history; active one referenced by settings.active_signing_key_id)

sites *---1 ssl_certificates
projects 1---* deployments
projects 1---1 docker_projects
databases 1---* database_instances
backups 1---* backup_files
vault_entries 1---* (referenced by servers, projects, databases, etc.)
```

---

## 6. Migration Strategy

- Migrations are SQL files in `migrations/`, numbered, applied by **golang-migrate** (embedded with `go:embed`).
- AutoMigrate is **not** used for schema changes in production.
- Each migration is a numbered `.up.sql` / `.down.sql` pair in `internal/db/migrations/`. They run automatically, in order, when the Master starts:
  - `000001_init`
  - `000002_servers`
  - `000003_nginx_ssl`
  - `000004_deploy`
  - `000005_docker`
  - `000006_db_files_backup_cron_security`
  - `000007_monitor`
  - `000008_keepalive`
  - `000009_api_tokens`
  - `000010_notify`
  - `000011_monitor_ext`
  - `000012_server_acl`
  - `000013_signing_keys`
  - `000014_backup_keys`
  - `000015_deploy_ext`

---

## 7. Index Strategy

- All FKs indexed.
- Unique constraints prevent duplicates.
- Time-based indexes for time-series (audit.when, metrics.ts, ssl.expires_at).
- Audit `seq` unique for monotonicity.
