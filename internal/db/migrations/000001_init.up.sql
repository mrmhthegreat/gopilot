-- 000001_init.up.sql
-- Initial schema for GoPilot Master.
-- See internal/db/migrations for the full data model.
--
-- This migration creates the foundation tables for M1a:
--   - settings (global key-value)
--   - users
--   - setup_tokens
--   - api_tokens
--   - refresh_tokens
--   - vault_entries
--   - audit_entries (+ append-only triggers)
--   - ca_revoked_certs
--   - signing_keys
--   - agent_enrollments
--   - agent_certificates
--   - agent_nonces (optional Master-side tracking)

-- settings: global Master configuration (key-value).
CREATE TABLE settings (
    key         TEXT PRIMARY KEY,
    value       TEXT,
    updated_at  DATETIME
);

-- users: registered users (first admin created via setup token or init-admin).
CREATE TABLE users (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    username                TEXT NOT NULL UNIQUE,
    password_hash           TEXT NOT NULL,
    password_salt           TEXT NOT NULL,
    password_pepper_vault_id INTEGER,
    role                    TEXT NOT NULL DEFAULT 'viewer',
    totp_secret             BLOB,
    totp_enabled            INTEGER NOT NULL DEFAULT 0,
    recovery_codes_argon2   TEXT,
    last_totp_timestep      INTEGER,
    failed_login_count      INTEGER NOT NULL DEFAULT 0,
    locked_until            DATETIME,
    created_at              DATETIME,
    updated_at              DATETIME
);
CREATE INDEX idx_users_username ON users(username);

-- setup_tokens: one-time first-admin setup tokens.
CREATE TABLE setup_tokens (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash  TEXT NOT NULL UNIQUE,
    expires_at  DATETIME NOT NULL,
    used        INTEGER NOT NULL DEFAULT 0,
    used_at     DATETIME,
    created_at  DATETIME
);
CREATE INDEX idx_setup_tokens_token_hash ON setup_tokens(token_hash);

-- api_tokens: scoped CLI/API tokens.
CREATE TABLE api_tokens (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         INTEGER NOT NULL,
    name            TEXT NOT NULL,
    token_hash      TEXT NOT NULL UNIQUE,
    scope_servers   TEXT,
    scope_actions   TEXT,
    read_only       INTEGER NOT NULL DEFAULT 0,
    expires_at      DATETIME,
    last_used_at    DATETIME,
    created_at      DATETIME,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX idx_api_tokens_token_hash ON api_tokens(token_hash);
CREATE INDEX idx_api_tokens_user_id ON api_tokens(user_id);

-- refresh_tokens: rotating refresh tokens with reuse detection.
CREATE TABLE refresh_tokens (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER NOT NULL,
    token_hash  TEXT NOT NULL UNIQUE,
    chain_id    TEXT NOT NULL,
    used        INTEGER NOT NULL DEFAULT 0,
    revoked     INTEGER NOT NULL DEFAULT 0,
    created_at  DATETIME,
    used_at     DATETIME,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX idx_refresh_tokens_token_hash ON refresh_tokens(token_hash);
CREATE INDEX idx_refresh_tokens_user_id ON refresh_tokens(user_id);
CREATE INDEX idx_refresh_tokens_chain_id ON refresh_tokens(chain_id);

-- vault_entries: envelope-encrypted secrets.
CREATE TABLE vault_entries (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    name                TEXT NOT NULL,
    type                TEXT NOT NULL,
    wrapped_data_key    BLOB NOT NULL,
    encrypted_value     BLOB NOT NULL,
    nonce               BLOB NOT NULL,
    tags                TEXT,
    high_privilege      INTEGER NOT NULL DEFAULT 0,
    created_at          DATETIME,
    updated_at          DATETIME,
    last_accessed_at    DATETIME
);
CREATE INDEX idx_vault_name ON vault_entries(name);
CREATE INDEX idx_vault_type ON vault_entries(type);

-- audit_entries: hash-chained, append-only journal.
CREATE TABLE audit_entries (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    seq         INTEGER NOT NULL UNIQUE,
    prev_hash   TEXT NOT NULL,
    hash        TEXT NOT NULL UNIQUE,
    who         TEXT NOT NULL,
    when_ts     DATETIME NOT NULL,
    what        TEXT NOT NULL,
    server_id   INTEGER,
    source_ip   TEXT,
    result      TEXT NOT NULL
);
CREATE INDEX idx_audit_seq ON audit_entries(seq);
CREATE INDEX idx_audit_when ON audit_entries(when_ts);
CREATE INDEX idx_audit_server_id ON audit_entries(server_id);
CREATE INDEX idx_audit_who ON audit_entries(who);

-- Append-only triggers: block UPDATE and DELETE.
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_entries
BEGIN
    SELECT RAISE(ABORT, 'audit_entries is append-only');
END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_entries
BEGIN
    SELECT RAISE(ABORT, 'audit_entries is append-only');
END;

-- ca_revoked_certs: CRL entries.
CREATE TABLE ca_revoked_certs (
    serial      TEXT PRIMARY KEY,
    revoked_at  DATETIME NOT NULL
);

-- signing_keys: Ed25519 command-signing key rotation history.
CREATE TABLE signing_keys (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    key_id                  TEXT NOT NULL UNIQUE,
    public_key              BLOB NOT NULL,
    private_key_wrapped     BLOB NOT NULL,
    status                  TEXT NOT NULL DEFAULT 'active',
    created_at              DATETIME,
    retired_at              DATETIME,
    grace_until             DATETIME
);
CREATE INDEX idx_signing_keys_key_id ON signing_keys(key_id);
CREATE INDEX idx_signing_keys_status ON signing_keys(status);

-- agent_enrollments: single-use enrollment tokens.
CREATE TABLE agent_enrollments (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id   INTEGER NOT NULL,
    token_hash  TEXT NOT NULL UNIQUE,
    expires_at  DATETIME NOT NULL,
    used        INTEGER NOT NULL DEFAULT 0,
    used_at     DATETIME,
    created_at  DATETIME
);
CREATE INDEX idx_agent_enrollments_token_hash ON agent_enrollments(token_hash);
CREATE INDEX idx_agent_enrollments_server_id ON agent_enrollments(server_id);

-- agent_certificates: issued Agent client certs (CSR flow — no private key column).
CREATE TABLE agent_certificates (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id   INTEGER NOT NULL,
    serial      TEXT NOT NULL UNIQUE,
    public_key  BLOB NOT NULL,
    csr         BLOB,
    cert_pem    BLOB NOT NULL,
    issued_at   DATETIME NOT NULL,
    expires_at  DATETIME NOT NULL,
    revoked     INTEGER NOT NULL DEFAULT 0,
    revoked_at  DATETIME
);
CREATE INDEX idx_agent_certs_server_id ON agent_certificates(server_id);
CREATE INDEX idx_agent_certs_serial ON agent_certificates(serial);
CREATE INDEX idx_agent_certs_expires_at ON agent_certificates(expires_at);

-- agent_nonces: optional Master-side nonce tracking (forensics).
-- The authoritative nonce store is Agent-side.
CREATE TABLE agent_nonces (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id   INTEGER NOT NULL,
    nonce       TEXT NOT NULL,
    command_id  TEXT NOT NULL,
    issued_at   DATETIME NOT NULL
);
CREATE INDEX idx_agent_nonces_server_nonce ON agent_nonces(server_id, nonce);
CREATE INDEX idx_agent_nonces_issued_at ON agent_nonces(issued_at);
