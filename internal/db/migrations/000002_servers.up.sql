-- 000002_servers.up.sql
-- Servers and server groups (M2).
-- See docs/DATA_MODEL.md sections 2.5 and 2.6.

CREATE TABLE server_groups (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL,
    color       TEXT,
    created_at  DATETIME
);
CREATE UNIQUE INDEX idx_server_groups_name ON server_groups(name);

CREATE TABLE servers (
    id                          INTEGER PRIMARY KEY AUTOINCREMENT,
    uuid                        TEXT NOT NULL UNIQUE,
    name                        TEXT NOT NULL,
    ip                          TEXT NOT NULL,
    ssh_port                    INTEGER NOT NULL DEFAULT 22,
    ssh_user                    TEXT NOT NULL DEFAULT 'root',
    ssh_key_vault_id            INTEGER,
    ssh_key_deleted             INTEGER NOT NULL DEFAULT 0,
    retain_ssh_key              INTEGER NOT NULL DEFAULT 0,
    ssh_host_key                TEXT,
    region                      TEXT,
    provider                    TEXT,
    provider_id                 TEXT,
    group_id                    INTEGER,
    status                      TEXT NOT NULL DEFAULT 'offline',
    status_message              TEXT,
    last_seen_at                DATETIME,
    agent_cert_serial           TEXT,
    agent_cert_expires_at       DATETIME,
    agent_pinned_signing_key_ids TEXT,
    created_at                  DATETIME,
    updated_at                  DATETIME,
    FOREIGN KEY (group_id) REFERENCES server_groups(id) ON DELETE SET NULL
);
CREATE INDEX idx_servers_name ON servers(name);
CREATE INDEX idx_servers_group_id ON servers(group_id);
CREATE INDEX idx_servers_status ON servers(status);
