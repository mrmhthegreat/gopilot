-- 000005_docker.up.sql
-- Docker project settings and per-server Docker Hub credentials (M5).
-- See docs/DATA_MODEL.md sections 2.22 and 2.23.

CREATE TABLE docker_projects (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id      INTEGER NOT NULL UNIQUE,
    image           TEXT,
    image_digest    TEXT,
    dockerfile_path TEXT,
    container_name  TEXT NOT NULL,
    network_name    TEXT NOT NULL,
    mem_limit       TEXT NOT NULL DEFAULT '512m',
    cpu_limit       TEXT NOT NULL DEFAULT '1.0',
    pid_limit       INTEGER NOT NULL DEFAULT 100,
    restart_policy  TEXT NOT NULL DEFAULT 'unless-stopped',
    health_check    TEXT,
    read_only_root  INTEGER NOT NULL DEFAULT 1,
    created_at      DATETIME,
    updated_at      DATETIME,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE docker_settings (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id         INTEGER NOT NULL UNIQUE,
    hub_username      TEXT,
    hub_token_vault_id INTEGER,
    created_at        DATETIME,
    updated_at        DATETIME,
    FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);
