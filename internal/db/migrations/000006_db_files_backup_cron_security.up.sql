-- 000006_db_files_backup_cron_security.up.sql
-- Databases, file manager, backups, cron, security settings (M6).

CREATE TABLE databases (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id             INTEGER NOT NULL,
    type                  TEXT NOT NULL,
    version               TEXT,
    port                  INTEGER,
    root_password_vault_id INTEGER,
    bind                  TEXT NOT NULL DEFAULT 'localhost',
    container_name        TEXT,
    status                TEXT NOT NULL DEFAULT 'stopped',
    created_at            DATETIME,
    FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);
CREATE INDEX idx_databases_server_id ON databases(server_id);
CREATE UNIQUE INDEX idx_databases_server_type ON databases(server_id, type);

CREATE TABLE database_instances (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    database_id         INTEGER NOT NULL,
    project_id          INTEGER,
    name                TEXT NOT NULL,
    username            TEXT NOT NULL,
    password_vault_id   INTEGER NOT NULL,
    created_at          DATETIME,
    FOREIGN KEY (database_id) REFERENCES databases(id) ON DELETE CASCADE,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE SET NULL
);
CREATE INDEX idx_db_instances_database_id ON database_instances(database_id);
CREATE INDEX idx_db_instances_project_id ON database_instances(project_id);

CREATE TABLE backups (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id       INTEGER NOT NULL,
    type            TEXT NOT NULL,
    target          TEXT,
    schedule        TEXT,
    retention_count INTEGER NOT NULL DEFAULT 7,
    encryption      TEXT NOT NULL DEFAULT 'age',
    target_type     TEXT NOT NULL DEFAULT 'local',
    target_config   TEXT,
    last_run_at     DATETIME,
    next_run_at     DATETIME,
    created_at      DATETIME,
    FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);
CREATE INDEX idx_backups_server_id ON backups(server_id);
CREATE INDEX idx_backups_next_run_at ON backups(next_run_at);

CREATE TABLE backup_files (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    backup_id               INTEGER NOT NULL,
    path                    TEXT NOT NULL,
    size                    INTEGER NOT NULL,
    checksum                TEXT NOT NULL,
    encryption_key_vault_id INTEGER,
    created_at              DATETIME,
    FOREIGN KEY (backup_id) REFERENCES backups(id) ON DELETE CASCADE
);
CREATE INDEX idx_backup_files_backup_id ON backup_files(backup_id);

CREATE TABLE cron_jobs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id   INTEGER NOT NULL,
    name        TEXT NOT NULL,
    schedule    TEXT NOT NULL,
    job_type    TEXT NOT NULL,
    params      TEXT,
    enabled     INTEGER NOT NULL DEFAULT 1,
    last_run_at DATETIME,
    last_status TEXT,
    created_at  DATETIME,
    FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);
CREATE INDEX idx_cron_jobs_server_id ON cron_jobs(server_id);

CREATE TABLE security_settings (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id               INTEGER NOT NULL UNIQUE,
    ufw_enabled             INTEGER NOT NULL DEFAULT 0,
    ssh_port                INTEGER NOT NULL DEFAULT 22,
    root_password_login     INTEGER NOT NULL DEFAULT 1,
    fail2ban_enabled        INTEGER NOT NULL DEFAULT 0,
    auto_updates            INTEGER NOT NULL DEFAULT 0,
    rollback_timer_active   INTEGER NOT NULL DEFAULT 0,
    rollback_expires_at     DATETIME,
    created_at              DATETIME,
    updated_at              DATETIME,
    FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);
