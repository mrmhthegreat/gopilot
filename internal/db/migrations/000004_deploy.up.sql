-- 000004_deploy.up.sql
-- Deployment projects and history (M4).
-- See docs/DATA_MODEL.md sections 2.14 and 2.15.

CREATE TABLE projects (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id           INTEGER NOT NULL,
    name                TEXT NOT NULL,
    deploy_mode         TEXT NOT NULL DEFAULT 'direct_go',
    runtime             TEXT,
    runtime_version     TEXT,
    source_type         TEXT NOT NULL,
    source_url          TEXT,
    root_path           TEXT NOT NULL,
    port                INTEGER,
    system_user         TEXT,
    env_vault_ids       TEXT,
    webhook_secret_hash TEXT,
    webhook_enabled     INTEGER NOT NULL DEFAULT 0,
    current_release     TEXT,
    status              TEXT NOT NULL DEFAULT 'stopped',
    created_at          DATETIME,
    updated_at          DATETIME,
    FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);
CREATE INDEX idx_projects_server_id ON projects(server_id);
CREATE INDEX idx_projects_name ON projects(name);
CREATE UNIQUE INDEX idx_projects_server_name ON projects(server_id, name);

CREATE TABLE deployments (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id    INTEGER NOT NULL,
    release       TEXT NOT NULL,
    commit_hash        TEXT,
    status        TEXT NOT NULL,
    started_at    DATETIME,
    finished_at   DATETIME,
    log_path      TEXT,
    triggered_by  TEXT NOT NULL,
    trigger_ip    TEXT,
    created_at    DATETIME,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);
CREATE INDEX idx_deployments_project_id ON deployments(project_id);
CREATE INDEX idx_deployments_status ON deployments(status);
