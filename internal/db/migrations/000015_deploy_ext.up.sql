-- 000015_deploy_ext.up.sql
-- Deploy pipeline extensions (v0.1.1):
--   - projects.start_command: user-defined ExecStart command (replaces the
--     hardcoded per-runtime entry points; validated for control characters).
--   - projects.branch: the git branch a project tracks. Webhook auto-deploy
--     only fires when the pushed ref matches this branch.
--   - project_env: per-project environment variables with VAULT-SEALED
--     values (the old env_vault_ids JSON blob stored plaintext and was
--     never written to the release anyway).
--   - deploy_keys: per-project ed25519 deploy keypairs for private repos.
--     The public half is plain text (it is public by design); the private
--     half is vault-sealed and only unsealed at deploy time.

ALTER TABLE projects ADD COLUMN start_command TEXT;
ALTER TABLE projects ADD COLUMN branch TEXT NOT NULL DEFAULT 'main';

CREATE TABLE project_env (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id    INTEGER NOT NULL,
    name          TEXT NOT NULL,
    sealed_value  TEXT NOT NULL,
    created_at    DATETIME,
    updated_at    DATETIME,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX idx_project_env_unique ON project_env(project_id, name);

CREATE TABLE deploy_keys (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id          INTEGER NOT NULL UNIQUE,
    public_key          TEXT NOT NULL,
    sealed_private_key  TEXT NOT NULL,
    created_at          DATETIME,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);
