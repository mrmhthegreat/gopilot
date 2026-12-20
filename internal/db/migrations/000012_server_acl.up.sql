-- 000012_server_acl.up.sql
-- Per-user server ACLs (AUTH-12): which users can access which servers, and
-- with which per-server role. Global admins always bypass this table (see
-- internal/server/acl.go requireServerAccess). A user with a row here gets
-- an EFFECTIVE role on that server = max(global role, per-server role), so a
-- global viewer granted "developer" on server 7 can run developer-level
-- actions on server 7 only.
--
-- Backward-compat: existing single-admin installs are unaffected — the admin
-- bypass covers them and no rows are required.

CREATE TABLE server_acl (
    user_id INTEGER NOT NULL REFERENCES users(id),
    server_id INTEGER NOT NULL REFERENCES servers(id),
    role TEXT NOT NULL DEFAULT 'viewer' CHECK (role IN ('admin','developer','viewer')),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, server_id)
);
CREATE INDEX idx_server_acl_server_id ON server_acl(server_id);
CREATE INDEX idx_server_acl_user_id ON server_acl(user_id);
