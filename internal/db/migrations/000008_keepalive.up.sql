-- 000008_keepalive.up.sql
-- Keep-alive check settings (M8).
-- See docs/DATA_MODEL.md section 2.27.

CREATE TABLE keepalive_settings (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id           INTEGER NOT NULL UNIQUE,
    enabled             INTEGER NOT NULL DEFAULT 0,
    interval_hours      INTEGER NOT NULL DEFAULT 2,
    duration_minutes    INTEGER NOT NULL DEFAULT 10,
    target_cpu_pct      INTEGER NOT NULL DEFAULT 25,
    last_run_at         DATETIME,
    last_run_duration   INTEGER,
    created_at          DATETIME,
    updated_at          DATETIME,
    FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);
