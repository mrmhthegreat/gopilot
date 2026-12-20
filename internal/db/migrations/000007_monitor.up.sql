-- 000007_monitor.up.sql
-- Monitor settings and alerts (M7).

CREATE TABLE monitor_settings (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id         INTEGER NOT NULL UNIQUE,
    enabled           INTEGER NOT NULL DEFAULT 0,
    mode              TEXT NOT NULL DEFAULT 'agent',
    interval_sec      INTEGER NOT NULL DEFAULT 10,
    ssh_user          TEXT,
    ssh_key_vault_id  INTEGER,
    thresholds        TEXT,
    alert_channels    TEXT,
    created_at        DATETIME,
    updated_at        DATETIME,
    FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);

CREATE TABLE alerts (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id     INTEGER NOT NULL,
    type          TEXT NOT NULL,
    message       TEXT NOT NULL,
    severity      TEXT NOT NULL,
    acknowledged  INTEGER NOT NULL DEFAULT 0,
    acknowledged_by INTEGER,
    triggered_at  DATETIME NOT NULL,
    resolved_at   DATETIME,
    FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);
CREATE INDEX idx_alerts_server_id ON alerts(server_id);
CREATE INDEX idx_alerts_triggered_at ON alerts(triggered_at);
CREATE INDEX idx_alerts_acknowledged ON alerts(acknowledged);
