-- 000011_monitor_ext.up.sql
-- Metrics storage for the monitor (extension of M7).
--
-- 000007_monitor.up.sql created monitor_settings and alerts but no metrics
-- table, so until now CollectMetrics never persisted anything. This
-- migration adds the `metrics` table that stores every collected sample,
-- including the extended fields (cores, uptime_sec, top) that the Agent's
-- real /proc collectors report. `top` holds the JSON array of the top
-- processes by RSS ({pid, name, rss_bytes}).

CREATE TABLE metrics (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id   INTEGER NOT NULL,
    ts          DATETIME NOT NULL,
    cpu_pct     REAL NOT NULL DEFAULT 0,
    cores       INTEGER NOT NULL DEFAULT 0,
    ram_used    INTEGER NOT NULL DEFAULT 0,
    ram_total   INTEGER NOT NULL DEFAULT 0,
    disk_used   INTEGER NOT NULL DEFAULT 0,
    disk_total  INTEGER NOT NULL DEFAULT 0,
    net_up      REAL NOT NULL DEFAULT 0,
    net_down    REAL NOT NULL DEFAULT 0,
    load1       REAL NOT NULL DEFAULT 0,
    load5       REAL NOT NULL DEFAULT 0,
    load15      REAL NOT NULL DEFAULT 0,
    uptime_sec  REAL NOT NULL DEFAULT 0,
    top         TEXT,
    FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);
CREATE INDEX idx_metrics_server_ts ON metrics(server_id, ts);
