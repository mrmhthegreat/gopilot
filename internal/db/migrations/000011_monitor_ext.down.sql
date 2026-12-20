-- 000011_monitor_ext.down.sql
-- Drops the metrics table added by 000011_monitor_ext.up.sql.

DROP INDEX IF EXISTS idx_metrics_server_ts;
DROP TABLE IF EXISTS metrics;
