-- 000007_monitor.down.sql
DROP INDEX IF EXISTS idx_alerts_acknowledged;
DROP INDEX IF EXISTS idx_alerts_triggered_at;
DROP INDEX IF EXISTS idx_alerts_server_id;
DROP TABLE IF EXISTS alerts;
DROP TABLE IF EXISTS monitor_settings;
