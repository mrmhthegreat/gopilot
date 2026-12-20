-- 000002_servers.down.sql

DROP INDEX IF EXISTS idx_servers_status;
DROP INDEX IF EXISTS idx_servers_group_id;
DROP INDEX IF EXISTS idx_servers_name;
DROP TABLE IF EXISTS servers;

DROP INDEX IF EXISTS idx_server_groups_name;
DROP TABLE IF EXISTS server_groups;
