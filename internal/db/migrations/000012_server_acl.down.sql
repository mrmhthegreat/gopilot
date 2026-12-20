-- 000012_server_acl.down.sql
DROP INDEX IF EXISTS idx_server_acl_user_id;
DROP INDEX IF EXISTS idx_server_acl_server_id;
DROP TABLE IF EXISTS server_acl;
