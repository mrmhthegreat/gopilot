-- 000001_init.down.sql
-- Reverses 000001_init.up.sql.

DROP INDEX IF EXISTS idx_agent_nonces_issued_at;
DROP INDEX IF EXISTS idx_agent_nonces_server_nonce;
DROP TABLE IF EXISTS agent_nonces;

DROP INDEX IF EXISTS idx_agent_certs_expires_at;
DROP INDEX IF EXISTS idx_agent_certs_serial;
DROP INDEX IF EXISTS idx_agent_certs_server_id;
DROP TABLE IF EXISTS agent_certificates;

DROP INDEX IF EXISTS idx_agent_enrollments_server_id;
DROP INDEX IF EXISTS idx_agent_enrollments_token_hash;
DROP TABLE IF EXISTS agent_enrollments;

DROP INDEX IF EXISTS idx_signing_keys_status;
DROP INDEX IF EXISTS idx_signing_keys_key_id;
DROP TABLE IF EXISTS signing_keys;

DROP TABLE IF EXISTS ca_revoked_certs;

DROP TRIGGER IF EXISTS audit_no_delete;
DROP TRIGGER IF EXISTS audit_no_update;
DROP INDEX IF EXISTS idx_audit_who;
DROP INDEX IF EXISTS idx_audit_server_id;
DROP INDEX IF EXISTS idx_audit_when;
DROP INDEX IF EXISTS idx_audit_seq;
DROP TABLE IF EXISTS audit_entries;

DROP INDEX IF EXISTS idx_vault_type;
DROP INDEX IF EXISTS idx_vault_name;
DROP TABLE IF EXISTS vault_entries;

DROP INDEX IF EXISTS idx_refresh_tokens_chain_id;
DROP INDEX IF EXISTS idx_refresh_tokens_user_id;
DROP INDEX IF EXISTS idx_refresh_tokens_token_hash;
DROP TABLE IF EXISTS refresh_tokens;

DROP INDEX IF EXISTS idx_api_tokens_user_id;
DROP INDEX IF EXISTS idx_api_tokens_token_hash;
DROP TABLE IF EXISTS api_tokens;

DROP INDEX IF EXISTS idx_setup_tokens_token_hash;
DROP TABLE IF EXISTS setup_tokens;

DROP INDEX IF EXISTS idx_users_username;
DROP TABLE IF EXISTS users;

DROP TABLE IF EXISTS settings;
