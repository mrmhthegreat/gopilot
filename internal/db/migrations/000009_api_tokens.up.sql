-- 000009_api_tokens.up.sql
-- Adds a `scopes` JSON column to the existing api_tokens table (created by
-- migration 000001) for the new API-token management UI (G5).
--
-- The original schema used separate `scope_servers` / `scope_actions` TEXT
-- columns; the new UI uses a single JSON `scopes` array
-- (e.g. ["servers:read","deploy:write"]). We add the new column without
-- dropping the old ones so existing tokens keep working.

ALTER TABLE api_tokens ADD COLUMN scopes TEXT;
ALTER TABLE api_tokens ADD COLUMN name_normalized TEXT;
