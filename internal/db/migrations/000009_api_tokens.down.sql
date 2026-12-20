-- 000009_api_tokens.down.sql
-- Reverses 000009: drops the scopes column added for the token-management UI.
-- SQLite supports ALTER TABLE DROP COLUMN since 3.35.0 (2021); modernc.org/sqlite
-- ships a recent version.
ALTER TABLE api_tokens DROP COLUMN name_normalized;
ALTER TABLE api_tokens DROP COLUMN scopes;
