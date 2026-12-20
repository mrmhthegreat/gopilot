-- 000013_signing_keys.up.sql
-- Command-signing key rotation with an overlap window (R-rot2).
--
-- Migration 000001 already created a `signing_keys` table with a different
-- shape (id INTEGER PK, public_key BLOB, private_key_wrapped BLOB, status,
-- grace_until). That table was never written to by any code — the single
-- signing key lived in the vault-encrypted "master_keys_encrypted" settings
-- blob instead. This migration replaces the unused shape with the live one:
--   - key_id:         stable ID carried in every signed command (cmd.key_id)
--   - pub_b64:         base64 Ed25519 public key (agents verify against this)
--   - priv_encrypted:  vault envelope JSON (same shape as the master_keys
--                      blob) holding the base64 private key
--   - active:          1 while the key may sign/verify
--   - created_at:     unix seconds; the NEWEST active key signs new commands
--   - retired_at:      unix seconds when the key was actually retired
--   - retire_at:       unix seconds after which the key should no longer be
--                      trusted (created_at + overlap window on rotation);
--                      NULL for a key with no scheduled retirement
--
-- On startup the master imports the sign key from the master_keys blob into
-- this table as key_id 'sign-key-1' when the table is empty (see
-- cmd/master/helpers.go loadOrCreateSigningKeys).

DROP INDEX IF EXISTS idx_signing_keys_status;
DROP INDEX IF EXISTS idx_signing_keys_key_id;
DROP TABLE IF EXISTS signing_keys;

CREATE TABLE signing_keys (
    key_id         TEXT PRIMARY KEY,
    pub_b64        TEXT NOT NULL,
    priv_encrypted TEXT NOT NULL,
    active         INTEGER NOT NULL DEFAULT 1,
    created_at     INTEGER NOT NULL,
    retired_at     INTEGER,
    retire_at      INTEGER
);
CREATE INDEX idx_signing_keys_active ON signing_keys(active);
CREATE INDEX idx_signing_keys_created_at ON signing_keys(created_at);
