-- 000013_signing_keys.down.sql
-- Restores the original (unused) 000001 signing_keys shape and drops the
-- rotation-aware rows. Key material is re-derived from the master_keys blob
-- on the next start, so no data is lost that cannot be regenerated.

DROP INDEX IF EXISTS idx_signing_keys_created_at;
DROP INDEX IF EXISTS idx_signing_keys_active;
DROP TABLE IF EXISTS signing_keys;

CREATE TABLE signing_keys (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    key_id                  TEXT NOT NULL UNIQUE,
    public_key              BLOB NOT NULL,
    private_key_wrapped     BLOB NOT NULL,
    status                  TEXT NOT NULL DEFAULT 'active',
    created_at              DATETIME,
    retired_at              DATETIME,
    grace_until             DATETIME
);
CREATE INDEX idx_signing_keys_key_id ON signing_keys(key_id);
CREATE INDEX idx_signing_keys_status ON signing_keys(status);
