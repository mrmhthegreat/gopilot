-- 000014_backup_keys.up.sql
-- Backups: vault-enveloped AES-256 backup encryption keys.
--
-- When a backup job uses encryption=aes256gcm, the master generates a random
-- 32-byte key, envelope-encrypts it with the vault master key, and stores
-- the JSON EncryptedSecret here. The key is only decrypted at run/restore
-- time and travels to the agent only inside the signed mTLS command channel.

ALTER TABLE backups ADD COLUMN enc_key_vault TEXT;
