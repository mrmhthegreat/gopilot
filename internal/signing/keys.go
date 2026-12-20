// Package signing implements persistence for the master's Ed25519
// command-signing keys with rotation support.
//
// Keys live in the `signing_keys` table (migration 000013). The private key
// is never stored in the clear: each row's priv_encrypted column holds a
// vault envelope (the JSON encoding of vault.EncryptedSecret — the exact same
// envelope shape as the "master_keys_encrypted" settings blob) wrapping a
// small JSON blob:
//
//	{"key_id": "sk-1737...", "priv_b64": "<base64 raw Ed25519 private key>"}
//
// On startup the master imports the legacy single signing key from the
// master_keys settings blob as key_id "sign-key-1" when the table is empty,
// so existing installs keep working without re-enrolling agents.
package signing

import (
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/mhmhthegreat/gopilot/internal/vault"
)

// InitialKeyID is the key_id the legacy master_keys-blob signing key is
// imported under on first start after migration 000013.
const InitialKeyID = "sign-key-1"

// DefaultOverlapDays is how long the previous key stays active (verifiable by
// agents) after a rotation, so agents that missed the key.rotate push can
// still verify commands signed by either key during the window.
const DefaultOverlapDays = 7

// keyBlob is the JSON plaintext that gets vault-encrypted into
// signing_keys.priv_encrypted.
type keyBlob struct {
	KeyID   string `json:"key_id"`
	PrivB64 string `json:"priv_b64"`
}

// ActiveKey is one active signing key loaded from the table.
type ActiveKey struct {
	KeyID     string
	Priv      ed25519.PrivateKey
	PubB64    string
	CreatedAt int64 // unix seconds
	RetireAt  int64 // unix seconds; 0 = no scheduled retirement
}

// encryptBlob vault-encrypts the blob JSON and returns the envelope JSON text.
func encryptBlob(v *vault.Vault, b keyBlob) (string, error) {
	pt, err := json.Marshal(b)
	if err != nil {
		return "", fmt.Errorf("signing: marshal key blob: %w", err)
	}
	es, err := v.Encrypt(pt)
	if err != nil {
		return "", fmt.Errorf("signing: vault encrypt key blob: %w", err)
	}
	encJSON, err := json.Marshal(es)
	if err != nil {
		return "", fmt.Errorf("signing: marshal key envelope: %w", err)
	}
	return string(encJSON), nil
}

// decryptBlob vault-decrypts an envelope JSON text back into the blob.
func decryptBlob(v *vault.Vault, encJSON string) (keyBlob, error) {
	var es vault.EncryptedSecret
	if err := json.Unmarshal([]byte(encJSON), &es); err != nil {
		return keyBlob{}, fmt.Errorf("signing: parse key envelope: %w", err)
	}
	pt, err := v.Decrypt(&es)
	if err != nil {
		return keyBlob{}, fmt.Errorf("signing: vault decrypt key blob: %w", err)
	}
	var b keyBlob
	if err := json.Unmarshal(pt, &b); err != nil {
		return keyBlob{}, fmt.Errorf("signing: parse key blob: %w", err)
	}
	return b, nil
}

// EnsureInitialKey imports the legacy master_keys-blob signing key as
// key_id "sign-key-1" when the signing_keys table is empty. It is a no-op
// when any key already exists. Callers pass the sign_priv private key from
// loadOrCreateMasterKeys so a fresh rotation-aware install and a migrated
// install share the same active key.
func EnsureInitialKey(db *sql.DB, v *vault.Vault, legacySignPriv ed25519.PrivateKey, logger *slog.Logger) error {
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM signing_keys`).Scan(&count); err != nil {
		return fmt.Errorf("signing: count signing_keys: %w", err)
	}
	if count > 0 {
		return nil
	}
	if legacySignPriv == nil {
		return errors.New("signing: signing_keys is empty and no legacy key was provided to import")
	}
	now := time.Now().Unix()
	if err := StoreKey(db, v, InitialKeyID, legacySignPriv, now); err != nil {
		return err
	}
	if logger != nil {
		logger.Info("signing: imported legacy master_keys sign key into signing_keys", "key_id", InitialKeyID)
	}
	return nil
}

// StoreKey vault-encrypts the private key and inserts a new active row.
func StoreKey(db *sql.DB, v *vault.Vault, keyID string, priv ed25519.PrivateKey, createdAt int64) error {
	if keyID == "" {
		return errors.New("signing: key_id is required")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("signing: private key must be %d bytes, got %d", ed25519.PrivateKeySize, len(priv))
	}
	b := keyBlob{KeyID: keyID, PrivB64: base64.StdEncoding.EncodeToString(priv)}
	encJSON, err := encryptBlob(v, b)
	if err != nil {
		return err
	}
	pubB64 := base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
	_, err = db.Exec(
		`INSERT INTO signing_keys (key_id, pub_b64, priv_encrypted, active, created_at)
		 VALUES (?, ?, ?, 1, ?)`,
		keyID, pubB64, encJSON, createdAt,
	)
	if err != nil {
		return fmt.Errorf("signing: insert key %s: %w", keyID, err)
	}
	return nil
}

// LoadActive loads all active keys, oldest first (the caller treats the LAST
// entry as the newest signing key). Rows whose retire_at has passed are
// skipped — they are no longer trusted.
func LoadActive(db *sql.DB, v *vault.Vault) ([]ActiveKey, error) {
	rows, err := db.Query(
		`SELECT key_id, pub_b64, priv_encrypted, created_at, COALESCE(retire_at, 0)
		 FROM signing_keys WHERE active = 1 ORDER BY created_at ASC, key_id ASC`,
	)
	if err != nil {
		return nil, fmt.Errorf("signing: load keys: %w", err)
	}
	defer rows.Close()
	now := time.Now().Unix()
	var out []ActiveKey
	for rows.Next() {
		var k ActiveKey
		var encJSON string
		if err := rows.Scan(&k.KeyID, &k.PubB64, &encJSON, &k.CreatedAt, &k.RetireAt); err != nil {
			return nil, fmt.Errorf("signing: scan key row: %w", err)
		}
		if k.RetireAt > 0 && now > k.RetireAt {
			// Past the overlap window: the key is retired, not trusted.
			continue
		}
		b, err := decryptBlob(v, encJSON)
		if err != nil {
			return nil, fmt.Errorf("signing: decrypt key %s: %w", k.KeyID, err)
		}
		raw, err := base64.StdEncoding.DecodeString(b.PrivB64)
		if err != nil || len(raw) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("signing: key %s has an invalid private key", k.KeyID)
		}
		k.Priv = ed25519.PrivateKey(raw)
		out = append(out, k)
	}
	return out, rows.Err()
}

// ScheduleRetirement marks a key's retire_at (unix seconds). The key stays
// active (agents keep verifying with it) until the window passes.
func ScheduleRetirement(db *sql.DB, keyID string, retireAt int64) error {
	_, err := db.Exec(`UPDATE signing_keys SET retire_at = ? WHERE key_id = ?`, retireAt, keyID)
	if err != nil {
		return fmt.Errorf("signing: schedule retirement for %s: %w", keyID, err)
	}
	return nil
}

// NewKeyID mints a rotation key ID: "sk-<unix seconds>".
func NewKeyID() string {
	return fmt.Sprintf("sk-%d", time.Now().Unix())
}
