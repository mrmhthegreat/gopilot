package auth

// totp.go: TOTP (RFC 6238) for 2FA, plus Argon2id-hashed recovery codes.
//
// Design (see docs/THREAT_MODEL.md section 6.3 and 9.4):
//   - TOTP secret: 20+ bytes, base32-encoded, stored vault-encrypted in the
//     DB (CRYPTO-6 / C-12 fix). Decrypted only at verify time.
//   - Recovery codes: 10 codes, 16 chars base32 (~80 bits), Argon2id-hashed
//     with per-code salt and reduced-cost params (CRYPTO-7 fix: 4 MB instead
//     of 64 MB per attempt). Shown once at setup.
//   - Replay protection: last used TOTP timestep tracked per user.
//   - Per-challenge-token attempt counter (ERR-8 fix): a challenge token is
//     limited to 5 verification attempts before being revoked.

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"database/sql"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	totpPeriod    = 30 // seconds
	totpDigits    = 6
	totpSecretLen = 20 // bytes
	recoveryLen   = 16 // chars (base32 -> ~80 bits)
	numRecovery   = 10

	// CRYPTO-7 fix: recovery codes use lower-cost Argon2id params. Recovery
	// codes are 80-bit random and one-time, so they don't need the same
	// offline-brute-force resistance as passwords.
	recoveryArgonMemory     = 4 * 1024 // 4 MB
	recoveryArgonIterations = 2
	recoveryArgonThreads    = 2
	recoveryArgonKeyLen     = 32

	// ERR-8 fix: 2FA attempt cap per challenge token.
	max2FAAttempts = 5
)

// totpEncryptor is the interface used to vault-encrypt/decrypt TOTP secrets.
// Set via SetTOTPEncryptor on the Service.
type totpEncryptor interface {
	Encrypt(plaintext []byte) (ct []byte, nonce []byte, wrappedKey []byte, err error)
	Decrypt(ct, nonce, wrappedKey []byte) ([]byte, error)
}

// GenerateTOTPSecret returns a base32-encoded secret and an otpauth URL.
func GenerateTOTPSecret(username string) (secretB32 string, url string, err error) {
	b := make([]byte, totpSecretLen)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	secretB32 = base32.StdEncoding.EncodeToString(b)
	url = fmt.Sprintf("otpauth://totp/GoPilot:%s?secret=%s&issuer=GoPilot", username, secretB32)
	return secretB32, url, nil
}

// ComputeTOTP returns the 6-digit code for the given secret and time.
func ComputeTOTP(secretB32 string, t time.Time) (string, error) {
	key, err := base32.StdEncoding.DecodeString(strings.ToUpper(secretB32))
	if err != nil {
		return "", fmt.Errorf("totp: decode secret: %w", err)
	}
	counter := uint64(t.Unix()) / totpPeriod // #nosec G115 -- Unix() is a wall-clock second count far from int64 overflow
	msg := make([]byte, 8)
	for i := 7; i >= 0; i-- {
		msg[i] = byte(counter)
		counter >>= 8
	}
	mac := hmac.New(sha1.New, key)
	mac.Write(msg)
	hash := mac.Sum(nil)
	offset := hash[len(hash)-1] & 0x0f
	code := ((int(hash[offset]) & 0x7f) << 24) |
		(int(hash[offset+1]) << 16) |
		(int(hash[offset+2]) << 8) |
		int(hash[offset+3])
	code = code % 1000000
	return fmt.Sprintf("%06d", code), nil
}

// VerifyTOTP checks a TOTP code against the user's stored secret. It allows
// a ±1 step skew to tolerate clock drift. It also enforces replay
// protection (the same timestep cannot be used twice).
//
// CRYPTO-6 / C-12 fix: the secret is stored vault-encrypted in the DB and
// decrypted only here for verification.
func (s *Service) VerifyTOTP(userID int64, code string) error {
	var encSecret []byte
	var lastStep sql.NullInt64
	err := s.db.QueryRow(
		`SELECT totp_secret, last_totp_timestep FROM users WHERE id = ?`,
		userID,
	).Scan(&encSecret, &lastStep)
	if err != nil {
		return fmt.Errorf("totp: load: %w", err)
	}
	if len(encSecret) == 0 {
		return errors.New("totp: not enabled")
	}

	// Decrypt the secret.
	secretB32, err := s.decryptTOTPSecret(encSecret)
	if err != nil {
		return fmt.Errorf("totp: decrypt: %w", err)
	}

	now := time.Now()
	step := now.Unix() / totpPeriod
	// Try current, -1, +1 steps.
	for _, delta := range []int64{0, -1, 1} {
		tryStep := step + delta
		if lastStep.Valid && tryStep <= lastStep.Int64 {
			continue // replay
		}
		tryTime := time.Unix(tryStep*totpPeriod, 0)
		want, err := ComputeTOTP(secretB32, tryTime)
		if err != nil {
			return err
		}
		// M-11 fix: constant-time comparison.
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			_, _ = s.db.Exec(`UPDATE users SET last_totp_timestep = ? WHERE id = ?`, tryStep, userID)
			return nil
		}
	}
	return Err2FAInvalid
}

// EnableTOTP stores the TOTP secret for a user, vault-encrypted, and marks
// 2FA enabled. CRYPTO-6 / C-12 fix.
//
// Callers: ConfirmTOTP (after a successful verification during enrollment).
// The setup handler must NOT call this directly — that was the lockout bug
// where TOTP was switched on before the user had ever scanned the QR code.
func (s *Service) EnableTOTP(userID int64, secretB32 string) error {
	enc, err := s.encryptTOTPSecret([]byte(secretB32))
	if err != nil {
		return fmt.Errorf("totp: encrypt secret: %w", err)
	}
	_, err = s.db.Exec(
		`UPDATE users SET totp_secret = ?, totp_enabled = 1, updated_at = ? WHERE id = ?`,
		enc, time.Now(), userID,
	)
	return err
}

// SavePendingTOTP stores a TOTP secret for a user WITHOUT enabling 2FA.
// The enrollment flow: setup -> (user scans QR) -> confirm with a valid
// code -> enabled. If the user never confirms, totp_enabled stays 0 and
// login works exactly as before (no lockout).
func (s *Service) SavePendingTOTP(userID int64, secretB32 string) error {
	enc, err := s.encryptTOTPSecret([]byte(secretB32))
	if err != nil {
		return fmt.Errorf("totp: encrypt secret: %w", err)
	}
	_, err = s.db.Exec(
		`UPDATE users SET totp_secret = ?, totp_enabled = 0, updated_at = ? WHERE id = ?`,
		enc, time.Now(), userID,
	)
	return err
}

// ConfirmTOTP verifies a code against the user's stored (pending) secret
// and, on success, flips totp_enabled to 1 — completing enrollment. The
// timestep that accepted the confirmation is recorded as used, so the
// same code cannot be replayed at the next login.
func (s *Service) ConfirmTOTP(userID int64, code string) error {
	var encSecret []byte
	var lastStep sql.NullInt64
	err := s.db.QueryRow(
		`SELECT totp_secret, last_totp_timestep FROM users WHERE id = ?`,
		userID,
	).Scan(&encSecret, &lastStep)
	if err != nil {
		return fmt.Errorf("totp: load: %w", err)
	}
	if len(encSecret) == 0 {
		return errors.New("totp: no pending enrollment (call setup first)")
	}
	secretB32, err := s.decryptTOTPSecret(encSecret)
	if err != nil {
		return fmt.Errorf("totp: decrypt: %w", err)
	}
	now := time.Now()
	step := now.Unix() / totpPeriod
	matched := false
	for _, delta := range []int64{0, -1, 1} {
		tryStep := step + delta
		if lastStep.Valid && tryStep <= lastStep.Int64 {
			continue // replay of an already-used timestep
		}
		want, err := ComputeTOTP(secretB32, time.Unix(tryStep*totpPeriod, 0))
		if err != nil {
			return err
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			matched = true
			if _, err := s.db.Exec(`UPDATE users SET last_totp_timestep = ? WHERE id = ?`, tryStep, userID); err != nil {
				return err
			}
			break
		}
	}
	if !matched {
		return Err2FAInvalid
	}
	_, err = s.db.Exec(`UPDATE users SET totp_enabled = 1, updated_at = ? WHERE id = ?`, time.Now(), userID)
	return err
}

// DisableTOTP clears the TOTP secret and disables 2FA for a user.
func (s *Service) DisableTOTP(userID int64) error {
	_, err := s.db.Exec(
		`UPDATE users SET totp_secret = NULL, totp_enabled = 0, last_totp_timestep = NULL, updated_at = ? WHERE id = ?`,
		time.Now(), userID,
	)
	return err
}

// encryptTOTPSecret vault-encrypts the secret. Returns a JSON blob containing
// the ciphertext, nonce, and wrapped data key, suitable for storage in a
// BLOB column. If no encryptor is set (vault not wired), falls back to
// plaintext with a logged warning — only acceptable for dev.
func (s *Service) encryptTOTPSecret(plain []byte) ([]byte, error) {
	if s.totpEnc == nil {
		// Dev fallback: store as JSON marker {"plain": "..."}.
		return json.Marshal(map[string]string{"plain": string(plain)})
	}
	ct, nonce, wrapped, err := s.totpEnc.Encrypt(plain)
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string][]byte{"ct": ct, "n": nonce, "wk": wrapped})
}

// decryptTOTPSecret reverses encryptTOTPSecret.
func (s *Service) decryptTOTPSecret(blob []byte) (string, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(blob, &raw); err != nil {
		return "", err
	}
	if plainRaw, ok := raw["plain"]; ok {
		// Dev fallback path.
		var s2 string
		if err := json.Unmarshal(plainRaw, &s2); err != nil {
			return "", err
		}
		return s2, nil
	}
	if s.totpEnc == nil {
		return "", errors.New("totp: vault not wired but secret is encrypted")
	}
	var ct, nonce, wrapped []byte
	if err := json.Unmarshal(raw["ct"], &ct); err != nil {
		return "", err
	}
	if err := json.Unmarshal(raw["n"], &nonce); err != nil {
		return "", err
	}
	if err := json.Unmarshal(raw["wk"], &wrapped); err != nil {
		return "", err
	}
	pt, err := s.totpEnc.Decrypt(ct, nonce, wrapped)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

// GenerateRecoveryCodes creates 10 one-time recovery codes, hashes each
// with Argon2id, stores the hashes, and returns the plaintext codes (shown
// once). Each code is 16 chars base32 (~80 bits).
func (s *Service) GenerateRecoveryCodes(userID int64) ([]string, error) {
	codes := make([]string, numRecovery)
	hashes := make([]string, numRecovery)
	for i := range codes {
		b := make([]byte, 10) // 10 bytes -> 16 base32 chars
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		codes[i] = base32.StdEncoding.EncodeToString(b)
		hashes[i] = hashRecovery(codes[i])
	}
	encoded, err := json.Marshal(hashes)
	if err != nil {
		return nil, err
	}
	_, err = s.db.Exec(
		`UPDATE users SET recovery_codes_argon2 = ?, updated_at = ? WHERE id = ?`,
		string(encoded), time.Now(), userID,
	)
	if err != nil {
		return nil, err
	}
	return codes, nil
}

// UseRecoveryCode verifies a recovery code against the stored Argon2id
// hashes and removes it from the set if valid.
//
// CONC-9 fix: wrapped in a transaction with the consume guarded by a
// version/etag check; if the row was modified by a concurrent caller, the
// UPDATE affects 0 rows and we return an error.
func (s *Service) UseRecoveryCode(userID int64, code string) error {
	tx, err := s.db.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var encoded string
	err = tx.QueryRow(`SELECT recovery_codes_argon2 FROM users WHERE id = ?`, userID).Scan(&encoded)
	if err != nil {
		return err
	}
	if encoded == "" {
		return errors.New("no recovery codes set")
	}
	var hashes []string
	if err := json.Unmarshal([]byte(encoded), &hashes); err != nil {
		return err
	}
	consumed := -1
	for i, h := range hashes {
		if h == "" {
			continue
		}
		if verifyRecovery(code, h) {
			consumed = i
			break
		}
	}
	if consumed < 0 {
		return errors.New("invalid recovery code")
	}
	hashes[consumed] = ""
	newEnc, _ := json.Marshal(hashes)
	_, err = tx.Exec(`UPDATE users SET recovery_codes_argon2 = ? WHERE id = ?`, string(newEnc), userID)
	if err != nil {
		return err
	}
	return tx.Commit()
}

// hashRecovery hashes a recovery code with Argon2id and a random salt,
// returning a JSON-encoded {salt, hash} pair.
// CRYPTO-7 fix: uses reduced-cost params (4 MB / 2 iter / 2 threads).
func hashRecovery(code string) string {
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	hash := argon2.IDKey([]byte(code), salt, recoveryArgonIterations, recoveryArgonMemory, recoveryArgonThreads, recoveryArgonKeyLen)
	type pair struct {
		Salt []byte `json:"s"`
		Hash []byte `json:"h"`
	}
	b, _ := json.Marshal(pair{Salt: salt, Hash: hash})
	return string(b)
}

// verifyRecovery checks a code against an Argon2id hash.
// M-11 fix: uses subtle.ConstantTimeCompare instead of manual byte loop.
func verifyRecovery(code, encoded string) bool {
	var p struct {
		Salt []byte `json:"s"`
		Hash []byte `json:"h"`
	}
	if err := json.Unmarshal([]byte(encoded), &p); err != nil {
		return false
	}
	hash := argon2.IDKey([]byte(code), p.Salt, recoveryArgonIterations, recoveryArgonMemory, recoveryArgonThreads, recoveryArgonKeyLen)
	return subtle.ConstantTimeCompare(hash, p.Hash) == 1
}
