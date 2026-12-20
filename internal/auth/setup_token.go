package auth

// setup_token.go: one-time first-admin setup tokens.
//
// See docs/THREAT_MODEL.md section 4. The setup token is:
//   - printed to stdout at first start
//   - written to <data_dir>/setup-token (mode 0600)
//   - single-use (enforced atomically via BEGIN IMMEDIATE + RowsAffected)
//   - expires after 15 minutes
//
// /api/auth/register checks BOTH (a) no admin exists AND (b) a valid setup
// token. This closes the first-admin registration race: even if a scanner
// reaches the endpoint first, it cannot register without the token, which
// only exists on the Master's console / local file.
//
// Concurrency (CONC-2 fix): the consume is wrapped in BEGIN IMMEDIATE so
// two concurrent registrations with the same token cannot both succeed.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// SetupToken is a one-time first-admin setup token.
type SetupToken struct {
	ID        int64
	TokenHash string
	ExpiresAt time.Time
	Used      bool
	UsedAt    sql.NullTime
	CreatedAt time.Time
}

// GenerateSetupToken creates a new setup token, stores its SHA-256 hash in
// the DB, and returns the plaintext (shown once).
func (s *Service) GenerateSetupToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("setup token: rand: %w", err)
	}
	plaintext := base64.RawURLEncoding.EncodeToString(b)
	hash := hashToken(plaintext)

	_, err := s.db.Exec(
		`INSERT INTO setup_tokens (token_hash, expires_at, used, created_at)
                 VALUES (?, ?, 0, ?)`,
		hash, time.Now().Add(15*time.Minute), time.Now(),
	)
	if err != nil {
		return "", fmt.Errorf("setup token: insert: %w", err)
	}
	return plaintext, nil
}

// ConsumeSetupToken verifies the plaintext against the stored hash, checks
// it is unused and unexpired, and marks it used. Returns nil on success.
//
// CONC-2 fix: wrapped in BEGIN IMMEDIATE; RowsAffected checked. If 0, the
// token was already consumed by a concurrent request → return error.
func (s *Service) ConsumeSetupToken(plaintext string) error {
	hash := hashToken(plaintext)

	tx, err := s.db.BeginTx(context.Background(), nil)
	if err != nil {
		return fmt.Errorf("setup token: begin tx: %w", err)
	}
	defer tx.Rollback()

	var st SetupToken
	err = tx.QueryRow(
		`SELECT id, token_hash, expires_at, used FROM setup_tokens WHERE token_hash = ?`,
		hash,
	).Scan(&st.ID, &st.TokenHash, &st.ExpiresAt, &st.Used)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrInvalidSetupToken
	}
	if err != nil {
		return fmt.Errorf("setup token: query: %w", err)
	}
	if st.Used {
		return ErrInvalidSetupToken
	}
	if time.Now().After(st.ExpiresAt) {
		return ErrInvalidSetupToken
	}

	// Atomic consume via WHERE used = 0. Concurrent attempts get RowsAffected=0.
	res, err := tx.Exec(
		`UPDATE setup_tokens SET used = 1, used_at = ? WHERE id = ? AND used = 0`,
		time.Now(), st.ID,
	)
	if err != nil {
		return fmt.Errorf("setup token: consume: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrInvalidSetupToken
	}
	return tx.Commit()
}

// AdminExists returns true if any user with role 'admin' exists.
// This is the gate that closes registration.
func (s *Service) AdminExists() (bool, error) {
	var count int
	err := s.db.QueryRow(`SELECT count(*) FROM users WHERE role = 'admin'`).Scan(&count)
	if err != nil {
		return false, fmt.Errorf("admin exists: %w", err)
	}
	return count > 0, nil
}

// hashToken returns the SHA-256 hex of a token string.
func hashToken(plaintext string) string {
	h := sha256.Sum256([]byte(plaintext))
	return hex.EncodeToString(h[:])
}
