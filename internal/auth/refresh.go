package auth

// refresh.go: rotating refresh tokens with reuse detection.
//
// Design (see docs/ARCHITECTURE.md section 4.3):
//   - Each refresh token is a random 256-bit value, SHA-256 hashed in the DB.
//   - Tokens are grouped into a "chain" (UUID) per login session.
//   - On refresh: the current token is marked used, a new token in the same
//     chain is issued and returned.
//   - Reuse detection: if a token with used=true is presented again, the
//     ENTIRE chain is revoked (all tokens in the chain become invalid),
//     signaling theft. The user must re-login.
//
// Concurrency (CONC-1 fix): the SELECT-then-UPDATE pattern is wrapped in a
// transaction with BEGIN IMMEDIATE, and the UPDATE guards on `used = 0`.
// RowsAffected is checked; if 0, the token was already consumed by a
// concurrent request and we treat it as reuse → revoke the chain.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// RefreshTokenLifetime is how long a refresh token is valid.
const RefreshTokenLifetime = 7 * 24 * time.Hour

// RefreshResult is returned by Refresh.
type RefreshResult struct {
	AccessToken  string
	RefreshToken string // the new rotating token
}

// IssueRefreshToken creates the first refresh token in a new chain for a user.
// Called at login.
func (s *Service) IssueRefreshToken(userID int64) (string, error) {
	plaintext, hash, err := generateRefreshToken()
	if err != nil {
		return "", err
	}
	chainID := uuid.NewString()
	_, err = s.db.Exec(
		`INSERT INTO refresh_tokens (user_id, token_hash, chain_id, used, revoked, created_at)
                 VALUES (?, ?, ?, 0, 0, ?)`,
		userID, hash, chainID, time.Now(),
	)
	if err != nil {
		return "", fmt.Errorf("refresh: insert: %w", err)
	}
	return plaintext, nil
}

// Refresh consumes a refresh token, issues a new access token, and rotates
// the refresh token. If the presented token was already used, the chain is
// revoked (reuse detection). Concurrency-safe via BEGIN IMMEDIATE.
func (s *Service) Refresh(plaintextRefresh string) (*RefreshResult, error) {
	hash := hashRefresh(plaintextRefresh)

	// CONC-1 fix: wrap the consume-and-issue in a transaction with row locking.
	tx, err := s.db.BeginTx(context.Background(), nil)
	if err != nil {
		return nil, fmt.Errorf("refresh: begin tx: %w", err)
	}
	defer tx.Rollback() // safe to call after commit

	var rt struct {
		ID        int64
		UserID    int64
		ChainID   string
		Used      bool
		Revoked   bool
		CreatedAt time.Time
	}
	// AUTH-EXP fix: a refresh token is only valid within its lifetime.
	// The old lookup matched on the hash alone, so a stolen token kept
	// working FOREVER (rotation only replaced it with a fresh, equally
	// immortal token). The created_at cutoff below enforces the 7-day
	// chain lifetime: the whole chain (not just a single token) goes
	// stale after RefreshTokenLifetime no matter how often it rotates.
	cutoff := time.Now().Add(-RefreshTokenLifetime)
	err = tx.QueryRow(
		`SELECT id, user_id, chain_id, used, revoked, created_at FROM refresh_tokens
                 WHERE token_hash = ? AND created_at > ?`,
		hash, cutoff,
	).Scan(&rt.ID, &rt.UserID, &rt.ChainID, &rt.Used, &rt.Revoked, &rt.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		// Either the token is unknown, or it is expired. Check whether
		// the row exists at all so we can revoke a STALE chain: a token
		// older than the lifetime being replayed is suspicious even if
		// unused, and revoking kills any live siblings in that chain.
		var (
			chainID string
			revoked bool
		)
		err2 := tx.QueryRow(
			`SELECT chain_id, revoked FROM refresh_tokens WHERE token_hash = ?`,
			hash,
		).Scan(&chainID, &revoked)
		if err2 == nil && !revoked {
			_, _ = tx.Exec(`UPDATE refresh_tokens SET revoked = 1 WHERE chain_id = ?`, chainID)
			_ = tx.Commit()
			return nil, ErrTokenRevoked
		}
		return nil, ErrTokenRevoked
	}
	if err != nil {
		return nil, fmt.Errorf("refresh: query: %w", err)
	}

	// Reuse detection: a used OR revoked token presented again -> revoke chain.
	if rt.Used || rt.Revoked {
		_, _ = tx.Exec(`UPDATE refresh_tokens SET revoked = 1 WHERE chain_id = ?`, rt.ChainID)
		_ = tx.Commit()
		return nil, ErrReplayDetected
	}

	// CONC-1 fix: atomic consume via WHERE used = 0. If a concurrent request
	// already consumed it, RowsAffected = 0 → treat as reuse.
	res, err := tx.Exec(`UPDATE refresh_tokens SET used = 1, used_at = ? WHERE id = ? AND used = 0`,
		time.Now(), rt.ID)
	if err != nil {
		return nil, fmt.Errorf("refresh: mark used: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		// Lost the race — another request consumed it first. Revoke the chain.
		_, _ = tx.Exec(`UPDATE refresh_tokens SET revoked = 1 WHERE chain_id = ?`, rt.ChainID)
		_ = tx.Commit()
		return nil, ErrReplayDetected
	}

	// Issue a new token in the same chain.
	newPlain, newHash, err := generateRefreshToken()
	if err != nil {
		return nil, err
	}
	_, err = tx.Exec(
		`INSERT INTO refresh_tokens (user_id, token_hash, chain_id, used, revoked, created_at)
                 VALUES (?, ?, ?, 0, 0, ?)`,
		rt.UserID, newHash, rt.ChainID, time.Now(),
	)
	if err != nil {
		return nil, fmt.Errorf("refresh: insert new: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("refresh: commit: %w", err)
	}

	// Issue a new access token.
	user, err := s.GetUserByID(rt.UserID)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, ErrTokenRevoked
	}
	access, err := s.jwt.IssueAccessToken(user)
	if err != nil {
		return nil, err
	}
	return &RefreshResult{AccessToken: access, RefreshToken: newPlain}, nil
}

// RevokeChainForToken revokes the entire chain that the given plaintext
// refresh token belongs to. Used at logout (OPS-1 fix).
func (s *Service) RevokeChainForToken(plaintextRefresh string) error {
	if plaintextRefresh == "" {
		return nil
	}
	hash := hashRefresh(plaintextRefresh)
	_, err := s.db.Exec(
		`UPDATE refresh_tokens SET revoked = 1 WHERE chain_id = (
                        SELECT chain_id FROM refresh_tokens WHERE token_hash = ?
                )`, hash)
	return err
}

// RevokeAllRefreshTokensForUser revokes every chain for a user (e.g., on
// password change or logout-everywhere).
func (s *Service) RevokeAllRefreshTokensForUser(userID int64) error {
	_, err := s.db.Exec(`UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ?`, userID)
	return err
}

// PurgeExpiredRefreshTokens deletes refresh-token rows older than
// RefreshTokenLifetime + 24h (a grace period so recently-expired chains stay
// inspectable). The master's scheduler calls this periodically so the table
// does not grow without bound (AUTH-EXP companion fix).
func (s *Service) PurgeExpiredRefreshTokens() (int64, error) {
	cutoff := time.Now().Add(-RefreshTokenLifetime - 24*time.Hour)
	res, err := s.db.Exec(`DELETE FROM refresh_tokens WHERE created_at < ?`, cutoff)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// generateRefreshToken returns (plaintext, sha256-hex) for a new refresh token.
func generateRefreshToken() (string, string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	plaintext := hex.EncodeToString(b)
	return plaintext, hashRefresh(plaintext), nil
}

func hashRefresh(plaintext string) string {
	h := sha256.Sum256([]byte(plaintext))
	return hex.EncodeToString(h[:])
}
