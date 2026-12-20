package auth

// service.go: high-level auth flows (registration, login, 2FA) tying
// together password hashing, setup tokens, brute-force protection, JWT,
// and refresh tokens.

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// generateTempPassword returns a random hex string of n*2 chars.
func generateTempPassword(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return "gp-" + hex.EncodeToString(b)
}

// RegisterResult is returned by Register.
type RegisterResult struct {
	User *User
}

// Register creates the first admin account. Requires:
//   - No admin exists yet (registration is closed otherwise).
//   - A valid, unused, unexpired setup token.
//
// See docs/THREAT_MODEL.md section 4.
func (s *Service) Register(username, password, setupToken string) (*RegisterResult, error) {
	if username == "" {
		return nil, errors.New("username is required")
	}
	if len(password) < 8 {
		return nil, errors.New("password must be at least 8 characters")
	}

	// Gate 1: registration closed if an admin exists.
	adminExists, err := s.AdminExists()
	if err != nil {
		return nil, err
	}
	if adminExists {
		return nil, ErrRegistrationClosed
	}

	// Gate 2: consume the setup token (single-use, atomic). An empty or invalid
	// token returns ErrInvalidSetupToken.
	if err := s.ConsumeSetupToken(setupToken); err != nil {
		return nil, err
	}

	// Hash the password.
	hash, err := HashPassword(password, s.pepper)
	if err != nil {
		return nil, fmt.Errorf("register: hash: %w", err)
	}

	user, err := s.CreateUser(username, hash, RoleAdmin)
	if err != nil {
		return nil, err
	}
	return &RegisterResult{User: user}, nil
}

// LoginResult is returned by Login on success or when 2FA is required.
type LoginResult struct {
	Need2FA        bool
	ChallengeToken string // present when Need2FA is true
	AccessToken    string // present when Need2FA is false
	RefreshToken   string // present when Need2FA is false
}

// Login verifies credentials and brute-force state, then issues tokens.
// If the user has 2FA enabled and no TOTP code is supplied, returns
// Need2FA=true with a short-lived challenge token.
func (s *Service) Login(username, password, totpCode, clientIP string) (*LoginResult, error) {
	brute := s.brute // CONC-4 fix: brute is always initialized in New()
	now := time.Now()

	// 1. Check IP block.
	if rem := brute.CheckIPBlocked(clientIP, now); rem > 0 {
		return nil, fmt.Errorf("%w: retry in %v", ErrIPBlocked, rem)
	}

	// 2. Check account lockout.
	if rem := brute.CheckAccountLocked(username, now); rem > 0 {
		return nil, fmt.Errorf("%w: retry in %v", ErrAccountLocked, rem)
	}

	// 3. Look up the user.
	user, err := s.GetUserByUsername(username)
	if err != nil {
		return nil, err
	}
	// To avoid user-enumeration, treat "no user" the same as "bad password"
	// (still record a failure so brute-force counters behave the same).
	if user == nil {
		s.recordFailure(username, clientIP, now)
		return nil, ErrInvalidCredentials
	}

	// 4. Verify password.
	ok, err := VerifyPassword(password, user.PasswordHash, s.pepper)
	if err != nil || !ok {
		s.recordFailure(username, clientIP, now)
		return nil, ErrInvalidCredentials
	}

	// 5. 2FA check (if enabled).
	if user.TOTPEnabled {
		if totpCode == "" {
			// Issue a short-lived challenge token (10 min, single-use).
			ct, err := s.jwt.IssueChallengeToken(user.ID, username, 10*time.Minute)
			if err != nil {
				return nil, err
			}
			return &LoginResult{Need2FA: true, ChallengeToken: ct}, nil
		}
		// Verify the TOTP code.
		if err := s.VerifyTOTP(user.ID, totpCode); err != nil {
			s.recordFailure(username, clientIP, now)
			return nil, Err2FAInvalid
		}
	}

	// 6. Success: reset brute-force counters, issue tokens.
	brute.ResetAccount(username)
	access, err := s.jwt.IssueAccessToken(user)
	if err != nil {
		return nil, err
	}
	refresh, err := s.IssueRefreshToken(user.ID)
	if err != nil {
		return nil, err
	}
	return &LoginResult{AccessToken: access, RefreshToken: refresh}, nil
}

// Complete2FA verifies a TOTP code against a challenge token and issues
// real tokens on success.
//
// ERR-8 fix: each challenge token is limited to max2FAAttempts (5) failed
// verifications; after that, Err2FAAttemptsExceeded is returned and the
// user must re-login.
func (s *Service) Complete2FA(challengeToken, totpCode string) (*LoginResult, error) {
	// Check attempt limit first.
	if s.challAuth.Exceeded(challengeToken) {
		return nil, Err2FAAttemptsExceeded
	}

	claims, err := s.jwt.VerifyChallengeToken(challengeToken)
	if err != nil {
		return nil, fmt.Errorf("2fa: invalid challenge: %w", err)
	}
	if err := s.VerifyTOTP(claims.UserID, totpCode); err != nil {
		// Record the failed attempt.
		n := s.challAuth.RecordFailure(challengeToken)
		if n < 0 {
			return nil, Err2FAAttemptsExceeded
		}
		return nil, Err2FAInvalid
	}
	user, err := s.GetUserByID(claims.UserID)
	if err != nil || user == nil {
		return nil, ErrInvalidCredentials
	}
	// Clear the attempt counter on success.
	s.challAuth.Clear(challengeToken)
	access, err := s.jwt.IssueAccessToken(user)
	if err != nil {
		return nil, err
	}
	refresh, err := s.IssueRefreshToken(user.ID)
	if err != nil {
		return nil, err
	}
	return &LoginResult{AccessToken: access, RefreshToken: refresh}, nil
}

// recordFailure is the shared path for failed login attempts.
func (s *Service) recordFailure(username, ip string, now time.Time) {
	brute := s.brute
	brute.RecordAccountFailure(username, now)
	brute.RecordIPFailure(ip, now)
	// CONC-8 fix: prune expired entries opportunistically.
	brute.Prune(now)
}

// ChangePassword verifies the user's current password, hashes the new one,
// persists it, and revokes all refresh tokens so every other session is
// forced to re-authenticate (G10 fix).
// VerifyUserPassword is a thin wrapper used by handlers that need to confirm
// the user's password (e.g., 2FA disable, role escalation) without going
// through the full Login flow. It uses the service's pepper.
func (s *Service) VerifyUserPassword(userID int64, password string) (bool, error) {
	user, err := s.GetUserByID(userID)
	if err != nil {
		return false, err
	}
	if user == nil {
		return false, ErrInvalidCredentials
	}
	return VerifyPassword(password, user.PasswordHash, s.pepper)
}

// dbExec is a thin wrapper used by tests to run arbitrary exec statements
// against the service's underlying DB without exposing the *sql.DB field.
func (s *Service) dbExec(query string, args ...any) (sql.Result, error) {
	return s.db.Exec(query, args...)
}

func (s *Service) ChangePassword(userID int64, currentPassword, newPassword string) error {
	if len(newPassword) < 8 {
		return errors.New("password must be at least 8 characters")
	}
	user, err := s.GetUserByID(userID)
	if err != nil {
		return err
	}
	if user == nil {
		return ErrInvalidCredentials
	}
	ok, err := VerifyPassword(currentPassword, user.PasswordHash, s.pepper)
	if err != nil || !ok {
		return ErrInvalidCredentials
	}
	hash, err := HashPassword(newPassword, s.pepper)
	if err != nil {
		return fmt.Errorf("change password: hash: %w", err)
	}
	if _, err := s.db.Exec(
		`UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?`,
		hash, time.Now(), userID,
	); err != nil {
		return fmt.Errorf("change password: persist: %w", err)
	}
	// Revoke every refresh-token chain for this user so other sessions are
	// kicked out. The caller's own access token is still valid until it
	// expires (15 min) — that's expected.
	_ = s.RevokeAllRefreshTokensForUser(userID)
	return nil
}

// AdminResetPassword sets a temporary password for a user (admin-driven).
// Returns the plaintext so the admin can hand it to the user out-of-band.
// The user must change it on next login (UI shows a banner).
func (s *Service) AdminResetPassword(userID int64) (string, error) {
	tmp := generateTempPassword(16)
	hash, err := HashPassword(tmp, s.pepper)
	if err != nil {
		return "", fmt.Errorf("reset password: hash: %w", err)
	}
	if _, err := s.db.Exec(
		`UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?`,
		hash, time.Now(), userID,
	); err != nil {
		return "", fmt.Errorf("reset password: persist: %w", err)
	}
	_ = s.RevokeAllRefreshTokensForUser(userID)
	return tmp, nil
}

// UpdateRole changes a user's role (admin-only, enforced at the handler).
func (s *Service) UpdateRole(userID int64, role string) error {
	if role != RoleAdmin && role != RoleDeveloper && role != RoleViewer {
		return fmt.Errorf("invalid role %q", role)
	}
	_, err := s.db.Exec(`UPDATE users SET role = ?, updated_at = ? WHERE id = ?`, role, time.Now(), userID)
	return err
}

// DeleteUser removes a user. The caller must prevent self-deletion (handler).
// FK ON DELETE CASCADE on refresh_tokens / api_tokens cleans up child rows.
func (s *Service) DeleteUser(userID int64) error {
	res, err := s.db.Exec(`DELETE FROM users WHERE id = ?`, userID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return errors.New("user not found")
	}
	return nil
}

// ListUsers returns all users (admin-only). Password hashes are NOT returned.
type UserSummary struct {
	ID          int64      `json:"id"`
	Username    string     `json:"username"`
	Role        string     `json:"role"`
	TOTPEnabled bool       `json:"totp_enabled"`
	LastLoginAt *time.Time `json:"last_login_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

func (s *Service) ListUsers() ([]UserSummary, error) {
	rows, err := s.db.Query(
		`SELECT u.id, u.username, u.role, u.totp_enabled, u.created_at,
                        (SELECT MAX(rt.created_at) FROM refresh_tokens rt WHERE rt.user_id = u.id AND rt.used = 1) AS last_login
                 FROM users u ORDER BY u.id`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UserSummary
	for rows.Next() {
		var u UserSummary
		var totp int
		var lastLogin sql.NullTime
		if err := rows.Scan(&u.ID, &u.Username, &u.Role, &totp, &u.CreatedAt, &lastLogin); err != nil {
			return nil, err
		}
		u.TOTPEnabled = totp != 0
		if lastLogin.Valid {
			t := lastLogin.Time
			u.LastLoginAt = &t
		}
		out = append(out, u)
	}
	return out, nil
}
