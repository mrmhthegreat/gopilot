package auth

// Package auth implements GoPilot's authentication and authorization.
//
// Design (see docs/ARCHITECTURE.md section 4 and docs/THREAT_MODEL.md
// sections 4, 6):
//
//   - First-admin registration requires a one-time setup token (printed to
//     stdout at first start, or created via `gopilot-master init-admin`).
//     The /api/auth/register endpoint is closed once any admin exists.
//   - Passwords are hashed with Argon2id (64 MB, 3 iterations, 4 threads,
//     unique salt, optional pepper from the vault).
//   - Login issues a JWT (EdDSA/Ed25519, 15 min) and a rotating refresh
//     token (with reuse detection: a used refresh token presented again
//     revokes the entire chain).
//   - Tokens live in HttpOnly, Secure, SameSite=Strict cookies. A per-session
//     CSRF token is required for all state-changing HTMX requests.
//   - 2FA TOTP with Argon2id-hashed recovery codes (16-char base32). TOTP
//     secret is vault-encrypted at rest (C-12 fix).
//   - Brute-force protection: per-account exponential backoff CAPPED at
//     15 min, per-IP block after 5 failures (30 min). State is persisted
//     to DB across restarts (H-04 fix).
//   - Roles: admin, developer, viewer. Enforced server-side on every
//     endpoint.

import (
	"database/sql"
	"errors"
)

// Service ties together the DB and the vault for auth operations.
type Service struct {
	db        *sql.DB
	jwt       *JWTService
	pepper    []byte // optional, from the vault; nil if not set
	brute     *bruteState
	totpEnc   totpEncryptor            // CRYPTO-6 fix: vault encryptor for TOTP secrets
	challAuth *challengeAttemptTracker // ERR-8 fix: 2FA attempt tracker
}

// New creates an auth Service.
func New(db *sql.DB, jwt *JWTService, pepper []byte) *Service {
	return &Service{
		db:        db,
		jwt:       jwt,
		pepper:    pepper,
		brute:     newBruteState(),
		challAuth: newChallengeAttemptTracker(),
	}
}

// SetTOTPEncryptor wires the vault encryptor used to encrypt TOTP secrets
// at rest (C-12 fix). Called by cmd/master/main.go after the vault is unsealed.
func (s *Service) SetTOTPEncryptor(enc totpEncryptor) { s.totpEnc = enc }

// DB returns the underlying *sql.DB (used by the server package for
// settings-table lookups like the vault verification token).
func (s *Service) DB() *sql.DB { return s.db }

// Common errors.
var (
	ErrInvalidCredentials  = errors.New("invalid credentials")
	ErrAccountLocked       = errors.New("account locked")
	ErrIPBlocked           = errors.New("ip blocked")
	Err2FARequired         = errors.New("2fa required")
	Err2FAInvalid          = errors.New("2fa code invalid")
	Err2FAAttemptsExceeded = errors.New("2fa attempts exceeded")
	ErrRegistrationClosed  = errors.New("registration closed")
	ErrInvalidSetupToken   = errors.New("invalid setup token")
	ErrReplayDetected      = errors.New("refresh token reuse detected")
	ErrTokenRevoked        = errors.New("token revoked")
)
