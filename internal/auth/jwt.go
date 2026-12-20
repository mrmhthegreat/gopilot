package auth

// jwt.go: JWT (EdDSA/Ed25519) issuance and verification.
//
// Access tokens are 15 minutes. The signing key is Ed25519; the public key
// is used for verification. The key is loaded from the vault at startup
// (see cmd/master/main.go).

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// AccessTokenLifetime is how long a JWT is valid.
const AccessTokenLifetime = 15 * time.Minute

// IssuerAccess is the iss claim for access tokens.
const IssuerAccess = "gopilot"

// IssuerChallenge is the iss claim for 2FA challenge tokens.
const IssuerChallenge = "gopilot-2fa"

// Claims is the JWT payload.
type Claims struct {
	UserID   int64  `json:"uid"`
	Username string `json:"usr"`
	Role     string `json:"rol"`
	jwt.RegisteredClaims
}

// JWTService signs and verifies JWTs with an Ed25519 key.
type JWTService struct {
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
}

// NewJWTService creates a JWT service from an Ed25519 keypair.
func NewJWTService(priv ed25519.PrivateKey) *JWTService {
	return &JWTService{priv: priv, pub: priv.Public().(ed25519.PublicKey)}
}

// IssueAccessToken creates a signed JWT for the given user.
func (j *JWTService) IssueAccessToken(u *User) (string, error) {
	now := time.Now()
	claims := &Claims{
		UserID:   u.ID,
		Username: u.Username,
		Role:     u.Role,
		RegisteredClaims: jwt.RegisteredClaims{
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(AccessTokenLifetime)),
			Issuer:    IssuerAccess,
			Subject:   fmt.Sprintf("%d", u.ID),
			ID:        fmt.Sprintf("j-%d-%d", u.ID, now.UnixNano()),
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	return token.SignedString(j.priv)
}

// VerifyAccessToken parses and verifies a JWT. Returns the claims on success.
// It enforces: alg=EdDSA, signature valid, exp not passed, iss=="gopilot".
// A 2FA challenge token (iss=gopilot-2fa) is REJECTED here.
func (j *JWTService) VerifyAccessToken(tokenStr string) (*Claims, error) {
	claims := &Claims{}
	token, err := jwt.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (any, error) {
		if t.Method.Alg() != jwt.SigningMethodEdDSA.Alg() {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return j.pub, nil
	})
	if err != nil {
		return nil, err
	}
	if !token.Valid {
		return nil, errors.New("invalid token")
	}
	// C-05 / LOG-1 fix: enforce iss claim. A challenge token has iss=gopilot-2fa
	// and must NOT be accepted as an access token.
	if claims.Issuer != IssuerAccess {
		return nil, errors.New("invalid token issuer (not an access token)")
	}
	return claims, nil
}

// ChallengeClaims is the payload of a short-lived 2FA challenge token.
type ChallengeClaims struct {
	UserID   int64  `json:"uid"`
	Username string `json:"usr"`
	jwt.RegisteredClaims
}

// IssueChallengeToken creates a short-lived JWT used to complete 2FA. It is
// NOT an access token; it only authorizes the /api/auth/2fa/verify endpoint.
func (j *JWTService) IssueChallengeToken(userID int64, username string, ttl time.Duration) (string, error) {
	now := time.Now()
	claims := &ChallengeClaims{
		UserID:   userID,
		Username: username,
		RegisteredClaims: jwt.RegisteredClaims{
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
			Issuer:    IssuerChallenge,
			Subject:   fmt.Sprintf("%d", userID),
			ID:        fmt.Sprintf("c-%d-%d", userID, now.UnixNano()),
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	return token.SignedString(j.priv)
}

// VerifyChallengeToken parses and verifies a 2FA challenge token.
// Enforces iss=="gopilot-2fa" so an access token cannot be replayed here.
func (j *JWTService) VerifyChallengeToken(tokenStr string) (*ChallengeClaims, error) {
	claims := &ChallengeClaims{}
	token, err := jwt.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (any, error) {
		if t.Method.Alg() != jwt.SigningMethodEdDSA.Alg() {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return j.pub, nil
	})
	if err != nil {
		return nil, err
	}
	if !token.Valid {
		return nil, errors.New("invalid challenge token")
	}
	if claims.Issuer != IssuerChallenge {
		return nil, errors.New("invalid challenge token issuer")
	}
	return claims, nil
}
