package auth

// password.go: Argon2id password hashing and verification.
//
// Parameters (see docs/ARCHITECTURE.md section 4.2):
//   - 64 MB memory
//   - 3 iterations
//   - 4 threads
//   - 32-byte key (256-bit hash)
//   - 16-byte salt (unique per user)
//
// An optional pepper (from the vault) is appended to the password before
// hashing, so a DB-only leak is not enough to verify guesses.

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	pwArgonMemory     = 64 * 1024
	pwArgonIterations = 3
	pwArgonThreads    = 4
	pwArgonKeyLen     = 32
	pwSaltLen         = 16
)

// HashPassword returns an encoded string in the format:
//
//	$argon2id$v=19$m=65536,t=3,p=4$<base64-salt>$<base64-hash>
//
// If pepper is non-nil, it is appended to the password before hashing.
func HashPassword(password string, pepper []byte) (string, error) {
	salt := make([]byte, pwSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("hash: salt: %w", err)
	}
	pw := appendPepper(password, pepper)
	hash := argon2.IDKey(pw, salt, pwArgonIterations, pwArgonMemory, pwArgonThreads, pwArgonKeyLen)
	return encode(salt, hash), nil
}

// VerifyPassword checks a password against an encoded hash. It uses a
// constant-time comparison.
func VerifyPassword(password, encoded string, pepper []byte) (bool, error) {
	salt, hash, err := decode(encoded)
	if err != nil {
		return false, err
	}
	pw := appendPepper(password, pepper)
	candidate := argon2.IDKey(pw, salt, pwArgonIterations, pwArgonMemory, pwArgonThreads, pwArgonKeyLen)
	return constantTimeEq(candidate, hash), nil
}

// appendPepper returns the password bytes with the pepper appended.
// The returned slice is a fresh copy; the caller may zero it.
func appendPepper(password string, pepper []byte) []byte {
	if len(pepper) == 0 {
		return []byte(password)
	}
	out := make([]byte, len(password)+len(pepper))
	copy(out, password)
	copy(out[len(password):], pepper)
	return out
}

// encode produces the PHC-like string.
func encode(salt, hash []byte) string {
	b64salt := base64.RawStdEncoding.EncodeToString(salt)
	b64hash := base64.RawStdEncoding.EncodeToString(hash)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		pwArgonMemory, pwArgonIterations, pwArgonThreads, b64salt, b64hash)
}

// decode parses the PHC-like string.
func decode(encoded string) (salt, hash []byte, err error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return nil, nil, fmt.Errorf("invalid encoded hash format")
	}
	salt, err = base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return nil, nil, fmt.Errorf("invalid salt: %w", err)
	}
	hash, err = base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return nil, nil, fmt.Errorf("invalid hash: %w", err)
	}
	return salt, hash, nil
}

// constantTimeEq compares two byte slices in constant time.
func constantTimeEq(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var r byte
	for i := range a {
		r |= a[i] ^ b[i]
	}
	return r == 0
}
