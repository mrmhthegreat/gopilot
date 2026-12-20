package auth

// test_helpers_test.go: shared helpers for the auth tests.

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// newEd25519Key generates a fresh Ed25519 key for tests.
func newEd25519Key(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519 GenerateKey: %v", err)
	}
	return priv
}

// readMigrationFile reads a migration file by relative path.
func readMigrationFile(relPath string) ([]byte, error) {
	return os.ReadFile(filepath.Clean(relPath))
}

// timeT is an alias for time.Time, used only for test readability.
type timeT = time.Time

// parseRFC3339 parses an RFC3339 time string.
func parseRFC3339(s string) time.Time {
	t, _ := time.Parse(time.RFC3339, s)
	return t
}
