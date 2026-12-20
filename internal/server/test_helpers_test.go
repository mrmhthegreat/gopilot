package server

// test_helpers_test.go: shared helpers for the server tests.

import (
	"crypto/ed25519"
	"crypto/rand"
	"log/slog"
	"os"
	"testing"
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

// testLogger returns a logger that writes to os.Stderr at debug level.
func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
}

// readFile reads a file by relative path.
func readFile(relPath string) ([]byte, error) {
	return os.ReadFile(relPath)
}
