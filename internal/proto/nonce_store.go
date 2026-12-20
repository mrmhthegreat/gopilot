package proto

// nonce_store.go: a simple persisted nonce store for replay protection.
//
// The authoritative nonce store lives on the Agent side
// (/var/lib/gopilot/nonces.db). This package provides a portable,
// SQLite-backed implementation that both the Agent and (optionally) the
// Master can use.
//
// On every accepted command, the Agent:
//  1. Checks the nonce is not already in the store.
//  2. Inserts it with the current timestamp.
//  3. Prunes entries older than 2 * ReplayWindow.
//
// Because the store is persisted, an Agent restart does NOT reopen the
// replay window.

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver (no CGO)
)

// NonceStore is a persisted set of seen nonces, backed by SQLite.
type NonceStore struct {
	db *sql.DB
}

// NewNonceStore opens (or creates) a nonce store at the given file path.
func NewNonceStore(path string) (*NonceStore, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("nonce store: open: %w", err)
	}
	// Create the table if it doesn't exist.
	const ddl = `CREATE TABLE IF NOT EXISTS seen_nonces (
		nonce TEXT PRIMARY KEY,
		ts    INTEGER NOT NULL
	);`
	if _, err := db.Exec(ddl); err != nil {
		db.Close()
		return nil, fmt.Errorf("nonce store: create table: %w", err)
	}
	return &NonceStore{db: db}, nil
}

// Close closes the underlying database.
func (s *NonceStore) Close() error {
	return s.db.Close()
}

// CheckAndStore checks that the nonce is unseen, then stores it atomically.
// If the nonce already exists, it returns ErrReplay.
// It also prunes entries older than 2 * ReplayWindow.
func (s *NonceStore) CheckAndStore(nonce string, ts int64) error {
	if nonce == "" {
		return errors.New("nonce store: empty nonce")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("nonce store: begin: %w", err)
	}
	defer tx.Rollback() // safe to call after Commit

	// Check.
	var existing string
	err = tx.QueryRow("SELECT nonce FROM seen_nonces WHERE nonce = ?", nonce).Scan(&existing)
	if err == nil {
		return ErrReplay
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("nonce store: query: %w", err)
	}

	// Store.
	if _, err := tx.Exec("INSERT INTO seen_nonces (nonce, ts) VALUES (?, ?)", nonce, ts); err != nil {
		return fmt.Errorf("nonce store: insert: %w", err)
	}

	// Prune old entries.
	cutoff := ts - int64(2*ReplayWindow)
	if _, err := tx.Exec("DELETE FROM seen_nonces WHERE ts < ?", cutoff); err != nil {
		return fmt.Errorf("nonce store: prune: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("nonce store: commit: %w", err)
	}
	return nil
}

// PruneNow prunes entries older than 2 * ReplayWindow relative to now.
// Useful for periodic cleanup.
func (s *NonceStore) PruneNow() error {
	cutoff := time.Now().Unix() - int64(2*ReplayWindow)
	_, err := s.db.Exec("DELETE FROM seen_nonces WHERE ts < ?", cutoff)
	return err
}

// ErrReplay is returned when a nonce has already been seen.
var ErrReplay = errors.New("nonce replay detected")
