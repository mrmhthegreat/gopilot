// Package db opens the GoPilot database and runs migrations.
//
// In  we use GORM with the SQLite driver for the connection, and apply
// the raw SQL migrations from the migrations/ directory. A full
// golang-migrate integration will use embedded migrations.
// .sql files and run them directly.
package db

import (
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"

	_ "modernc.org/sqlite" // pure-Go SQLite driver
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// Open opens the SQLite database at dsn and runs all up migrations.
// dsn should be a modernc.org/sqlite DSN, e.g. "file:/path/to/gopilot.db".
func Open(dsn string) (*sql.DB, error) {
	// Under real concurrency (refresh-token rotation, setup-token consume,
	// enrollment) a losing BEGIN IMMEDIATE transaction can surface a raw
	// SQLITE_BUSY instead of a clean ErrReplayDetected. Force a busy timeout
	// (and immediate txlock so write transactions take the write lock up
	// front) via DSN pragmas when the caller hasn't set them.
	if !strings.Contains(dsn, "_pragma") {
		sep := "?"
		if strings.Contains(dsn, "?") {
			sep = "&"
		}
		dsn = dsn + sep + "_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_txlock=immediate"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("db: open: %w", err)
	}
	// SQLite: enable WAL for better concurrency (belt-and-braces with the DSN
	// pragma above in case the caller set their own _pragma list).
	if _, err := db.Exec("PRAGMA journal_mode=WAL;"); err != nil {
		db.Close()
		return nil, fmt.Errorf("db: WAL: %w", err)
	}
	// Give the busy timeout a chance to work before failing on lock contention.
	if _, err := db.Exec("PRAGMA busy_timeout=5000;"); err != nil {
		db.Close()
		return nil, fmt.Errorf("db: busy_timeout: %w", err)
	}
	if err := MigrateUp(db); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// MigrateUp reads all *.up.sql files in order and applies any that haven't
// been applied yet. It tracks applied migrations in a `schema_migrations`
// table.
func MigrateUp(db *sql.DB) error {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (
                version TEXT PRIMARY KEY,
                applied_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
        );`); err != nil {
		return fmt.Errorf("db: create schema_migrations: %w", err)
	}

	entries, err := fs.ReadDir(migrationFS, "migrations")
	if err != nil {
		return fmt.Errorf("db: read migrations dir: %w", err)
	}
	var upFiles []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".up.sql") {
			upFiles = append(upFiles, e.Name())
		}
	}
	sort.Strings(upFiles)

	for _, name := range upFiles {
		version := strings.TrimSuffix(name, ".up.sql")
		var applied string
		err := db.QueryRow("SELECT version FROM schema_migrations WHERE version = ?", version).Scan(&applied)
		if err == nil {
			continue // already applied
		}
		if err != sql.ErrNoRows {
			return fmt.Errorf("db: check migration %s: %w", version, err)
		}

		sqlBytes, err := migrationFS.ReadFile(path.Join("migrations", name))
		if err != nil {
			return fmt.Errorf("db: read %s: %w", name, err)
		}
		if _, err := db.Exec(string(sqlBytes)); err != nil {
			return fmt.Errorf("db: apply %s: %w", name, err)
		}
		if _, err := db.Exec("INSERT INTO schema_migrations (version) VALUES (?)", version); err != nil {
			return fmt.Errorf("db: record %s: %w", version, err)
		}
	}
	return nil
}
