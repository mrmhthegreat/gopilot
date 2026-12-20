package db

import (
	"database/sql"
	"testing"
)

// TestOpen_AppliesMigrations verifies Open creates all  tables.
func TestOpen_AppliesMigrations(t *testing.T) {
	db, err := Open("file::memory:?cache=shared")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer db.Close()

	// Check that key tables exist.
	for _, table := range []string{"users", "setup_tokens", "api_tokens",
		"refresh_tokens", "vault_entries", "audit_entries", "ca_revoked_certs",
		"signing_keys", "agent_enrollments", "agent_certificates", "agent_nonces",
		"settings", "schema_migrations"} {
		if !tableExists(t, db, table) {
			t.Errorf("table %q should exist after migration", table)
		}
	}
}

// TestMigrateUp_Idempotent verifies running MigrateUp twice doesn't error.
func TestMigrateUp_Idempotent(t *testing.T) {
	db, err := sql.Open("sqlite", "file::memory:?cache=shared")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer db.Close()

	if err := MigrateUp(db); err != nil {
		t.Fatalf("first MigrateUp: %v", err)
	}
	if err := MigrateUp(db); err != nil {
		t.Fatalf("second MigrateUp: %v", err)
	}
}

// TestAuditTrigger_BlocksUpdate verifies the append-only trigger fires.
func TestAuditTrigger_BlocksUpdate(t *testing.T) {
	db, err := Open("file::memory:?cache=shared")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer db.Close()

	// Insert a row.
	_, err = db.Exec(`INSERT INTO audit_entries (seq, prev_hash, hash, who, when_ts, what, result)
		VALUES (1, '', 'fakehash', 'system', CURRENT_TIMESTAMP, 'test', 'success')`)
	if err != nil {
		t.Fatalf("insert: %v", err)
	}

	// Attempt to UPDATE — should be blocked by the trigger.
	_, err = db.Exec("UPDATE audit_entries SET what = 'tampered' WHERE seq = 1")
	if err == nil {
		t.Error("UPDATE on audit_entries should be blocked by trigger")
	}

	// Attempt to DELETE — should also be blocked.
	_, err = db.Exec("DELETE FROM audit_entries WHERE seq = 1")
	if err == nil {
		t.Error("DELETE on audit_entries should be blocked by trigger")
	}
}

// tableExists checks whether a table exists.
func tableExists(t *testing.T, db *sql.DB, name string) bool {
	t.Helper()
	var n int
	err := db.QueryRow(
		"SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?", name,
	).Scan(&n)
	if err != nil {
		t.Fatalf("tableExists %s: %v", name, err)
	}
	return n > 0
}
