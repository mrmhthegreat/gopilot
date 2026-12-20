package audit

// audit_integration_test.go: hash-chain integrity over a REAL SQLite
// database with the REAL production schema — the same
// audit_entries table + append-only triggers migration 000001 creates and
// the same storer shape cmd/master/helpers.go (newDBAuditStorer) uses in
// production, copied here because the production one lives in package main.
//
// Attacks these tests close:
//
//   1. A DB row edited out-of-band (the classic log-tamper): the HMAC chain
//      verification must recompute every hash from prev_hash + the entry and
//      catch any modified field.
//   2. Naive tampering via SQL: the append-only triggers must ABORT the
//      UPDATE/DELETE before it happens (defense layer 1).
//   3. Tampering AFTER an attacker with DB write access drops the trigger:
//      the hash chain must still catch it (defense layer 2 — this is the
//      documented residual-risk line in audit.go's header).

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

// sqliteAuditStorer is audit.Storer backed by *sql.DB — a copy of the
// production dbAuditStorer (cmd/master/helpers.go), mapping audit.Entry onto
// the audit_entries table created by migration 000001.
type sqliteAuditStorer struct{ db *sql.DB }

func (s *sqliteAuditStorer) AppendEntry(e *Entry) error {
	_, err := s.db.Exec(
		`INSERT INTO audit_entries (seq, prev_hash, hash, who, when_ts, what, server_id, source_ip, result)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.Seq, e.PrevHash, e.Hash, e.Who, e.When, e.What, e.ServerID, e.SourceIP, e.Result,
	)
	return err
}

func (s *sqliteAuditStorer) LastEntry() (*Entry, error) {
	var e Entry
	var serverID sql.NullInt64
	err := s.db.QueryRow(
		`SELECT seq, prev_hash, hash, who, when_ts, what, server_id, source_ip, result
                 FROM audit_entries ORDER BY seq DESC LIMIT 1`,
	).Scan(&e.Seq, &e.PrevHash, &e.Hash, &e.Who, &e.When, &e.What, &serverID, &e.SourceIP, &e.Result)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if serverID.Valid {
		id := serverID.Int64
		e.ServerID = &id
	}
	return &e, nil
}

func (s *sqliteAuditStorer) AllEntries() ([]Entry, error) {
	rows, err := s.db.Query(
		`SELECT seq, prev_hash, hash, who, when_ts, what, server_id, source_ip, result
                 FROM audit_entries ORDER BY seq ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Entry
	for rows.Next() {
		var e Entry
		var serverID sql.NullInt64
		if err := rows.Scan(&e.Seq, &e.PrevHash, &e.Hash, &e.Who, &e.When, &e.What, &serverID, &e.SourceIP, &e.Result); err != nil {
			return nil, err
		}
		if serverID.Valid {
			id := serverID.Int64
			e.ServerID = &id
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// openAuditTestDB opens a REAL SQLite database (file-backed, like production)
// with migration 000001 applied — including the audit_entries append-only
// triggers.
func openAuditTestDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := "file:" + filepath.Join(t.TempDir(), "audit.db")
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	up, err := os.ReadFile(filepath.Join("..", "db", "migrations", "000001_init.up.sql"))
	if err != nil {
		up, err = os.ReadFile(filepath.Join("..", "..", "internal", "db", "migrations", "000001_init.up.sql"))
		if err != nil {
			t.Fatalf("read migration 000001: %v", err)
		}
	}
	if _, err := db.Exec(string(up)); err != nil {
		t.Fatalf("apply migration 000001: %v", err)
	}
	return db
}

// newSQLiteJournal builds a Journal over the real DB with a fixed HMAC key
// (production derives it from the vault master key; the derivation itself is
// covered by cmd/master's helpers and vault tests).
func newSQLiteJournal(t *testing.T) (*Journal, *sql.DB) {
	t.Helper()
	db := openAuditTestDB(t)
	return New(&sqliteAuditStorer{db: db}, []byte("integration-test-hmac-key")), db
}

// recordAuditFixture records five realistic entries and returns them.
func recordAuditFixture(t *testing.T, j *Journal) []*Entry {
	t.Helper()
	entries := make([]*Entry, 0, 5)
	fixtures := []struct {
		who, what, ip, result string
		serverID              *int64
	}{
		{"user:1", "login success", "10.0.0.9", "success", nil},
		{"user:1", "create site mysite.example", "10.0.0.9", "success", int64Ptr(7)},
		{"user:2", "delete site victim.example", "203.0.113.4", "failure", int64Ptr(7)},
		{"user:2", "download backup db-main", "203.0.113.4", "success", int64Ptr(7)},
		{"user:1", "enable 2fa", "10.0.0.9", "success", nil},
	}
	for i, f := range fixtures {
		e, err := j.Record(f.who, f.what, f.serverID, f.ip, f.result)
		if err != nil {
			t.Fatalf("Record %d: %v", i+1, err)
		}
		if e.Seq != int64(i+1) {
			t.Fatalf("entry %d has seq %d", i+1, e.Seq)
		}
		entries = append(entries, e)
	}
	return entries
}

// TestAuditIntegration_SQLiteChainRecordsAndVerifies proves the chain holds
// over the real DB: 5 recorded entries link seq→prev_hash→hash, and Verify
// recomputes every HMAC from the LOADED rows (so the timestamp round-trip
// through SQLite preserves the exact nanoseconds the hash covers) and finds
// zero breaks.
func TestAuditIntegration_SQLiteChainRecordsAndVerifies(t *testing.T) {
	j, db := newSQLiteJournal(t)
	recorded := recordAuditFixture(t, j)
	if len(recorded) != 5 {
		t.Fatalf("recorded %d entries, want 5", len(recorded))
	}

	res, err := j.Verify()
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !res.Valid {
		t.Fatalf("chain over the real SQLite rows must verify, breaks: %+v", res.Breaks)
	}
	if res.Entries != 5 {
		t.Errorf("Verify counted %d entries, want 5", res.Entries)
	}

	// Linkage straight from the DB (what an auditor would check first).
	all, err := j.AllEntries()
	if err != nil {
		t.Fatalf("AllEntries: %v", err)
	}
	if len(all) != 5 {
		t.Fatalf("loaded %d rows, want 5", len(all))
	}
	if all[0].PrevHash != "" {
		t.Errorf("genesis entry prev_hash = %q, want empty", all[0].PrevHash)
	}
	for i := 1; i < len(all); i++ {
		if all[i].PrevHash != all[i-1].Hash {
			t.Errorf("entry %d prev_hash does not link to entry %d's hash", all[i].Seq, all[i-1].Seq)
		}
		if all[i].Seq != all[i-1].Seq+1 {
			t.Errorf("seq order broken at %d", all[i].Seq)
		}
	}
	var rows int
	if err := db.QueryRow(`SELECT COUNT(*) FROM audit_entries`).Scan(&rows); err != nil || rows != 5 {
		t.Errorf("audit_entries rows = %d err=%v, want 5", rows, err)
	}
}

// TestAuditIntegration_AppendOnlyTriggersBlockTampering proves defense
// layer 1: with the migration's triggers in place, raw SQL cannot UPDATE or
// DELETE a journal row at all — SQLite ABORTs — and the chain stays valid.
func TestAuditIntegration_AppendOnlyTriggersBlockTampering(t *testing.T) {
	j, db := newSQLiteJournal(t)
	recordAuditFixture(t, j)

	_, err := db.Exec(`UPDATE audit_entries SET what = 'TAMPERED action' WHERE seq = 1`)
	if err == nil {
		t.Fatal("UPDATE on audit_entries must be blocked by the append-only trigger")
	} else if !strings.Contains(err.Error(), "append-only") {
		t.Errorf("UPDATE should be ABORTed by the trigger, got: %v", err)
	}
	_, err = db.Exec(`DELETE FROM audit_entries WHERE seq = 2`)
	if err == nil {
		t.Fatal("DELETE on audit_entries must be blocked by the append-only trigger")
	} else if !strings.Contains(err.Error(), "append-only") {
		t.Errorf("DELETE should be ABORTed by the trigger, got: %v", err)
	}

	// Nothing changed: the chain still verifies.
	res, verr := j.Verify()
	if verr != nil {
		t.Fatalf("Verify after blocked tampering: %v", verr)
	}
	if !res.Valid || res.Entries != 5 {
		t.Errorf("chain damaged by blocked tampering: valid=%v entries=%d", res.Valid, res.Entries)
	}
}

// TestAuditIntegration_TamperAfterTriggerDropDetectedByChain proves defense
// layer 2 (the one that matters when the attacker CAN write the DB): after
// dropping the trigger (as a compromised master process could), editing a
// row's `what` succeeds at the SQL layer — but the HMAC chain catches it:
// Verify flags exactly the tampered entry with a hash mismatch.
func TestAuditIntegration_TamperAfterTriggerDropDetectedByChain(t *testing.T) {
	j, db := newSQLiteJournal(t)
	recordAuditFixture(t, j)

	// Attacker with DB write access removes the append-only guard and
	// rewrites history: seq 3's action becomes an innocent-looking one.
	if _, err := db.Exec(`DROP TRIGGER audit_no_update`); err != nil {
		t.Fatalf("drop trigger: %v", err)
	}
	if _, err := db.Exec(`UPDATE audit_entries SET what = 'view dashboard' WHERE seq = 3`); err != nil {
		t.Fatalf("tamper after trigger drop: %v", err)
	}

	res, err := j.Verify()
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if res.Valid {
		t.Fatal("chain must NOT verify after an out-of-band row edit — the hash chain is the last line of defense")
	}
	if len(res.Breaks) == 0 {
		t.Fatal("expected at least one break")
	}
	found := false
	for _, b := range res.Breaks {
		if b.Seq == 3 {
			found = true
			if !strings.Contains(b.Reason, "hash mismatch") {
				t.Errorf("break reason = %q, want a hash mismatch at seq 3", b.Reason)
			}
		}
	}
	if !found {
		t.Errorf("tampered seq 3 not flagged; breaks: %+v", res.Breaks)
	}
	if res.Entries != 5 {
		t.Errorf("Verify entries = %d, want 5 (the journal sees every row)", res.Entries)
	}

	// The other rows are still internally consistent — the chain pinpoints
	// WHERE the tamper happened (seq 3), which is the forensic value.
	for _, b := range res.Breaks {
		if b.Seq != 3 {
			t.Logf("note: additional break at seq %d: %s", b.Seq, b.Reason)
		}
	}
}
