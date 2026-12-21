// Package audit implements an append-only, hash-chained audit journal.
//
// Design (see docs/ARCHITECTURE.md and docs/THREAT_MODEL.md
// section 9):
//
// Each entry holds the HMAC-SHA256 of the previous entry's hash, so
// tampering with any entry breaks the chain. The HMAC key is derived from
// the vault master key, so an attacker who compromises the DB file but not
// the Master process / vault key cannot forge a consistent chain.
//
// HONEST LIMITATION (R9.a): if the Master process itself is compromised
// (the attacker has the HMAC key in memory and DB write access), they can
// drop the SQLite trigger and rewrite the chain. The real protection
// against full Master compromise is external log shipping (future milestone).
//
// The journal is append-only: the application never UPDATEs or DELETEs.
// A SQLite trigger (created in the migration) blocks those operations.
package audit

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Entry is a single audit record.
type Entry struct {
	Seq      int64     `json:"seq" gorm:"primaryKey;autoIncrement"`
	PrevHash string    `json:"prev_hash" gorm:"size:64;not null"`
	Hash     string    `json:"hash" gorm:"size:64;not null;uniqueIndex"`
	Who      string    `json:"who" gorm:"size:64;not null"`
	When     time.Time `json:"when" gorm:"not null"`
	What     string    `json:"what" gorm:"size:512;not null"`
	ServerID *int64    `json:"server_id,omitempty"`
	SourceIP string    `json:"source_ip,omitempty" gorm:"size:45"`
	Result   string    `json:"result" gorm:"size:8;not null"` // success | failure | error
}

// TableName overrides GORM's table name.
func (Entry) TableName() string { return "audit_entries" }

// Journal is the audit journal. It wraps a Storer (an interface backed by
// the DB in production, an in-memory store in tests).
type Journal struct {
	mu      sync.Mutex
	storer  Storer
	hmacKey []byte // derived from the vault master key
}

// Storer is the storage backend for the journal.
type Storer interface {
	// AppendEntry inserts a new entry and returns it with Seq and Hash filled.
	AppendEntry(e *Entry) error
	// LastEntry returns the most recent entry, or nil if none.
	LastEntry() (*Entry, error)
	// AllEntries returns all entries in Seq order (for verification).
	AllEntries() ([]Entry, error)
}

// New creates a Journal backed by the given Storer. The hmacKey should be
// derived from the vault master key (e.g., HMAC(masterKey, "audit-journal")).
func New(storer Storer, hmacKey []byte) *Journal {
	return &Journal{storer: storer, hmacKey: hmacKey}
}

// Record creates and appends a new entry.
func (j *Journal) Record(who, what string, serverID *int64, sourceIP, result string) (*Entry, error) {
	j.mu.Lock()
	defer j.mu.Unlock()

	if who == "" {
		return nil, errors.New("audit: who is required")
	}
	if what == "" {
		return nil, errors.New("audit: what is required")
	}
	if result != "success" && result != "failure" && result != "error" {
		return nil, fmt.Errorf("audit: invalid result %q", result)
	}

	// Get the previous entry's hash.
	prev, err := j.storer.LastEntry()
	if err != nil {
		return nil, fmt.Errorf("audit: last entry: %w", err)
	}
	prevHash := ""
	var seq int64 = 1
	if prev != nil {
		prevHash = prev.Hash
		seq = prev.Seq + 1
	}

	e := &Entry{
		Seq:      seq,
		PrevHash: prevHash,
		Who:      who,
		When:     time.Now().UTC(),
		What:     what,
		ServerID: serverID,
		SourceIP: sourceIP,
		Result:   result,
	}
	e.Hash = j.computeHash(e)

	if err := j.storer.AppendEntry(e); err != nil {
		return nil, fmt.Errorf("audit: append: %w", err)
	}
	return e, nil
}

// computeHash returns the HMAC-SHA256 hex of the entry's canonical fields.
func (j *Journal) computeHash(e *Entry) string {
	m := map[string]any{
		"seq":       e.Seq,
		"prev_hash": e.PrevHash,
		"who":       e.Who,
		"when":      e.When.UnixNano(),
		"what":      e.What,
		"server_id": e.ServerID,
		"source_ip": e.SourceIP,
		"result":    e.Result,
	}
	b, _ := json.Marshal(m) // sorted keys
	mac := hmac.New(sha256.New, j.hmacKey)
	mac.Write(b)
	return hex.EncodeToString(mac.Sum(nil))
}

// AllEntries returns every entry in the journal, oldest-first. Exposed so
// the audit log UI (/api/audit) can render the chain without touching the
// private storer.
func (j *Journal) AllEntries() ([]Entry, error) {
	return j.storer.AllEntries()
}

// LastEntry returns the most recent entry, or nil if none. Exposed for
// the same reason as AllEntries.
func (j *Journal) LastEntry() (*Entry, error) {
	return j.storer.LastEntry()
}

// Verify recomputes the chain and returns the first break (if any).
func (j *Journal) Verify() (*VerifyResult, error) {
	entries, err := j.AllEntries()
	if err != nil {
		return nil, fmt.Errorf("audit: all entries: %w", err)
	}
	result := &VerifyResult{Entries: len(entries)}
	prevHash := ""
	for i, e := range entries {
		// Check prev_hash linkage.
		if e.PrevHash != prevHash {
			result.Valid = false
			result.Breaks = append(result.Breaks, Break{
				Seq:    e.Seq,
				Reason: fmt.Sprintf("prev_hash mismatch: have %q, want %q", e.PrevHash, prevHash),
			})
			// continue checking the rest
		}
		// Recompute the hash. Constant-time compare: e.Hash may be
		// attacker-controlled if the DB was tampered with.
		want := j.computeHash(&e)
		if !hmac.Equal([]byte(e.Hash), []byte(want)) {
			result.Valid = false
			result.Breaks = append(result.Breaks, Break{
				Seq:    e.Seq,
				Reason: fmt.Sprintf("hash mismatch: have %q, recomputed %q", e.Hash, want),
			})
		}
		prevHash = e.Hash
		_ = i
	}
	if len(result.Breaks) == 0 {
		result.Valid = true
	}
	return result, nil
}

// VerifyResult is the outcome of a chain verification.
type VerifyResult struct {
	Valid   bool    `json:"valid"`
	Entries int     `json:"entries"`
	Breaks  []Break `json:"breaks,omitempty"`
}

// Break describes a single chain break.
type Break struct {
	Seq    int64  `json:"seq"`
	Reason string `json:"reason"`
}
