package audit

import (
	"testing"
)

// helper to create a journal with a fixed HMAC key.
func testJournal(t *testing.T) *Journal {
	t.Helper()
	return New(NewMemoryStore(), []byte("test-hmac-key"))
}

// TestRecord_Chain verifies that entries are chained and each hash links to
// the previous.
func TestRecord_Chain(t *testing.T) {
	j := testJournal(t)

	e1, err := j.Record("user:1", "login", nil, "10.0.0.1", "success")
	if err != nil {
		t.Fatalf("Record 1: %v", err)
	}
	e2, err := j.Record("user:1", "create site mysite.com", int64Ptr(1), "10.0.0.1", "success")
	if err != nil {
		t.Fatalf("Record 2: %v", err)
	}

	if e1.Seq != 1 || e2.Seq != 2 {
		t.Errorf("seqs: %d, %d; want 1, 2", e1.Seq, e2.Seq)
	}
	if e1.PrevHash != "" {
		t.Errorf("first entry prev_hash = %q, want empty", e1.PrevHash)
	}
	if e2.PrevHash != e1.Hash {
		t.Errorf("second entry prev_hash = %q, want %q", e2.PrevHash, e1.Hash)
	}
}

// TestVerify_OK verifies a clean chain verifies as valid.
func TestVerify_OK(t *testing.T) {
	j := testJournal(t)
	for i := 0; i < 5; i++ {
		if _, err := j.Record("user:1", "action", nil, "1.2.3.4", "success"); err != nil {
			t.Fatalf("Record %d: %v", i, err)
		}
	}
	res, err := j.Verify()
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !res.Valid {
		t.Errorf("chain should be valid; breaks: %v", res.Breaks)
	}
	if res.Entries != 5 {
		t.Errorf("entries = %d, want 5", res.Entries)
	}
}

// TestVerify_DetectsTampering verifies that modifying an entry's What breaks
// the chain on Verify.
func TestVerify_DetectsTampering(t *testing.T) {
	j := testJournal(t)
	store := j.storer.(*MemoryStore)
	j.Record("user:1", "original action", nil, "1.2.3.4", "success")
	j.Record("user:1", "second action", nil, "1.2.3.4", "success")

	// Tamper with the first entry's What (without recomputing the hash).
	store.entries[0].What = "TAMPERED action"

	res, err := j.Verify()
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if res.Valid {
		t.Fatal("chain should be invalid after tampering")
	}
	if len(res.Breaks) == 0 {
		t.Fatal("expected at least one break")
	}
}

// TestVerify_DetectsBrokenLink verifies that changing a prev_hash breaks the
// chain.
func TestVerify_DetectsBrokenLink(t *testing.T) {
	j := testJournal(t)
	store := j.storer.(*MemoryStore)
	j.Record("user:1", "first", nil, "1.2.3.4", "success")
	j.Record("user:1", "second", nil, "1.2.3.4", "success")

	// Break the link: set entry 2's prev_hash to a bogus value.
	store.entries[1].PrevHash = "bogus"

	res, err := j.Verify()
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if res.Valid {
		t.Fatal("chain should be invalid with a broken link")
	}
}

// TestRecord_InvalidResult verifies that an invalid result is rejected.
func TestRecord_InvalidResult(t *testing.T) {
	j := testJournal(t)
	_, err := j.Record("user:1", "x", nil, "1.2.3.4", "bogus")
	if err == nil {
		t.Fatal("expected error for invalid result")
	}
}

// TestRecord_EmptyWho verifies that an empty who is rejected.
func TestRecord_EmptyWho(t *testing.T) {
	j := testJournal(t)
	_, err := j.Record("", "x", nil, "1.2.3.4", "success")
	if err == nil {
		t.Fatal("expected error for empty who")
	}
}

// int64Ptr returns a pointer to n.
func int64Ptr(n int64) *int64 {
	return &n
}
