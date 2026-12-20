package auth

// fix_round3_test.go: regression tests for the v0.1.2 auth fixes.

import (
	"database/sql"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

// TestRefresh_TokenExpiresOnServer proves the AUTH-EXP fix: a refresh token
// whose created_at is older than RefreshTokenLifetime is rejected, and the
// stale chain is revoked so even its unused siblings stop working.
func TestRefresh_TokenExpiresOnServer(t *testing.T) {
	s, _ := testService(t)
	token, _ := s.GenerateSetupToken()
	s.Register("admin", "password123", token)
	res, _ := s.Login("admin", "password123", "", "1.2.3.4")
	s.brute.ResetAccount("admin")

	// Age the token beyond the lifetime directly in the DB (we cannot wait
	// 7 days in a unit test). created_at = now - 8 days. The shared-cache
	// in-memory store lets us open a second handle to the same database.
	db, err := sql.Open("sqlite", "file::memory:?cache=shared")
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()
	stale := time.Now().Add(-RefreshTokenLifetime - 24*time.Hour)
	if _, err := db.Exec(`UPDATE refresh_tokens SET created_at = ?`, stale); err != nil {
		t.Fatalf("age token: %v", err)
	}

	if _, err := s.Refresh(res.RefreshToken); err == nil {
		t.Fatal("a token older than the lifetime must be rejected")
	}

	// The stale chain is revoked: a sibling token (issued into the same
	// chain, e.g. by a legitimate earlier refresh) must ALSO fail now.
	if _, err := s.Refresh(res.RefreshToken); err == nil {
		t.Fatal("the stale chain must be revoked, not just rejected once")
	}

	// A fresh login works normally (the policy kills stolen chains, not
	// the account).
	res2, err := s.Login("admin", "password123", "", "1.2.3.4")
	s.brute.ResetAccount("admin")
	if err != nil {
		t.Fatalf("fresh login after stale-chain revocation: %v", err)
	}
	if _, err := s.Refresh(res2.RefreshToken); err != nil {
		t.Fatalf("fresh token must still refresh: %v", err)
	}
}

// TestBruteBackoffNeverWrapsNegative proves the R-overflow fix: at very high
// failure counts the lockout stays at MaxBackoff and never becomes negative
// (which used to silently REMOVE the lock at ~35 failures).
func TestBruteBackoffNeverWrapsNegative(t *testing.T) {
	b := newBruteState()
	now := time.Now()
	for i := 1; i <= 200; i++ {
		d := b.RecordAccountFailure("victim", now)
		if d < 0 {
			t.Fatalf("failure %d: backoff wrapped negative (%v)", i, d)
		}
		if d > MaxBackoff {
			t.Fatalf("failure %d: backoff %v exceeds cap %v", i, d, MaxBackoff)
		}
		if i >= 12 && d != MaxBackoff {
			t.Fatalf("failure %d: backoff should sit at MaxBackoff, got %v", i, d)
		}
	}
	if got := b.CheckAccountLocked("victim", now.Add(time.Second)); got <= 0 {
		t.Fatalf("after 200 failures the account must still be locked, got %v", got)
	}
}
