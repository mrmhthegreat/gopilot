package auth

// challenge_tracker.go: per-challenge-token 2FA attempt counter.
//
// ERR-8 fix: the /api/auth/2fa/verify endpoint had no rate limit. A 6-digit
// TOTP code (1M values) is brute-forceable within the 10-minute challenge
// token window. This tracker limits each challenge token to max2FAAttempts
// (5) failed verifications, after which the token is revoked and the user
// must re-login.

import (
	"sync"
	"time"
)

// challengeAttemptTracker tracks failed 2FA attempts per challenge token.
// Entries expire after 15 minutes (the challenge token TTL is 10 min, so
// this is generous).
type challengeAttemptTracker struct {
	mu       sync.Mutex
	attempts map[string]int // keyed by challenge token (its jti or hash)
	lastSeen map[string]time.Time
}

func newChallengeAttemptTracker() *challengeAttemptTracker {
	t := &challengeAttemptTracker{
		attempts: map[string]int{},
		lastSeen: map[string]time.Time{},
	}
	go t.gcLoop()
	return t
}

// RecordFailure increments the counter for a challenge token and returns
// the new count. Returns -1 if the challenge has exceeded the limit.
func (t *challengeAttemptTracker) RecordFailure(challengeToken string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.attempts[challengeToken]++
	t.lastSeen[challengeToken] = time.Now()
	if t.attempts[challengeToken] >= max2FAAttempts {
		return -1
	}
	return t.attempts[challengeToken]
}

// Exceeded returns true if the challenge token has exceeded the attempt limit.
func (t *challengeAttemptTracker) Exceeded(challengeToken string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.attempts[challengeToken] >= max2FAAttempts
}

// Clear removes the counter for a successful verification.
func (t *challengeAttemptTracker) Clear(challengeToken string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.attempts, challengeToken)
	delete(t.lastSeen, challengeToken)
}

// gcLoop prunes entries older than 15 minutes.
func (t *challengeAttemptTracker) gcLoop() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		t.mu.Lock()
		now := time.Now()
		for k, last := range t.lastSeen {
			if now.Sub(last) > 15*time.Minute {
				delete(t.attempts, k)
				delete(t.lastSeen, k)
			}
		}
		t.mu.Unlock()
	}
}
