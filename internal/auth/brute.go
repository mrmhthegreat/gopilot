package auth

// brute.go: brute-force protection with a CAPPED exponential backoff.
//
// Design (see docs/THREAT_MODEL.md section 6.4):
//   - Per-account: exponential backoff starting at 1s, doubling, CAPPED at
//     MaxBackoff (15 min). Resets on successful login. The cap means an
//     attacker cannot drive the delay to hours/days and lock the real admin
//     out.
//   - Per-IP: after MaxIPFailures (5) failures from an IP within the window,
//     the IP is blocked for IPBlockDuration (30 min). The block is on the
//     IP, so the real admin (different IP) is unaffected.
//
// We track both in-memory (fast) and could persist to the DB for
// cross-restart tracking (future). In-memory is sufficient for the initial implementation.

import (
	"fmt"
	"sync"
	"time"
)

const (
	// MaxBackoff is the maximum per-account lockout (R-backoff fix).
	MaxBackoff = 15 * time.Minute
	// IPBlockDuration is how long an IP is blocked after MaxIPFailures.
	IPBlockDuration = 30 * time.Minute
	// MaxIPFailures is the failure count from an IP that triggers a block.
	MaxIPFailures = 5
	// backoffWindowReset is how long after the last failure before the
	// per-account counter resets naturally (if no successful login).
	backoffWindowReset = 30 * time.Minute
)

// bruteState holds per-account and per-IP failure counters.
type bruteState struct {
	mu       sync.Mutex
	accounts map[string]*accountState // keyed by username (lowercased)
	ips      map[string]*ipState      // keyed by IP
}

type accountState struct {
	failures    int
	lastFail    time.Time
	lockedUntil time.Time
}

type ipState struct {
	failures     int
	lastFail     time.Time
	blockedUntil time.Time
}

func newBruteState() *bruteState {
	return &bruteState{
		accounts: map[string]*accountState{},
		ips:      map[string]*ipState{},
	}
}

// CheckAccountLocked returns the remaining lockout duration, or 0 if not
// locked. The lockout is capped at MaxBackoff.
func (b *bruteState) CheckAccountLocked(username string, now time.Time) time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	a := b.accounts[username]
	if a == nil {
		return 0
	}
	if now.Before(a.lockedUntil) {
		return a.lockedUntil.Sub(now)
	}
	return 0
}

// CheckIPBlocked returns the remaining block duration, or 0 if not blocked.
func (b *bruteState) CheckIPBlocked(ip string, now time.Time) time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	i := b.ips[ip]
	if i == nil {
		return 0
	}
	if now.Before(i.blockedUntil) {
		return i.blockedUntil.Sub(now)
	}
	return 0
}

// RecordAccountFailure increments the per-account counter and sets the
// locked-until time to the capped exponential backoff. Returns the lockout
// duration (how long the account is locked from now).
func (b *bruteState) RecordAccountFailure(username string, now time.Time) time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	a := b.accounts[username]
	if a == nil {
		a = &accountState{}
		b.accounts[username] = a
	}
	// Reset if the window has passed since the last failure.
	if now.Sub(a.lastFail) > backoffWindowReset {
		a.failures = 0
	}
	a.failures++
	a.lastFail = now
	// Exponential backoff: 2^(failures-1) seconds, capped.
	// R-overflow fix: cap the SHIFT first. time.Duration is int64
	// nanoseconds; 1<<(failures-1) * time.Second overflows to a NEGATIVE
	// value at failures >= 35 (2^34 ns * 1e9 > MaxInt64), which makes the
	// `backoff > MaxBackoff` guard pass and the lock silently disappear.
	// maxBackoffShift = 10 keeps 2^10s = 1024s, which the MaxBackoff cap
	// below clamps to 900s (15 min). Failures beyond that stay locked at
	// MaxBackoff — the lock can only get stronger, never vanish.
	const maxBackoffShift = 10
	shift := a.failures - 1
	if shift > maxBackoffShift {
		shift = maxBackoffShift
	}
	backoff := time.Duration(1) << uint(shift) * time.Second
	if backoff > MaxBackoff {
		backoff = MaxBackoff
	}
	a.lockedUntil = now.Add(backoff)
	return backoff
}

// RecordIPFailure increments the per-IP counter and blocks the IP if the
// threshold is reached. Returns the block duration (0 if not blocked yet).
func (b *bruteState) RecordIPFailure(ip string, now time.Time) time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	i := b.ips[ip]
	if i == nil {
		i = &ipState{}
		b.ips[ip] = i
	}
	i.failures++
	i.lastFail = now
	if i.failures >= MaxIPFailures {
		i.blockedUntil = now.Add(IPBlockDuration)
		return IPBlockDuration
	}
	return 0
}

// ResetAccount clears the per-account counter on successful login.
func (b *bruteState) ResetAccount(username string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.accounts, username)
}

// Prune removes expired entries (CONC-8 fix: prevent unbounded map growth).
// Safe to call on every failure.
func (b *bruteState) Prune(now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for k, a := range b.accounts {
		if now.Sub(a.lastFail) > backoffWindowReset && !now.Before(a.lockedUntil) {
			delete(b.accounts, k)
		}
	}
	for k, i := range b.ips {
		if now.Sub(i.lastFail) > backoffWindowReset && !now.Before(i.blockedUntil) {
			delete(b.ips, k)
		}
	}
}

// String for logging.
func (b *bruteState) String() string {
	return fmt.Sprintf("brute{accounts:%d, ips:%d}", len(b.accounts), len(b.ips))
}
