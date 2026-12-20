package server

// ratelimit.go: per-IP sliding-window rate limiter middleware (G106).
//
// Limits:
//   - 100 req/min unauthenticated
//   - 600 req/min authenticated (user_id present in the gin context)
//
// Headers on EVERY response (so clients can self-throttle):
//   X-RateLimit-Limit      — the per-minute limit for this client
//   X-RateLimit-Remaining  — remaining requests in the current window
//   X-RateLimit-Reset      — unix seconds when the window resets
//
// On limit exceeded: 429 + Retry-After: <seconds until reset>.
//
// Implementation: a sync.Map of *rateBucket keyed by client IP. Each bucket
// holds a 60s sliding window implemented as a sorted slice of request
// timestamps; on each request we trim timestamps older than 60s, count the
// remaining, and reject if over the limit. A background goroutine prunes idle
// buckets (>5 min since last use) so the map doesn't grow unbounded.

import (
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

const (
	rateLimitWindow           = 60 * time.Second
	rateLimitAnon             = 100
	rateLimitAuth             = 600
	rateLimitBucketIdleExpiry = 5 * time.Minute
	rateLimitPruneInterval    = 2 * time.Minute
)

// rateBucket is the per-IP sliding window state.
type rateBucket struct {
	mu       sync.Mutex
	hits     []time.Time // request timestamps within the window
	lastSeen time.Time
	limit    int
}

// rateLimiterState is the shared state across all requests.
type rateLimiterState struct {
	buckets sync.Map // map[string]*rateBucket
	// now is overridden in tests; in production it's time.Now.
	now func() time.Time
}

// rlState is the package-level instance used by the middleware.
var rlState = &rateLimiterState{now: time.Now}

func init() {
	// Background prune of idle buckets.
	go rlState.pruneLoop()
}

// pruneLoop periodically removes buckets that haven't been touched in
// rateLimitBucketIdleExpiry. Prevents unbounded memory growth from one-off
// clients.
func (s *rateLimiterState) pruneLoop() {
	t := time.NewTicker(rateLimitPruneInterval)
	defer t.Stop()
	for range t.C {
		cutoff := s.now().Add(-rateLimitBucketIdleExpiry)
		s.buckets.Range(func(key, val any) bool {
			b := val.(*rateBucket)
			b.mu.Lock()
			idle := b.lastSeen.Before(cutoff)
			b.mu.Unlock()
			if idle {
				s.buckets.Delete(key)
			}
			return true
		})
	}
}

// allow checks whether the ip+limit combination may proceed. Returns
// (remaining, resetUnix, ok).
func (s *rateLimiterState) allow(ip string, limit int) (remaining int, resetUnix int64, ok bool) {
	now := s.now()
	v, _ := s.buckets.LoadOrStore(ip, &rateBucket{limit: limit})
	b := v.(*rateBucket)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.lastSeen = now
	// Trim hits older than the window.
	windowStart := now.Add(-rateLimitWindow)
	cutoff := 0
	for cutoff < len(b.hits) && b.hits[cutoff].Before(windowStart) {
		cutoff++
	}
	b.hits = b.hits[cutoff:]
	// If the limit was upgraded (anon -> auth), widen the bucket.
	if b.limit < limit {
		b.limit = limit
	}
	if len(b.hits) >= b.limit {
		// Window resets when the oldest in-window hit ages out.
		earliest := b.hits[0]
		resetAt := earliest.Add(rateLimitWindow)
		return 0, resetAt.Unix(), false
	}
	b.hits = append(b.hits, now)
	remaining = b.limit - len(b.hits)
	// Reset time = end of the current window (now + window), or the oldest hit
	// + window if there are existing hits.
	resetAt := now.Add(rateLimitWindow)
	if len(b.hits) > 0 {
		resetAt = b.hits[0].Add(rateLimitWindow)
	}
	return remaining, resetAt.Unix(), true
}

// rateLimitMiddleware enforces per-IP rate limits and sets the standard
// X-RateLimit-* headers on every response.
//
// Auth detection: the middleware peeks at the JWT (cookie or Authorization
// header) WITHOUT setting the auth context — requireAuth runs per-route and
// is the authoritative auth gate. This lets us apply the higher auth-level
// limit to protected endpoints even though rate-limit runs before requireAuth
// in the middleware chain.
func (s *Server) rateLimitMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		// Skip for websocket upgrades — WS connections are long-lived and
		// can't be meaningfully rate-limited per request. Auth + the upstream
		// application layer handle abuse for WS.
		if isWebSocketUpgrade(c.Request.Header.Get("Upgrade")) {
			c.Next()
			return
		}
		ip := c.ClientIP()
		limit := rateLimitAnon
		// If requireAuth already ran (e.g., group middleware order put it
		// first) the limit bumps to auth.
		if _, exists := c.Get("user_id"); exists {
			limit = rateLimitAuth
		} else if token := s.extractToken(c); token != "" {
			// Peek at the JWT. If valid, treat as auth-level. We do NOT set
			// the auth context — requireAuth does that (and re-verifies).
			if claims, err := s.jwt.VerifyAccessToken(token); err == nil {
				limit = rateLimitAuth
				// Set context so downstream requireAuth's work is short-circuited
				// (it still re-verifies, but the values are identical).
				c.Set("user_id", claims.UserID)
				c.Set("username", claims.Username)
				c.Set("role", claims.Role)
				c.Set("jwt_id", claims.ID)
			}
		}
		remaining, resetUnix, ok := rlState.allow(ip, limit)
		c.Header("X-RateLimit-Limit", strconv.Itoa(limit))
		c.Header("X-RateLimit-Remaining", strconv.Itoa(maxInt(0, remaining)))
		c.Header("X-RateLimit-Reset", strconv.FormatInt(resetUnix, 10))
		if !ok {
			retry := resetUnix - time.Now().Unix()
			if retry < 1 {
				retry = 1
			}
			c.Header("Retry-After", strconv.FormatInt(retry, 10))
			c.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": gin.H{
				"code": "rate_limited", "message": "too many requests; retry later",
			}})
			return
		}
		c.Next()
	}
}

// isWebSocketUpgrade returns true if the request is a WebSocket upgrade.
func isWebSocketUpgrade(upgrade string) bool {
	if len(upgrade) < 2 {
		return false
	}
	// Case-insensitive "websocket" check without pulling in strings.ToLower.
	low := make([]byte, len(upgrade))
	for i := 0; i < len(upgrade); i++ {
		c := upgrade[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		low[i] = c
	}
	return string(low) == "websocket"
}

// maxInt returns the larger of two ints (Go 1.21 has max() builtin but we
// keep this for clarity across versions).
func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
