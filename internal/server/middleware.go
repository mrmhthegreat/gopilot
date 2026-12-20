package server

// middleware.go: Gin middleware for security headers, request logging,
// CSRF, the vault-sealed gate, JWT auth, and role enforcement.
//
// Fixes applied (see audit report):
//   - CSRF-1: per-session CSRF token derived via HMAC(serverSecret, jwtID).
//     No longer a single global secret shared across sessions.
//   - CSRF-2: explicit SameSite=Strict on the CSRF cookie.
//   - CSRF-3: webhook route exempted from CSRF (HMAC-verified separately).
//   - CSRF-4: /api/auth/login allowed when vault sealed.
//   - H-09: SetTrustedProxies(nil) so ClientIP() ignores X-Forwarded-For
//     unless the operator configures a real proxy list.
//   - LOG-2: requireRole uses a type switch instead of a panic-y assertion.

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/mrmhthegreat/gopilot/internal/vault"
)

// webhookCSRFExempt matches /api/servers/:id/projects/:projectId/webhook
// (CSRF-3 fix).
var webhookCSRFExempt = regexp.MustCompile(`^/api/servers/[^/]+/projects/[^/]+/webhook$`)

// defaultAPIBodyLimit is the global request body cap for the web/API
// surface. JSON payloads in GoPilot are small (a few KB); 1 MiB is generous.
// DoS-BODY fix: previously only the webhook (10 MB) and upload (100 MB)
// endpoints had limits — an oversized /api/auth/login body would be buffered
// by Gin unbounded, a cheap memory-exhaustion DoS. Routes that legitimately
// take bigger bodies (zip upload, GitHub webhook, agent :8444) are exempt
// here because they enforce their own limits.
const defaultAPIBodyLimit = 1 << 20 // 1 MiB

// bodyLimitMiddleware caps the request body on every route that does not
// manage its own (larger) cap. Exceeding the cap returns 413.
func (s *Server) bodyLimitMiddleware() gin.HandlerFunc {
	// Routes with their own explicit limits (see handleProjectWebhook's
	// 10 MB MaxBytesReader and handleProjectUpload's 100 MB multipart cap).
	webhookRe := regexp.MustCompile(`^/api/servers/[^/]+/projects/[^/]+/webhook$`)
	uploadRe := regexp.MustCompile(`^/api/servers/[^/]+/projects/[^/]+/upload$`)
	return func(c *gin.Context) {
		p := c.Request.URL.Path
		if webhookRe.MatchString(p) || uploadRe.MatchString(p) {
			c.Next()
			return
		}
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, defaultAPIBodyLimit)
		c.Next()
	}
}

// securityHeadersMiddleware sets the strict CSP and other security headers.
// See docs/ARCHITECTURE.md
func (s *Server) securityHeadersMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		// Per-request nonce for scripts and styles.
		nonce := randomNonceHex(16)
		c.Set("csp_nonce", nonce)
		csp := fmt.Sprintf(
			"default-src 'self'; "+
				"script-src 'self' 'nonce-%s'; "+
				"style-src 'self' 'nonce-%s' 'unsafe-inline'; "+
				"img-src 'self' data:; "+
				"connect-src 'self'; "+
				"font-src 'self'; "+
				"object-src 'none'; "+
				"base-uri 'self'; "+
				"frame-ancestors 'none'; "+
				"form-action 'self'", nonce, nonce,
		)
		c.Header("Content-Security-Policy", csp)
		// HSTS: max-age + includeSubDomains by default. preload is opt-in
		// via the master_hsts_preload config flag (M-05 fix).
		hsts := "max-age=63072000; includeSubDomains"
		if s.hstsPreload {
			hsts += "; preload"
		}
		c.Header("Strict-Transport-Security", hsts)
		c.Header("X-Frame-Options", "DENY")
		c.Header("X-Content-Type-Options", "nosniff")
		c.Header("Referrer-Policy", "strict-origin-when-cross-origin")
		c.Header("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
		c.Header("Cross-Origin-Opener-Policy", "same-origin")
		c.Header("Cross-Origin-Resource-Policy", "same-origin")
		// Strip Server header (L-06 fix).
		c.Header("Server", "")
		c.Next()
	}
}

// requestLoggerMiddleware logs each request with the masking slog handler.
func (s *Server) requestLoggerMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		c.Next()
		s.log.Info("http",
			"method", c.Request.Method,
			"path", c.Request.URL.Path,
			"status", c.Writer.Status(),
			"duration_ms", time.Since(start).Milliseconds(),
			"ip", c.ClientIP(),
		)
	}
}

// recoveryMiddleware recovers from panics and returns 500.
func (s *Server) recoveryMiddleware() gin.HandlerFunc {
	return gin.CustomRecoveryWithWriter(nil, func(c *gin.Context, recovered any) {
		s.log.Error("panic", "recovered", recovered, "path", c.Request.URL.Path)
		c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": gin.H{
			"code": "internal_error", "message": "internal server error",
		}})
	})
}

// csrfMiddleware issues a per-session CSRF token in a cookie and validates
// it on state-changing requests. The token is derived from the session JWT
// ID via HMAC(serverSecret, jwtID) (CSRF-1 fix).
//
// State-changing requests must send the token via the X-CSRF-Token header
// or the _csrf form field. The following routes are exempt:
//   - /api/auth/register, /api/auth/login, /api/auth/2fa/verify,
//     /api/auth/refresh, /api/admin/vault/unseal (bootstrap/auth entry points)
//   - /api/servers/:id/projects/:projectId/webhook (HMAC-verified separately,
//     CSRF-3 fix)
func (s *Server) csrfMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		// Bearer requests (API tokens and the CLI's session token) are
		// HEADER-authenticated: the credential is not ambient — a
		// browser never auto-attaches an Authorization header, so a
		// cross-site attacker page cannot cause the request. CSRF does
		// not apply; skip the check so non-browser clients can make
		// state-changing calls with a token. If a session cookie is
		// ALSO present it wins (extractToken prefers the cookie), so
		// the normal CSRF flow still applies.
		if _, cookieErr := c.Cookie("gopilot_session"); cookieErr != nil {
			if authz := c.GetHeader("Authorization"); strings.HasPrefix(authz, "Bearer ") {
				c.Next()
				return
			}
		}
		token := s.csrfTokenForRequest(c)
		// CSRF-2 fix: explicit SameSite=Strict + Secure (when TLS).
		secure := c.Request.TLS != nil
		c.SetSameSite(http.SameSiteStrictMode)
		c.SetCookie("gopilot_csrf", token, 7*24*3600, "/", "", secure, true)
		c.Header("X-CSRF-Token", token)

		// Only check on state-changing methods.
		if c.Request.Method == http.MethodPost || c.Request.Method == http.MethodPut ||
			c.Request.Method == http.MethodPatch || c.Request.Method == http.MethodDelete {
			// Allow these bootstrap/auth entry points to proceed without a CSRF
			// token. Webhook routes are exempted via regex (CSRF-3 fix).
			if !isCSRFExempt(c.Request.URL.Path) {
				sent := c.GetHeader("X-CSRF-Token")
				if sent == "" {
					sent = c.PostForm("_csrf")
				}
				if subtle.ConstantTimeCompare([]byte(sent), []byte(token)) != 1 {
					c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": gin.H{
						"code": "csrf_invalid", "message": "missing or invalid CSRF token",
					}})
					return
				}
			}
		}
		c.Next()
	}
}

// isCSRFExempt returns true for paths that don't require CSRF validation.
func isCSRFExempt(path string) bool {
	switch path {
	case "/api/auth/register", "/api/auth/login", "/api/auth/2fa/verify",
		"/api/auth/refresh", "/api/admin/vault/unseal":
		return true
	}
	return webhookCSRFExempt.MatchString(path)
}

// vaultSealedGateMiddleware returns 503 for all non-allowlisted routes when
// the vault is sealed. See docs/ARCHITECTURE.md
//
// CSRF-4 fix: /api/auth/login is now allowed when sealed so the user doesn't
// see a confusing 503 after filling in the login form.
func (s *Server) vaultSealedGateMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if s.vault.State() == vault.Unsealed {
			c.Next()
			return
		}
		// When sealed, only these are allowed.
		allowed := map[string]bool{
			"/healthz":                true,
			"/readyz":                 true,
			"/api/admin/vault/state":  true,
			"/api/admin/vault/unseal": true,
			"/":                       true,
			"/api/auth/login":         true, // CSRF-4 fix
		}
		if allowed[c.Request.URL.Path] {
			c.Next()
			return
		}
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": gin.H{
			"code": "vault_sealed", "message": "vault is sealed; unseal to continue",
		}})
	}
}

// requireAuth is a per-route middleware that requires a valid JWT or a
// valid gp_tok_ API token (see token_handlers.go).
//
// API tokens authenticate AS the owning user but carry their own
// authorization data: the context is tagged auth_kind="api_token" with the
// token's scopes map and read_only flag, which requireScope enforces.
// JWT sessions are tagged auth_kind="jwt" and governed by role checks only.
func (s *Server) requireAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		token := s.extractToken(c)
		if token == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": gin.H{
				"code": "unauthorized", "message": "authentication required",
			}})
			return
		}
		// gp_tok_ API tokens resolve through the api_tokens table;
		// everything else must be a JWT.
		if strings.HasPrefix(token, apiTokenPrefix) {
			if !s.authenticateAPIToken(c, token) {
				return // already aborted with 401
			}
			extendWriteDeadline(c)
			c.Next()
			return
		}
		claims, err := s.jwt.VerifyAccessToken(token)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": gin.H{
				"code": "unauthorized", "message": "invalid or expired token",
			}})
			return
		}
		c.Set("user_id", claims.UserID)
		c.Set("username", claims.Username)
		c.Set("role", claims.Role)
		c.Set("jwt_id", claims.ID)
		c.Set("auth_kind", authKindJWT)
		extendWriteDeadline(c)
		c.Next()
	}
}

// extendWriteDeadline lets an authenticated state-changing request run longer
// than the server's 30 s write timeout: backups, package installs and
// certificate requests wait for an Agent and can take minutes.
func extendWriteDeadline(c *gin.Context) {
	if c.Request.Method == http.MethodGet || c.Request.Method == http.MethodHead {
		return
	}
	_ = http.NewResponseController(c.Writer).SetWriteDeadline(time.Now().Add(65 * time.Minute))
}

// requireRole requires the authenticated user to have one of the given
// GLOBAL roles. LOG-2 fix: uses a type switch instead of a panic-y assertion.
// For per-server routes prefer requireServerRole (acl.go), which considers
// the per-server ACL role too.
func (s *Server) requireRole(roles ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		val, exists := c.Get("role")
		if !exists {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": gin.H{
				"code": "forbidden", "message": "no role",
			}})
			return
		}
		userRole, ok := val.(string)
		if !ok {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": gin.H{
				"code": "forbidden", "message": "invalid role type",
			}})
			return
		}
		for _, r := range roles {
			if userRole == r {
				c.Next()
				return
			}
		}
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": gin.H{
			"code": "forbidden", "message": "insufficient role",
		}})
	}
}

// requireScope enforces API-token scopes. JWT-authenticated requests pass
// straight through (the user's role governs); API-token requests must hold
// the given scope (or "*"), and non-GET methods additionally require the
// token to not be read_only.
func (s *Server) requireScope(scope string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.GetString("auth_kind") != authKindAPIToken {
			c.Next() // JWT session: role checks govern
			return
		}
		scopes, _ := c.Get("scopes")
		scopeSet, _ := scopes.(map[string]bool)
		if scopeSet == nil {
			scopeSet = map[string]bool{}
		}
		if !scopeSet[scopeAll] && !scopeSet[scope] {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": gin.H{
				"code": "insufficient_scope", "need": scope,
				"message": "this API token does not include the required scope",
			}})
			return
		}
		if c.Request.Method != http.MethodGet && c.GetBool("read_only") {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": gin.H{
				"code": "insufficient_scope", "need": scope, "reason": "read_only_token",
				"message": "this API token is read-only",
			}})
			return
		}
		c.Next()
	}
}

// requireReadWriteScope requires <area>:read for reads and <area>:write for
// everything else.
func (s *Server) requireReadWriteScope(area string) gin.HandlerFunc {
	read, write := s.requireScope(area+":read"), s.requireScope(area+":write")
	return func(c *gin.Context) {
		if c.Request.Method == http.MethodGet {
			read(c)
		} else {
			write(c)
		}
	}
}

// rejectAPITokens forbids gp_tok_ API-token access on surfaces that must only
// be reached with an interactive session/JWT (terminal, admin, settings,
// token/user management) and on the public /api/auth/* entry points. 403 for
// API tokens; JWT requests pass through.
//
// The check tests BOTH the requireAuth-set context (api_token) and the raw
// Authorization header, so the middleware also works on routes where
// requireAuth never runs (public endpoints should not be poked with machine
// tokens either).
func (s *Server) rejectAPITokens() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.GetString("auth_kind") == authKindAPIToken ||
			strings.HasPrefix(c.GetHeader("Authorization"), "Bearer "+apiTokenPrefix) {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": gin.H{
				"code":    "api_token_forbidden",
				"message": "API tokens cannot access this endpoint; use a session (JWT)",
			}})
			return
		}
		c.Next()
	}
}

// require2FAMiddleware enforces the admin "require_2fa" policy: when the
// setting is "1", any authenticated session WITHOUT 2FA enabled is locked to
// the enrollment flow (Settings -> Security) until they enroll. The check
// runs on every request but the setting is cached for 60s so the DB is not
// queried per keystroke (TWOFA-REQ, v0.1.1).
func (s *Server) require2FAMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !s.twoFARequired() {
			c.Next()
			return
		}
		p := c.Request.URL.Path
		if is2FAPolicyExempt(p) {
			c.Next()
			return
		}
		token := s.extractToken(c)
		if token == "" || strings.HasPrefix(token, apiTokenPrefix) {
			// Unauthenticated (handled by requireAuth later) or an API
			// token: API tokens are already rejected on 2FA surfaces, and
			// API clients cannot enroll.
			c.Next()
			return
		}
		if s.jwt == nil || s.auth == nil {
			c.Next() // no auth service wired (tests); role checks still apply
			return
		}
		claims, err := s.jwt.VerifyAccessToken(token)
		if err != nil {
			c.Next() // let requireAuth produce the proper 401
			return
		}
		user, err := s.auth.GetUserByID(claims.UserID)
		if err != nil || user == nil {
			c.Next()
			return
		}
		if user.TOTPEnabled {
			c.Next()
			return
		}
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": gin.H{
			"code":    "twofa_required",
			"message": "2FA is required by policy. Enable it in Settings -> Security to continue.",
		}})
	}
}

// is2FAPolicyExempt lists the surfaces a not-yet-enrolled user must still
// reach: the enrollment flow itself, the session/user endpoints, the
// security settings page, the admin settings (so an admin can disable the
// policy if enrollment is impossible), and static assets.
func is2FAPolicyExempt(p string) bool {
	switch p {
	case "/api/auth/me", "/api/auth/logout", "/api/auth/2fa/setup",
		"/api/auth/2fa/confirm", "/api/auth/2fa/disable",
		"/api/auth/2fa/recovery-codes", "/api/auth/password",
		"/api/admin/settings", "/settings/security", "/admin/settings",
		"/healthz", "/readyz":
		return true
	}
	return strings.HasPrefix(p, "/static/")
}

// twoFARequired reads (and 60s-caches) the require_2fa admin setting.
// Fail-open ONLY in the absence of a DB (unit-test servers without SetDB):
// the policy cannot be evaluated, and the rest of the middleware chain
// (auth, roles, CSRF) still applies.
func (s *Server) twoFARequired() bool {
	if s.db == nil {
		return false
	}
	s.mu.RLock()
	cached := s.twoFACache
	s.mu.RUnlock()
	if time.Since(cached.at) < time.Minute {
		return cached.val
	}
	var v string
	_ = s.db.QueryRow(`SELECT value FROM settings WHERE key = 'require_2fa'`).Scan(&v)
	val := v == "1"
	s.mu.Lock()
	s.twoFACache = twoFACacheEntry{val: val, at: time.Now()}
	s.mu.Unlock()
	return val
}

// extractToken pulls the JWT from the cookie (browser) or Authorization
// header (CLI/API tokens).
func (s *Server) extractToken(c *gin.Context) string {
	if cookie, err := c.Cookie("gopilot_session"); err == nil && cookie != "" {
		return cookie
	}
	authz := c.GetHeader("Authorization")
	if strings.HasPrefix(authz, "Bearer ") {
		return strings.TrimPrefix(authz, "Bearer ")
	}
	return ""
}

// csrfTokenForRequest returns the CSRF token for the current request.
// If the user is authenticated (has a jwt_id in the context), the token is
// derived via HMAC(serverSecret, jwtID) so it is per-session (CSRF-1 fix).
// Otherwise (login page, register), a fresh random token is issued and
// rotated after login.
func (s *Server) csrfTokenForRequest(c *gin.Context) string {
	// If the request already has an authenticated session, derive from jwt_id.
	if jwtID, exists := c.Get("jwt_id"); exists {
		if idStr, ok := jwtID.(string); ok && idStr != "" {
			return s.deriveSessionCSRF(idStr)
		}
	}
	// Fall back to a per-request random token (pre-login). After login, the
	// session cookie changes and the CSRF token rotates with it.
	return randomNonceHex(32)
}

// deriveSessionCSRF returns HMAC-SHA256(serverSecret, jwtID) hex-encoded.
func (s *Server) deriveSessionCSRF(jwtID string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	mac := hmac.New(sha256.New, s.csrfSecret)
	mac.Write([]byte(jwtID))
	return hex.EncodeToString(mac.Sum(nil))
}

// SetHSTSPreload enables HSTS preload (M-05 fix).
func (s *Server) SetHSTSPreload(enable bool) {
	s.hstsPreload = enable
}
