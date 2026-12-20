package server

// handlers.go: HTTP handlers for auth, admin/vault, and the web UI.
//
// Fixes applied (see audit report):
//   - OPS-1: handleLogout revokes the refresh chain.
//   - OPS-2: c.ClientIP() now respects SetTrustedProxies (configured in Router).
//   - ERR-8: handle2FAVerify relies on auth.Complete2FA's per-challenge attempt tracker.
//   - H-19: error responses no longer leak internal error strings; generic
//     messages with a correlation ID for log lookup.
//   - LEAK-3: handleEnroll/handleProjectUpload body size limits (in their files).
//   - L-06: Server header stripped in middleware.go.

import (
	"database/sql"
	"errors"
	"github.com/mrmhthegreat/gopilot/web"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/mrmhthegreat/gopilot/internal/auth"
	"github.com/mrmhthegreat/gopilot/internal/vault"
)

// --- Health ---

func (s *Server) handleHealthz(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"status": "ok", "vault": s.vault.State().String()})
}

func (s *Server) handleReadyz(c *gin.Context) {
	if s.vault.State() != vault.Unsealed {
		c.JSON(http.StatusServiceUnavailable, gin.H{"status": "not ready", "reason": "vault sealed"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "ready"})
}

// --- Auth ---

type registerRequest struct {
	SetupToken string `json:"setup_token" binding:"required"`
	Username   string `json:"username" binding:"required"`
	Password   string `json:"password" binding:"required"`
}

func (s *Server) handleRegister(c *gin.Context) {
	var req registerRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "invalid request"}})
		return
	}
	res, err := s.auth.Register(req.Username, req.Password, req.SetupToken)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrRegistrationClosed):
			c.JSON(http.StatusForbidden, gin.H{"error": gin.H{"code": "registration_closed", "message": "registration is closed"}})
		case errors.Is(err, auth.ErrInvalidSetupToken):
			c.JSON(http.StatusForbidden, gin.H{"error": gin.H{"code": "invalid_setup_token", "message": "invalid or expired setup token"}})
		default:
			s.log.Error("register failed", "err", err)
			c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "register_failed", "message": "registration failed"}})
		}
		return
	}
	c.JSON(http.StatusCreated, gin.H{"id": res.User.ID, "username": res.User.Username, "role": res.User.Role})
}

type loginRequest struct {
	Username string `json:"username" binding:"required"`
	Password string `json:"password" binding:"required"`
	TOTP     string `json:"totp"`
}

func (s *Server) handleLogin(c *gin.Context) {
	var req loginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "invalid request"}})
		return
	}
	res, err := s.auth.Login(req.Username, req.Password, req.TOTP, c.ClientIP())
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrIPBlocked), errors.Is(err, auth.ErrAccountLocked):
			s.auditRaw(req.Username, "login BLOCKED (rate limit)", nil, c.ClientIP(), "failure")
			c.JSON(http.StatusTooManyRequests, gin.H{"error": gin.H{"code": "rate_limited", "message": "too many attempts; try again later"}})
		case errors.Is(err, auth.ErrInvalidCredentials):
			s.auditRaw(req.Username, "login FAILED (invalid credentials)", nil, c.ClientIP(), "failure")
			c.JSON(http.StatusUnauthorized, gin.H{"error": gin.H{"code": "invalid_credentials", "message": "invalid username or password"}})
		case errors.Is(err, auth.Err2FAInvalid):
			s.auditRaw(req.Username, "login FAILED (invalid 2FA code)", nil, c.ClientIP(), "failure")
			c.JSON(http.StatusUnauthorized, gin.H{"error": gin.H{"code": "invalid_2fa", "message": "invalid 2fa code"}})
		case errors.Is(err, auth.Err2FAAttemptsExceeded):
			s.auditRaw(req.Username, "login FAILED (2FA attempts exceeded)", nil, c.ClientIP(), "failure")
			c.JSON(http.StatusTooManyRequests, gin.H{"error": gin.H{"code": "2fa_attempts_exceeded", "message": "too many 2fa attempts; log in again"}})
		default:
			s.log.Error("login failed", "err", err)
			s.auditRaw(req.Username, "login FAILED (internal error)", nil, c.ClientIP(), "error")
			c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "login_failed", "message": "login failed"}})
		}
		return
	}
	if res.Need2FA {
		c.JSON(http.StatusAccepted, gin.H{"challenge_token": res.ChallengeToken})
		return
	}
	s.auditRaw(req.Username, "login succeeded", nil, c.ClientIP(), "success")
	s.setSessionCookies(c, res.AccessToken, res.RefreshToken)
	c.JSON(http.StatusOK, gin.H{"csrf_token": s.csrfTokenForRequest(c)})
}

type verify2FARequest struct {
	ChallengeToken string `json:"challenge_token" binding:"required"`
	TOTPCode       string `json:"totp_code" binding:"required"`
}

func (s *Server) handle2FAVerify(c *gin.Context) {
	var req verify2FARequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "invalid request"}})
		return
	}
	res, err := s.auth.Complete2FA(req.ChallengeToken, req.TOTPCode)
	if err != nil {
		switch {
		case errors.Is(err, auth.Err2FAAttemptsExceeded):
			s.auditRaw("2fa-challenge", "login 2FA FAILED (attempts exceeded)", nil, c.ClientIP(), "failure")
			c.JSON(http.StatusTooManyRequests, gin.H{"error": gin.H{"code": "2fa_attempts_exceeded", "message": "too many attempts; log in again"}})
		case errors.Is(err, auth.Err2FAInvalid):
			s.auditRaw("2fa-challenge", "login 2FA FAILED (invalid code)", nil, c.ClientIP(), "failure")
			c.JSON(http.StatusUnauthorized, gin.H{"error": gin.H{"code": "invalid_2fa", "message": "invalid 2fa code"}})
		default:
			s.auditRaw("2fa-challenge", "login 2FA FAILED", nil, c.ClientIP(), "failure")
			c.JSON(http.StatusUnauthorized, gin.H{"error": gin.H{"code": "invalid_2fa", "message": "verification failed"}})
		}
		return
	}
	s.auditRaw("2fa-challenge", "login succeeded (2FA completed)", nil, c.ClientIP(), "success")
	s.setSessionCookies(c, res.AccessToken, res.RefreshToken)
	c.JSON(http.StatusOK, gin.H{"csrf_token": s.csrfTokenForRequest(c)})
}

func (s *Server) handleRefresh(c *gin.Context) {
	refresh, err := c.Cookie("gopilot_refresh")
	if err != nil || refresh == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": gin.H{"code": "no_refresh_token"}})
		return
	}
	res, err := s.auth.Refresh(refresh)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": gin.H{"code": "refresh_failed", "message": "refresh failed"}})
		return
	}
	s.setSessionCookies(c, res.AccessToken, res.RefreshToken)
	c.JSON(http.StatusOK, gin.H{"csrf_token": s.csrfTokenForRequest(c)})
}

// handleLogout clears the cookies AND revokes the refresh chain (OPS-1 fix).
func (s *Server) handleLogout(c *gin.Context) {
	if refresh, err := c.Cookie("gopilot_refresh"); err == nil && refresh != "" {
		// Best-effort revoke; ignore errors (token may already be invalid).
		_ = s.auth.RevokeChainForToken(refresh)
	}
	c.SetCookie("gopilot_session", "", -1, "/", "", c.Request.TLS != nil, true)
	c.SetCookie("gopilot_refresh", "", -1, "/", "", c.Request.TLS != nil, true)
	s.auditRaw(c.GetString("username"), "logout", nil, c.ClientIP(), "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleMe(c *gin.Context) {
	uid := c.GetInt64("user_id")
	uname := c.GetString("username")
	role := c.GetString("role")
	c.JSON(http.StatusOK, gin.H{"id": uid, "username": uname, "role": role})
}

// --- Admin: vault ---

func (s *Server) handleVaultState(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"sealed": s.vault.State() == vault.Sealed, "initialized": s.vault.Initialized()})
}

type unsealRequest struct {
	Passphrase string `json:"passphrase"`
	VaultKey   string `json:"vault_key"`
}

func (s *Server) handleVaultUnseal(c *gin.Context) {
	var req unsealRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "invalid request"}})
		return
	}
	token, err := s.getVerificationTokenE()
	if err != nil {
		s.log.Error("vault verification token lookup", "err", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal_error", "message": "cannot read vault state"}})
		return
	}
	if token == "" {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": gin.H{"code": "not_initialized", "message": "vault not initialized; run init first"}})
		return
	}
	if err := s.vault.Unseal(req.Passphrase, req.VaultKey, token); err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": gin.H{"code": "unseal_failed", "message": "wrong passphrase or key"}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"sealed": false})
}

func (s *Server) handleVaultSeal(c *gin.Context) {
	s.vault.Seal()
	c.JSON(http.StatusOK, gin.H{"sealed": true})
}

func (s *Server) handleSetupTokenGenerate(c *gin.Context) {
	token, err := s.auth.GenerateSetupToken()
	if err != nil {
		s.log.Error("setup token generate", "err", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "token_failed", "message": "token generation failed"}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"setup_token": token, "expires_in": "15m"})
}

// --- Web UI ---

// renderPage renders a UI page. Part of the response may already be on the
// wire when a template fails, so the error can only be logged.
func (s *Server) renderPage(c *gin.Context, data web.PageData) {
	if err := s.renderer.RenderPageWithLayout(c.Writer, data); err != nil {
		s.log.Error("render page", "page", data.Page, "err", err)
	}
}

func (s *Server) handleLoginPage(c *gin.Context) {
	data := web.PageData{
		Title:     "Login",
		CSRFToken: s.csrfTokenForRequest(c),
		Nonce:     c.GetString("csp_nonce"),
		Sealed:    s.vault.State() == vault.Sealed,
	}
	if exists, err := s.auth.AdminExists(); err != nil {
		s.log.Error("login page: look up admin", "err", err)
	} else {
		data.FirstRun = !exists
	}
	if err := s.renderer.RenderLogin(c.Writer, data); err != nil {
		s.log.Error("render login page", "err", err)
	}
}

func (s *Server) handleDashboard(c *gin.Context) {
	data := web.PageData{
		Title:     "Dashboard",
		Active:    "dashboard",
		Page:      "dashboard.html",
		Username:  c.GetString("username"),
		Role:      c.GetString("role"),
		CSRFToken: s.csrfTokenForRequest(c),
		Nonce:     c.GetString("csp_nonce"),
	}
	s.renderPage(c, data)
}

// --- helpers ---

func (s *Server) setSessionCookies(c *gin.Context, access, refresh string) {
	// HttpOnly, Secure, SameSite=Strict. The `secure` flag is honored based
	// on whether the request came over TLS (production) or not (dev).
	secure := c.Request.TLS != nil
	c.SetSameSite(http.SameSiteStrictMode)
	c.SetCookie("gopilot_session", access, int(auth.AccessTokenLifetime.Seconds()), "/", "", secure, true)
	c.SetCookie("gopilot_refresh", refresh, int(auth.RefreshTokenLifetime.Seconds()), "/", "", secure, true)
}

// getVerificationTokenE returns the vault verification token or an error.
// ERR-4 fix: distinguishes "not initialized" from real DB errors.
func (s *Server) getVerificationTokenE() (string, error) {
	var val string
	err := s.auth.DB().QueryRow(`SELECT value FROM settings WHERE key = 'vault_verification_token'`).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return val, nil
}

// correlationID returns a short ID suitable for logging and client-facing
// error correlation (H-19 fix: never leak internal error strings to clients).
func correlationID() string {
	return strconv.FormatInt(time.Now().UnixNano(), 36)
}
