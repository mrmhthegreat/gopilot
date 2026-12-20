package server

// settings_handlers.go: 2FA setup/disable, password change (G8, G10) and
// global admin settings (G128) handlers.
//
// Auth/account endpoints (requireAuth):
//   POST /api/auth/2fa/setup             — generate TOTP secret + otpauth URL
//   POST /api/auth/2fa/disable           — verify password, disable TOTP
//   POST /api/auth/2fa/recovery-codes    — generate new recovery codes
//   POST /api/auth/password              — change password (current + new)
//   GET  /settings/security              — web UI page
//
// Admin settings endpoints (requireAuth + requireRole(admin)):
//   GET  /admin/settings                 — web UI page
//   PUT  /api/admin/settings             — save global settings
//   GET  /api/admin/settings             — load current settings

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/mhmhthegreat/gopilot/internal/auth"
	"github.com/mhmhthegreat/gopilot/internal/notify"
	"github.com/mhmhthegreat/gopilot/web"
)

// registerSettingsRoutes wires the per-user security/account routes and the
// admin-only global settings routes. /api/auth/* and /settings* are
// session-only surfaces: API tokens are rejected (rejectAPITokens) — a
// leaked token must not be able to disable 2FA or change the owner's
// password.
func (s *Server) registerSettingsRoutes(r *gin.Engine) {
	// --- Per-user (requireAuth, session/JWT only) ---
	authn := r.Group("/api/auth", s.requireAuth(), s.rejectAPITokens())
	authn.POST("/2fa/setup", s.handle2FASetup)
	authn.POST("/2fa/confirm", s.handle2FAConfirm)
	authn.POST("/2fa/disable", s.handle2FADisable)
	authn.POST("/2fa/recovery-codes", s.handle2FARecoveryCodes)
	authn.POST("/password", s.handlePasswordChange)

	// Settings pages.
	r.GET("/settings/security", s.requireAuth(), s.rejectAPITokens(), s.handleSecuritySettingsPage)

	// --- Admin-only (session/JWT only) ---
	admin := r.Group("/api/admin/settings", s.requireAuth(), s.requireRole(auth.RoleAdmin), s.rejectAPITokens())
	admin.GET("", s.handleAdminSettingsGet)
	admin.PUT("", s.handleAdminSettingsSave)
	r.GET("/admin/settings", s.requireAuth(), s.requireRole(auth.RoleAdmin), s.rejectAPITokens(), s.handleAdminSettingsPage)
}

// --- 2FA ---

// 2FA-confirm attempt tracking: after max2FAConfirmAttempts failed
// confirmations the enrollment is frozen for confirmLockoutMinutes, so an
// attacker who hijacked the session cannot brute-force the 6-digit code.
const (
	max2FAConfirmAttempts = 5
	confirmLockoutMinutes = 15
)

type twoFAConfirmState struct {
	fails     int
	lockedTil time.Time
}

// handle2FASetup starts 2FA enrollment: it generates a fresh TOTP secret,
// stores it PENDING (totp_enabled stays 0 — the user is not locked out if
// they never finish), and returns the secret + otpauth URL for the QR code.
// The flag is only flipped by handle2FAConfirm after the user proves the
// authenticator works by submitting a valid code.
//
// Lockout fix: the old implementation called EnableTOTP here immediately,
// so a user who hit "Enable" but never scanned the QR was locked out on
// next login.
func (s *Server) handle2FASetup(c *gin.Context) {
	uid := c.GetInt64("user_id")
	uname := c.GetString("username")
	if user, err := s.auth.GetUserByID(uid); err == nil && user != nil && user.TOTPEnabled {
		c.JSON(http.StatusConflict, gin.H{"error": gin.H{"code": "already_enabled", "message": "2FA is already enabled; disable it first to re-enroll"}})
		return
	}
	secret, url, err := auth.GenerateTOTPSecret(uname)
	if err != nil {
		s.log.Error("2fa setup: generate", "err", err, "user", uid)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal_error", "message": "2fa setup failed"}})
		return
	}
	if err := s.auth.SavePendingTOTP(uid, secret); err != nil {
		s.log.Error("2fa setup: store pending secret", "err", err, "user", uid)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal_error", "message": "2fa setup failed"}})
		return
	}
	s.auditEvent(c, "2fa enrollment started (pending until confirmed)", nil, "success")
	c.JSON(http.StatusOK, gin.H{
		"secret":      secret,
		"otpauth_url": url,
		"pending":     true,
	})
}

type confirm2FAReq struct {
	Code string `json:"code" binding:"required"`
}

// handle2FAConfirm completes 2FA enrollment: the user submits a 6-digit code
// from their authenticator; only after it verifies against the pending
// secret is TOTP enabled and the one-time recovery codes generated.
// Rate-limited per user (see max2FAConfirmAttempts).
func (s *Server) handle2FAConfirm(c *gin.Context) {
	uid := c.GetInt64("user_id")
	var req confirm2FAReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "code required"}})
		return
	}
	s.confirmMu.Lock()
	st := s.confirmStates[uid]
	if st != nil && time.Now().Before(st.lockedTil) {
		remaining := int(time.Until(st.lockedTil).Minutes()) + 1
		s.confirmMu.Unlock()
		c.JSON(http.StatusTooManyRequests, gin.H{"error": gin.H{"code": "rate_limited", "message": fmt.Sprintf("too many failed attempts; try again in ~%d minutes", remaining)}})
		return
	}
	if err := s.auth.ConfirmTOTP(uid, req.Code); err != nil {
		if st == nil {
			st = &twoFAConfirmState{}
			s.confirmStates[uid] = st
		}
		st.fails++
		if st.fails >= max2FAConfirmAttempts {
			st.lockedTil = time.Now().Add(confirmLockoutMinutes * time.Minute)
			st.fails = 0
		}
		s.confirmMu.Unlock()
		if errors.Is(err, auth.Err2FAInvalid) {
			s.auditEvent(c, "2fa confirmation failed (invalid code)", nil, "failure")
			c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_code", "message": "invalid code"}})
			return
		}
		s.log.Error("2fa confirm", "err", err, "user", uid)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal_error"}})
		return
	}
	delete(s.confirmStates, uid)
	s.confirmMu.Unlock()

	// Only NOW is 2FA actually on. Recovery codes are generated with their
	// error CHECKED (the old code did `codes, _ :=` and could report an
	// enrollment with no working recovery codes).
	codes, err := s.auth.GenerateRecoveryCodes(uid)
	if err != nil {
		s.log.Error("2fa confirm: recovery codes", "err", err, "user", uid)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal_error", "message": "2FA was enabled but recovery-code generation failed; regenerate them from the security page"}})
		return
	}
	s.auditEvent(c, "2fa enabled (confirmed with authenticator code)", nil, "success")
	c.JSON(http.StatusOK, gin.H{
		"totp_enabled":   true,
		"recovery_codes": codes,
	})
}

type disable2FAReq struct {
	Password string `json:"password" binding:"required"`
}

// handle2FADisable requires the current password, then disables TOTP.
func (s *Server) handle2FADisable(c *gin.Context) {
	uid := c.GetInt64("user_id")
	var req disable2FAReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "password required"}})
		return
	}
	// Verify the password via the service (uses the vault pepper).
	ok, err := s.auth.VerifyUserPassword(uid, req.Password)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": gin.H{"code": "unauthorized"}})
		return
	}
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": gin.H{"code": "invalid_credentials", "message": "incorrect password"}})
		return
	}
	if err := s.auth.DisableTOTP(uid); err != nil {
		s.log.Error("2fa disable", "err", err, "user", uid)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal_error"}})
		return
	}
	s.confirmMu.Lock()
	delete(s.confirmStates, uid)
	s.confirmMu.Unlock()
	s.auditEvent(c, "2fa disabled", nil, "success")
	c.JSON(http.StatusOK, gin.H{"ok": true, "totp_enabled": false})
}

// handle2FARecoveryCodes generates a fresh set of recovery codes (regenerate
// button on the security page). The previous set is overwritten.
func (s *Server) handle2FARecoveryCodes(c *gin.Context) {
	uid := c.GetInt64("user_id")
	codes, err := s.auth.GenerateRecoveryCodes(uid)
	if err != nil {
		s.log.Error("recovery codes", "err", err, "user", uid)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal_error"}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"recovery_codes": codes})
}

// --- Password change ---

type passwordChangeReq struct {
	CurrentPassword string `json:"current_password" binding:"required"`
	NewPassword     string `json:"new_password" binding:"required"`
}

// handlePasswordChange verifies the current password, sets the new one, and
// revokes all refresh tokens (other sessions are kicked out).
func (s *Server) handlePasswordChange(c *gin.Context) {
	uid := c.GetInt64("user_id")
	var req passwordChangeReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "current_password and new_password required"}})
		return
	}
	if err := s.auth.ChangePassword(uid, req.CurrentPassword, req.NewPassword); err != nil {
		if errors.Is(err, auth.ErrInvalidCredentials) {
			s.auditEvent(c, "password change FAILED (wrong current password)", nil, "failure")
			c.JSON(http.StatusUnauthorized, gin.H{"error": gin.H{"code": "invalid_credentials", "message": "current password incorrect"}})
			return
		}
		s.log.Error("password change", "err", err, "user", uid)
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "change_failed", "message": err.Error()}})
		return
	}
	s.auditEvent(c, "password changed (all sessions revoked)", nil, "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// --- Web UI: /settings/security ---

func (s *Server) handleSecuritySettingsPage(c *gin.Context) {
	// Load current 2FA status to seed the page.
	uid := c.GetInt64("user_id")
	user, _ := s.auth.GetUserByID(uid)
	totpEnabled := false
	if user != nil {
		totpEnabled = user.TOTPEnabled
	}
	data := web.PageData{
		Title:     "Security",
		Active:    "settings_security",
		Page:      "settings_security.html",
		Username:  c.GetString("username"),
		Role:      c.GetString("role"),
		CSRFToken: s.csrfTokenForRequest(c),
		Nonce:     c.GetString("csp_nonce"),
		Extra: map[string]any{
			"totp_enabled": totpEnabled,
		},
	}
	s.renderer.RenderPageWithLayout(c.Writer, data)
}

// --- Admin settings ---

// adminSettingsKeys is the canonical list of keys the admin settings form
// manages. Each key has a sensible default.
var adminSettingsKeys = map[string]string{
	"rate_limit_anon":         "100",
	"rate_limit_auth":         "600",
	"hsts_preload":            "0",
	"trusted_proxies":         "",
	"session_timeout_minutes": "15",
	"brand_name":              "GoPilot",
	"smtp_host":               "",
	"smtp_port":               "587",
	"smtp_user":               "",
	"smtp_from":               "",
	"smtp_tls":                "1",
	// require_2fa: when "1", every user WITHOUT 2FA is locked to the 2FA
	// enrollment flow until they enroll (TWOFA-REQ, v0.1.1).
	"require_2fa": "0",
	// ssl_acme_email: the Let's Encrypt account email used by 1-click
	// issuance and auto-renew (SSL-EMAIL fix, v0.1.1).
	"ssl_acme_email": "",
	// Alert channels (v0.1.1): Slack webhook, Telegram bot, alert email.
	"alert_slack_webhook":  "",
	"alert_telegram_token": "",
	"alert_telegram_chat":  "",
	"alert_email":          "",
}

// handleAdminSettingsGet returns the current admin settings as a JSON map.
func (s *Server) handleAdminSettingsGet(c *gin.Context) {
	out := map[string]string{}
	for k, def := range adminSettingsKeys {
		var v string
		err := s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, k).Scan(&v)
		if err != nil || v == "" {
			out[k] = def
		} else {
			out[k] = v
		}
	}
	// Don't leak SMTP password.
	out["smtp_password"] = ""
	if _, ok := out["smtp_host"]; ok && out["smtp_host"] != "" {
		var pw string
		_ = s.db.QueryRow(`SELECT value FROM settings WHERE key = 'smtp_password'`).Scan(&pw)
		if pw != "" {
			out["smtp_password"] = "********"
		}
	}
	c.JSON(http.StatusOK, out)
}

type adminSettingsReq struct {
	Settings map[string]string `json:"settings" binding:"required"`
}

// handleAdminSettingsSave persists the admin settings map. Each key is upserted
// into the settings table. SMTP password is treated specially: if the value
// is "********" we leave the existing password unchanged.
func (s *Server) handleAdminSettingsSave(c *gin.Context) {
	var req adminSettingsReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "settings map required"}})
		return
	}
	tx, err := s.db.Begin()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal_error"}})
		return
	}
	defer tx.Rollback()
	now := time.Now()
	for k, v := range req.Settings {
		// Allowlist: only known keys.
		if _, ok := adminSettingsKeys[k]; !ok && k != "smtp_password" {
			continue
		}
		if k == "smtp_password" && v == "********" {
			continue // preserve existing
		}
		if _, err := tx.Exec(
			`INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
                         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
			k, v, now,
		); err != nil {
			s.log.Error("admin settings save", "key", k, "err", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "save_failed", "message": "failed to save " + k}})
			return
		}
	}
	if err := tx.Commit(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal_error"}})
		return
	}
	// If SMTP host changed, push the new config into the notify Service so
	// subsequent deploys use it.
	if s.notify != nil {
		_ = s.notify.SaveConfig(s.notify.LoadConfig())
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// handleAdminSettingsPage renders the admin settings form.
func (s *Server) handleAdminSettingsPage(c *gin.Context) {
	data := web.PageData{
		Title:     "Admin Settings",
		Active:    "admin_settings",
		Page:      "admin_settings.html",
		Username:  c.GetString("username"),
		Role:      c.GetString("role"),
		CSRFToken: s.csrfTokenForRequest(c),
		Nonce:     c.GetString("csp_nonce"),
	}
	s.renderer.RenderPageWithLayout(c.Writer, data)
}

// _ keep imports alive
var _ = notify.EmailConfig{}
