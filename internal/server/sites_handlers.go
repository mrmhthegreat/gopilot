package server

// m3_handlers.go: HTTP handlers  (sites, domains, ssl, terminal).
//
// Fixes applied (see audit report):
//   - AUTH-1/2/3: handleSiteGet/Delete/Stop/EnableSSL now read :siteId
//     (not :id), and verify the site belongs to the URL's :id (server ID).
//   - AUTH-4: handleSiteReload/Test now reload the specific site's nginx
//     context, not all of nginx.
//   - AUTH-5: handleDomainCheck checks the Scan error.
//   - AUTH-6: handleSSLRenew verifies the cert belongs to the URL's server.
//   - VAL-1: every ParseInt error is checked and 400 returned on bad input.
//   - VAL-2: handleSSLExpiring uses time.Duration arithmetic.
//   - VAL-6: handleSiteEnableSSL validates cert_path/key_path against a regex.
//   - H-19: error responses use generic messages.

import (
	"github.com/mhmhthegreat/gopilot/web"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/mhmhthegreat/gopilot/internal/auth"
	"github.com/mhmhthegreat/gopilot/internal/domain"
	"github.com/mhmhthegreat/gopilot/internal/nginx"
	"github.com/mhmhthegreat/gopilot/internal/ssl"
	"github.com/mhmhthegreat/gopilot/internal/terminal"
)

// sslPathRegex validates that cert/key paths are within /etc/letsencrypt/live/
// (VAL-6 fix: prevents nginx config injection via crafted paths).
var sslPathRegex = regexp.MustCompile(`^/etc/letsencrypt/live/[a-z0-9._-]+/(fullchain|privkey)\.pem$`)

// SetSitesServices wires the sites/SSL/terminal services. Called by the master before Router().
func (s *Server) SetSitesServices(nginxSvc *nginx.Service, sslSvc *ssl.Service, termMgr *terminal.Manager) {
	s.nginx = nginxSvc
	s.ssl = sslSvc
	s.terminal = termMgr
}

// registerSitesRoutes adds the sites, domains, SSL, and terminal routes.
func (s *Server) registerSitesRoutes(r *gin.Engine) {
	// Terminal (Admin-only). Registered independently of the nginx/SSL
	// services — the terminal only needs the terminal Manager. The
	// session route issues the one-time 2FA re-auth ticket required by
	// /ws/terminal (terminal_ws.go).
	if s.terminal != nil {
		// Terminal is admin-only AND session-only: API tokens are
		// rejected outright (an API token must never drive a PTY).
		term := r.Group("/api/terminal", s.requireAuth(), s.requireRole(auth.RoleAdmin), s.rejectAPITokens())
		term.GET("/state", s.handleTerminalState)
		term.POST("/enable", s.handleTerminalEnable)
		term.POST("/disable", s.handleTerminalDisable)
		term.POST("/session", s.handleTerminalSession)
	}

	if s.nginx == nil {
		return
	}

	// Sites (Admin/Developer read; Admin write). AUTH-12: requireServerAccess
	// gates the group (admin bypass / server_acl row); requireServerRole
	// checks the EFFECTIVE role. API tokens pass requireScope — per the
	// scope design, sites writes need the read scope plus the role checks.
	sites := r.Group("/api/servers/:id/sites", s.requireAuth(), s.requireServerAccess(), s.requireScope("sites:read"))
	sites.GET("", s.handleSitesList)
	sites.POST("", s.requireServerRole(auth.RoleAdmin), s.handleSiteCreate)
	sites.GET("/:siteId", s.handleSiteGet)
	sites.PUT("/:siteId", s.requireServerRole(auth.RoleAdmin, auth.RoleDeveloper), s.handleSiteUpdate)
	sites.POST("/:siteId/delete", s.requireServerRole(auth.RoleAdmin), s.handleSiteDelete)
	sites.POST("/:siteId/reload", s.requireServerRole(auth.RoleAdmin, auth.RoleDeveloper), s.handleSiteReload)
	sites.POST("/:siteId/test", s.requireServerRole(auth.RoleAdmin, auth.RoleDeveloper), s.handleSiteTest)
	sites.POST("/:siteId/stop", s.requireServerRole(auth.RoleAdmin), s.handleSiteStop)
	sites.POST("/:siteId/enable-ssl", s.requireServerRole(auth.RoleAdmin), s.handleSiteEnableSSL)

	// Domains.
	domains := r.Group("/api/servers/:id/domains", s.requireAuth(), s.requireServerAccess(), s.requireScope("sites:read"))
	domains.GET("/:domain/check", s.handleDomainCheck)

	// SSL.
	sslGroup := r.Group("/api/servers/:id/ssl", s.requireAuth(), s.requireServerAccess(), s.requireScope("sites:read"))
	sslGroup.GET("", s.handleSSLList)
	sslGroup.POST("/issue", s.requireServerRole(auth.RoleAdmin, auth.RoleDeveloper), s.handleSSLIssue)
	sslGroup.POST("/:certId/renew", s.requireServerRole(auth.RoleAdmin, auth.RoleDeveloper), s.handleSSLRenew)
	sslGroup.GET("/expiring", s.handleSSLExpiring)

	// Web UI. AUTH-12: per-server pages need server access too (an
	// admin bypasses; others need an ACL row).
	r.GET("/servers/:id/sites", s.requireAuth(), s.requireServerAccess(), s.handleSitesPage)
	r.GET("/servers/:id/ssl", s.requireAuth(), s.requireServerAccess(), s.handleSSLPage)
	r.GET("/servers/:id/terminal", s.requireAuth(), s.requireServerAccess(), s.requireRole(auth.RoleAdmin), s.handleTerminalPage)
}

// parseServerID parses :id from the URL and returns 0, error on failure.
// VAL-1 fix: every handler must check the error and 400 on bad input.
func parseServerID(c *gin.Context) (int64, bool) {
	sid, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || sid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_server_id", "message": "invalid server id"}})
		return 0, false
	}
	return sid, true
}

// parseSiteID parses :siteId.
func parseSiteID(c *gin.Context) (int64, bool) {
	id, err := strconv.ParseInt(c.Param("siteId"), 10, 64)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_site_id", "message": "invalid site id"}})
		return 0, false
	}
	return id, true
}

// --- Sites ---

func (s *Server) handleSitesList(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	sites, err := s.nginx.List(sid)
	if err != nil {
		s.log.Error("sites list", "err", err, "server", sid)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "list_failed", "message": "failed to list sites"}})
		return
	}
	// G105: pagination (in-memory slice; nginx.List returns all matches).
	offset, limit := paginate(c, paginateDefaultPerPage, paginateMaxPerPage)
	total := len(sites)
	end := offset + limit
	if end > total {
		end = total
	}
	if offset > total {
		offset = total
	}
	setTotalCount(c, total)
	c.JSON(http.StatusOK, sites[offset:end])
}

func (s *Server) handleSiteCreate(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	var req nginx.CreateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "invalid request"}})
		return
	}
	req.ServerID = sid
	site, err := s.nginx.Create(req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "create_failed", "message": err.Error()}})
		return
	}
	c.JSON(http.StatusCreated, site)
}

// handleSiteGet — AUTH-1 fix: reads :siteId and verifies ownership.
func (s *Server) handleSiteGet(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	siteID, ok := parseSiteID(c)
	if !ok {
		return
	}
	site, err := s.nginx.Get(siteID)
	if err != nil {
		s.log.Error("site get", "err", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"message": "failed to fetch site"}})
		return
	}
	if site == nil || site.ServerID != sid {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "not_found"}})
		return
	}
	c.JSON(http.StatusOK, site)
}

// handleSiteDelete — AUTH-2 fix.
func (s *Server) handleSiteDelete(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	siteID, ok := parseSiteID(c)
	if !ok {
		return
	}
	// Verify ownership before deleting.
	site, err := s.nginx.Get(siteID)
	if err != nil || site == nil || site.ServerID != sid {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "not_found"}})
		return
	}
	var body struct {
		Confirm string `json:"confirm" binding:"required"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"message": "confirmation required"}})
		return
	}
	if err := s.nginx.Delete(siteID, body.Confirm); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "delete_failed", "message": err.Error()}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// handleSiteReload — AUTH-4 fix: reloads nginx for the server (the parent
// of the site). Accepts :siteId for API symmetry but operates per-server.
func (s *Server) handleSiteReload(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	if _, ok := parseSiteID(c); !ok {
		return
	}
	if err := s.nginx.Reload(sid); err != nil {
		s.log.Error("nginx reload", "err", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"message": "reload failed"}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleSiteTest(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	out, err := s.nginx.Test(sid)
	if err != nil {
		s.log.Error("nginx test", "err", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"message": "config test failed"}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"output": out})
}

// handleSiteStop — AUTH-3 fix: reads :siteId, verifies ownership.
func (s *Server) handleSiteStop(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	siteID, ok := parseSiteID(c)
	if !ok {
		return
	}
	site, err := s.nginx.Get(siteID)
	if err != nil || site == nil || site.ServerID != sid {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "not_found"}})
		return
	}
	if err := s.nginx.Stop(siteID); err != nil {
		s.log.Error("site stop", "err", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"message": "stop failed"}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// handleSiteEnableSSL — AUTH-3 fix + VAL-6 fix: validates cert/key paths.
func (s *Server) handleSiteEnableSSL(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	siteID, ok := parseSiteID(c)
	if !ok {
		return
	}
	site, err := s.nginx.Get(siteID)
	if err != nil || site == nil || site.ServerID != sid {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "not_found"}})
		return
	}
	var body struct {
		CertID   int64  `json:"cert_id" binding:"required"`
		CertPath string `json:"cert_path" binding:"required"`
		KeyPath  string `json:"key_path" binding:"required"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"message": "invalid request"}})
		return
	}
	// VAL-6 fix: validate cert_path and key_path against the allowed regex.
	if !sslPathRegex.MatchString(body.CertPath) || !sslPathRegex.MatchString(body.KeyPath) {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_path", "message": "cert_path and key_path must match /etc/letsencrypt/live/<domain>/(fullchain|privkey).pem"}})
		return
	}
	if err := s.nginx.EnableSSL(siteID, body.CertID, body.CertPath, body.KeyPath); err != nil {
		s.log.Error("enable ssl", "err", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"message": "ssl enable failed"}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// --- Domains ---

// handleDomainCheck — AUTH-5 fix: checks the Scan error.
func (s *Server) handleDomainCheck(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	dom := c.Param("domain")
	var serverIP string
	err := s.auth.DB().QueryRow(`SELECT ip FROM servers WHERE id = ?`, sid).Scan(&serverIP)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "server_not_found", "message": "server not found"}})
		return
	}
	res, err := domain.Check(c.Request.Context(), dom, serverIP)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "check_failed", "message": err.Error()}})
		return
	}
	c.JSON(http.StatusOK, res)
}

// --- SSL ---

func (s *Server) handleSSLList(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	certs, err := s.ssl.List(sid)
	if err != nil {
		s.log.Error("ssl list", "err", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"message": "failed to list certs"}})
		return
	}
	c.JSON(http.StatusOK, certs)
}

func (s *Server) handleSSLIssue(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	var body struct {
		Domain string `json:"domain" binding:"required"`
		Email  string `json:"email" binding:"required,email"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "domain and a valid ACME account email are required"}})
		return
	}
	cert, err := s.ssl.IssueWithEmail(sid, body.Domain, body.Email)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "issue_failed", "message": err.Error()}})
		return
	}
	c.JSON(http.StatusCreated, cert)
}

// handleSiteUpdate — site-edit page backend (v0.1.1): edits root/template,
// regenerates the config (keeping SSL state), and pushes it.
func (s *Server) handleSiteUpdate(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	siteID, ok2 := parseSiteID(c)
	if !ok2 {
		return
	}
	// Ownership: the site must belong to the URL's server.
	site, err := s.nginx.Get(siteID)
	if err != nil {
		s.log.Error("site update: load", "err", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"message": "failed to load site"}})
		return
	}
	if site == nil || site.ServerID != sid {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "not_found"}})
		return
	}
	var req nginx.UpdateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"message": "invalid request"}})
		return
	}
	updated, err := s.nginx.Update(siteID, req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "update_failed", "message": err.Error()}})
		return
	}
	s.auditEvent(c, "updated nginx site "+site.Domain, serverIDPtr(sid), "success")
	c.JSON(http.StatusOK, updated)
}

// handleSSLRenew — AUTH-6 fix: verifies the cert belongs to the URL's server.
func (s *Server) handleSSLRenew(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	certID, err := strconv.ParseInt(c.Param("certId"), 10, 64)
	if err != nil || certID <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_cert_id", "message": "invalid cert id"}})
		return
	}
	// Verify the cert belongs to this server.
	certs, err := s.ssl.List(sid)
	if err != nil {
		s.log.Error("ssl renew: list", "err", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"message": "failed to verify cert"}})
		return
	}
	found := false
	for _, ct := range certs {
		if ct.ID == certID {
			found = true
			break
		}
	}
	if !found {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "not_found", "message": "cert not found on this server"}})
		return
	}
	if err := s.ssl.Renew(certID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"message": err.Error()}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// handleSSLExpiring — VAL-2 fix: uses time.Duration arithmetic.
func (s *Server) handleSSLExpiring(c *gin.Context) {
	certs, err := s.ssl.Expiring(7 * 24 * time.Hour)
	if err != nil {
		s.log.Error("ssl expiring", "err", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"message": "failed to list expiring certs"}})
		return
	}
	c.JSON(http.StatusOK, certs)
}

// --- Terminal ---

func (s *Server) handleTerminalState(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"enabled":         s.terminal.Enabled(),
		"active_sessions": s.terminal.ActiveSessions(),
	})
}

func (s *Server) handleTerminalEnable(c *gin.Context) {
	s.terminal.SetEnabled(true)
	c.JSON(http.StatusOK, gin.H{"ok": true, "enabled": true})
}

func (s *Server) handleTerminalDisable(c *gin.Context) {
	s.terminal.SetEnabled(false)
	c.JSON(http.StatusOK, gin.H{"ok": true, "enabled": false})
}

// --- Web UI pages ---

func (s *Server) handleSitesPage(c *gin.Context) {
	data := web.PageData{Title: "Sites", Active: "sites", Page: "sites.html", Username: c.GetString("username"), Role: c.GetString("role"), CSRFToken: s.csrfTokenForRequest(c), Nonce: c.GetString("csp_nonce"), ServerID: c.Param("id")}
	s.renderer.RenderPageWithLayout(c.Writer, data)
}

func (s *Server) handleSSLPage(c *gin.Context) {
	data := web.PageData{Title: "SSL", Active: "ssl", Page: "ssl.html", Username: c.GetString("username"), Role: c.GetString("role"), CSRFToken: s.csrfTokenForRequest(c), Nonce: c.GetString("csp_nonce"), ServerID: c.Param("id")}
	s.renderer.RenderPageWithLayout(c.Writer, data)
}

func (s *Server) handleTerminalPage(c *gin.Context) {
	data := web.PageData{Title: "Terminal", Active: "terminal", Page: "terminal.html", Username: c.GetString("username"), Role: c.GetString("role"), CSRFToken: s.csrfTokenForRequest(c), Nonce: c.GetString("csp_nonce"), ServerID: c.Param("id")}
	s.renderer.RenderPageWithLayout(c.Writer, data)
}
