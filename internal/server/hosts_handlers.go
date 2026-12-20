package server

// hosts_handlers.go: HTTP handlers for the server-management API.
//
// Endpoints:
//   GET    /api/servers                 list servers
//   GET    /api/servers/overview        aggregate stats
//   POST   /api/servers/existing        add existing server (SSH)
//   POST   /api/servers/provider        create new server from provider
//   GET    /api/servers/:id             get one server
//   POST   /api/servers/:id/delete      delete (requires confirm)
//   POST   /api/servers/:id/agent/revoke  revoke Agent cert
//   GET    /api/server-groups           list groups
//   POST   /api/server-groups           create group
//   DELETE /api/server-groups/:id       delete group
//   GET    /servers                      servers list page (web UI)
//   GET    /servers/add                  add-server page (web UI)
//
// The add-existing flow implements the TOFU confirmation over the API:
// a first call against a host with an unknown SSH host key returns
// HTTP 409 {code: "host_key_unverified", fingerprint: "SHA256:..."}; the
// operator verifies the fingerprint out-of-band and retries with
// confirm_fingerprint=true, which pins the key and installs the agent.

import (
	"database/sql"
	"errors"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/mrmhthegreat/gopilot/internal/auth"
	"github.com/mrmhthegreat/gopilot/internal/server/hosts"
	"github.com/mrmhthegreat/gopilot/web"
)

// HostsService is set by the master before Router() is called.
func (s *Server) SetHostsService(hs *hosts.Service) {
	s.hosts = hs
}

// registerHostsRoutes adds the server-management routes to the router. Must be called after
// SetHostsService.
func (s *Server) registerHostsRoutes(r *gin.Engine) {
	if s.hosts == nil {
		return
	}

	// API routes (auth required). AUTH-12: the per-server :id routes are
	// gated by requireServerAccess (global-admin bypass; others need a
	// server_acl row). API tokens additionally pass requireScope.
	api := r.Group("/api", s.requireAuth())
	api.GET("/servers", s.requireScope("servers:read"), s.handleServersList)
	api.GET("/servers/overview", s.requireScope("servers:read"), s.handleServersOverview)
	api.POST("/servers/existing", s.requireScope("servers:write"), s.requireRole(auth.RoleAdmin), s.handleServersAddExisting)
	api.POST("/servers/provider", s.requireScope("servers:write"), s.requireRole(auth.RoleAdmin), s.handleServersCreateProvider)
	api.GET("/servers/:id", s.requireScope("servers:read"), s.requireServerAccess(), s.handleServersGet)
	api.POST("/servers/:id/delete", s.requireScope("servers:write"), s.requireServerAccess(), s.requireRole(auth.RoleAdmin), s.handleServersDelete)
	api.POST("/servers/:id/agent/revoke", s.requireScope("servers:write"), s.requireServerAccess(), s.requireRole(auth.RoleAdmin), s.handleServersAgentRevoke)

	api.GET("/server-groups", s.requireScope("servers:read"), s.handleGroupsList)
	api.POST("/server-groups", s.requireScope("servers:write"), s.requireRole(auth.RoleAdmin), s.handleGroupsCreate)
	api.DELETE("/server-groups/:id", s.requireScope("servers:write"), s.requireRole(auth.RoleAdmin), s.handleGroupsDelete)

	// Web UI pages.
	r.GET("/servers", s.requireAuth(), s.handleServersPage)
	r.GET("/servers/add", s.requireAuth(), s.requireRole(auth.RoleAdmin), s.handleServersAddPage)
}

// --- API handlers ---

func (s *Server) handleServersList(c *gin.Context) {
	var groupID *int64
	if g := c.Query("group"); g != "" {
		if id, err := strconv.ParseInt(g, 10, 64); err == nil {
			groupID = &id
		}
	}
	search := c.Query("search")
	servers, err := s.hosts.List(groupID, search)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "list_failed", "message": err.Error()}})
		return
	}
	ids, all, err := s.accessibleServers(c)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "list_failed", "message": "cannot verify server access"}})
		return
	}
	visible := make([]hosts.Server, 0, len(servers)) // never null in JSON
	for _, srv := range servers {
		if all || ids[srv.ID] {
			visible = append(visible, srv)
		}
	}
	servers = visible
	// G105: pagination. The hosts.List function returns all matches; we slice
	// in-memory. When hosts.List grows to support SQL LIMIT/OFFSET, swap this
	// for a (rows, total) signature.
	offset, limit := paginate(c, paginateDefaultPerPage, paginateMaxPerPage)
	total := len(servers)
	end := offset + limit
	if end > total {
		end = total
	}
	if offset > total {
		offset = total
	}
	setTotalCount(c, total)
	c.JSON(http.StatusOK, servers[offset:end])
}

func (s *Server) handleServersOverview(c *gin.Context) {
	servers, err := s.hosts.List(nil, "")
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "overview_failed", "message": err.Error()}})
		return
	}
	ids, all, err := s.accessibleServers(c)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "overview_failed", "message": "cannot verify server access"}})
		return
	}
	var ov hosts.Overview
	for _, srv := range servers {
		if !all && !ids[srv.ID] {
			continue
		}
		ov.TotalServers++
		if srv.Status == "online" {
			ov.OnlineCount++
		} else {
			ov.OfflineCount++
		}
	}
	rows, err := s.auth.DB().Query(`SELECT server_id, count(*) FROM sites GROUP BY server_id`)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "overview_failed", "message": "cannot count sites"}})
		return
	}
	defer rows.Close()
	for rows.Next() {
		var sid int64
		var n int
		if err := rows.Scan(&sid, &n); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "overview_failed", "message": "cannot count sites"}})
			return
		}
		if all || ids[sid] {
			ov.ActiveSites += n
		}
	}
	c.JSON(http.StatusOK, ov)
}

func (s *Server) handleServersAddExisting(c *gin.Context) {
	var req hosts.AddExistingRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": err.Error()}})
		return
	}
	srv, err := s.hosts.AddExisting(req)
	if err != nil {
		// TOFU confirmation step (R12): the SSH bootstrap refuses to
		// pin a NEW host key without the operator's explicit
		// confirmation. Surface the presented fingerprint so the UI
		// can ask the operator to compare it out-of-band and retry
		// with confirm_fingerprint=true.
		var hkErr *hosts.HostKeyUntrustedError
		if errors.As(err, &hkErr) {
			c.JSON(http.StatusConflict, gin.H{"error": gin.H{
				"code":        "host_key_unverified",
				"message":     hkErr.Error(),
				"fingerprint": hkErr.Fingerprint,
			}})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "add_failed", "message": err.Error()}})
		return
	}
	c.JSON(http.StatusAccepted, srv)
}

func (s *Server) handleServersCreateProvider(c *gin.Context) {
	var req hosts.CreateProviderRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": err.Error()}})
		return
	}
	srv, err := s.hosts.CreateProvider(req)
	if err != nil {
		// Provider provisioning is not implemented (see the honesty
		// notice in internal/provider). Surface it as 501
		// provider_not_implemented so the UI can show a clean
		// "not implemented yet" message instead of a generic failure.
		if errors.Is(err, hosts.ErrProviderNotImplemented) {
			c.JSON(http.StatusNotImplemented, gin.H{"error": gin.H{
				"code":    "provider_not_implemented",
				"message": err.Error(),
			}})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "create_failed", "message": err.Error()}})
		return
	}
	c.JSON(http.StatusAccepted, srv)
}

func (s *Server) handleServersGet(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_id"}})
		return
	}
	srv, err := s.hosts.Get(id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "get_failed", "message": err.Error()}})
		return
	}
	if srv == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "not_found"}})
		return
	}
	c.JSON(http.StatusOK, srv)
}

func (s *Server) handleServersDelete(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_id"}})
		return
	}
	var body struct {
		Confirm string `json:"confirm" binding:"required"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": err.Error()}})
		return
	}
	srv, err := s.hosts.Get(id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "delete_failed", "message": err.Error()}})
		return
	}
	if err := s.hosts.Delete(id, body.Confirm); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "delete_failed", "message": err.Error()}})
		return
	}
	s.disconnectAgent(srv)
	s.auditEvent(c, "server deleted", serverIDPtr(id), "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// disconnectAgent ends the Agent's live session, if it has one.
func (s *Server) disconnectAgent(srv *hosts.Server) {
	if s.hub != nil && srv != nil {
		s.hub.Disconnect(srv.UUID)
	}
}

func (s *Server) handleServersAgentRevoke(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_id"}})
		return
	}
	// Revoke the Agent cert.
	_, err = s.auth.DB().Exec(`UPDATE agent_certificates SET revoked = 1, revoked_at = CURRENT_TIMESTAMP WHERE server_id = ?`, id)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "revoke_failed", "message": err.Error()}})
		return
	}
	// The revocation check runs when an Agent connects, so also close the
	// session that is already open.
	srv, err := s.hosts.Get(id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "revoke_failed", "message": err.Error()}})
		return
	}
	s.disconnectAgent(srv)
	s.auditEvent(c, "agent certificate revoked", serverIDPtr(id), "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleGroupsList(c *gin.Context) {
	groups, err := s.hosts.ListGroups()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "list_failed", "message": err.Error()}})
		return
	}
	c.JSON(http.StatusOK, groups)
}

func (s *Server) handleGroupsCreate(c *gin.Context) {
	var body struct {
		Name  string `json:"name" binding:"required"`
		Color string `json:"color"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": err.Error()}})
		return
	}
	g, err := s.hosts.CreateGroup(body.Name, body.Color)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "create_failed", "message": err.Error()}})
		return
	}
	c.JSON(http.StatusCreated, g)
}

func (s *Server) handleGroupsDelete(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_id"}})
		return
	}
	if err := s.hosts.DeleteGroup(id); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "delete_failed", "message": err.Error()}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// --- Web UI ---

func (s *Server) handleServersPage(c *gin.Context) {
	data := web.PageData{Title: "Servers", Active: "servers", Page: "servers.html", Username: c.GetString("username"), Role: c.GetString("role"), CSRFToken: s.csrfTokenForRequest(c), Nonce: c.GetString("csp_nonce")}
	s.renderPage(c, data)
}

func (s *Server) handleServersAddPage(c *gin.Context) {
	data := web.PageData{Title: "Add Server", Active: "servers", Page: "servers_add.html", Username: c.GetString("username"), Role: c.GetString("role"), CSRFToken: s.csrfTokenForRequest(c), Nonce: c.GetString("csp_nonce")}
	s.renderPage(c, data)
}
