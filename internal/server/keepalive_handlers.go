package server

// keepalive_handlers.go: HTTP handlers for the keep-alive check.

import (
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/mhmhthegreat/gopilot/internal/auth"
	"github.com/mhmhthegreat/gopilot/internal/keepalive"
	"github.com/mhmhthegreat/gopilot/web"
)

// SetKeepaliveService wires the keep-alive service.
func (s *Server) SetKeepaliveService(kaSvc *keepalive.Service) {
	s.keepalive = kaSvc
}

// registerKeepaliveRoutes adds the keep-alive routes.
func (s *Server) registerKeepaliveRoutes(r *gin.Engine) {
	if s.keepalive == nil {
		return
	}
	// AUTH-12: requireServerAccess gates the group; requireServerRole
	// checks the effective role. API tokens need keepalive:read (writes
	// keepalive:write).
	ka := r.Group("/api/servers/:id/keepalive", s.requireAuth(), s.requireServerAccess(), s.requireScope("keepalive:read"))
	ka.GET("", s.handleKeepaliveGet)
	ka.PUT("", s.requireScope("keepalive:write"), s.requireServerRole(auth.RoleAdmin, auth.RoleDeveloper), s.handleKeepaliveSave)
	ka.POST("/run", s.requireScope("keepalive:write"), s.requireServerRole(auth.RoleAdmin, auth.RoleDeveloper), s.handleKeepaliveRun)

	// Web UI. AUTH-12: the keep-alive page requires server access.
	r.GET("/servers/:id/keepalive", s.requireAuth(), s.requireServerAccess(), s.handleKeepalivePage)
}

func (s *Server) handleKeepaliveGet(c *gin.Context) {
	sid, _ := strconv.ParseInt(c.Param("id"), 10, 64)
	st, err := s.keepalive.Get(sid)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"message": err.Error()}})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"settings": st,
		"notice":   keepalive.Notice,
	})
}

func (s *Server) handleKeepaliveSave(c *gin.Context) {
	sid, _ := strconv.ParseInt(c.Param("id"), 10, 64)
	var body struct {
		Enabled         bool `json:"enabled"`
		IntervalHours   int  `json:"interval_hours"`
		DurationMinutes int  `json:"duration_minutes"`
		TargetCPUPct    int  `json:"target_cpu_pct"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"message": err.Error()}})
		return
	}
	if body.IntervalHours == 0 {
		body.IntervalHours = 2
	}
	if body.DurationMinutes == 0 {
		body.DurationMinutes = 10
	}
	if body.TargetCPUPct == 0 {
		body.TargetCPUPct = 25
	}
	st, err := s.keepalive.Save(sid, body.Enabled, body.IntervalHours, body.DurationMinutes, body.TargetCPUPct)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "save_failed", "message": err.Error()}})
		return
	}
	c.JSON(http.StatusOK, st)
}

func (s *Server) handleKeepaliveRun(c *gin.Context) {
	sid, _ := strconv.ParseInt(c.Param("id"), 10, 64)
	if err := s.keepalive.RunNow(sid); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "run_failed", "message": err.Error()}})
		return
	}
	c.JSON(http.StatusAccepted, gin.H{"ok": true})
}

func (s *Server) handleKeepalivePage(c *gin.Context) {
	data := web.PageData{Title: "Keep-Alive", Active: "keepalive", Page: "keepalive.html", Username: c.GetString("username"), Role: c.GetString("role"), CSRFToken: s.csrfTokenForRequest(c), Nonce: c.GetString("csp_nonce"), ServerID: c.Param("id")}
	s.renderer.RenderPageWithLayout(c.Writer, data)
}
