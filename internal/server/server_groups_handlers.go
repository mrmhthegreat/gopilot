package server

// server_groups_handlers.go: web UI for server groups (G130).
//
// The backend CRUD already exists in hosts_handlers.go (GET /api/server-groups,
// POST /api/server-groups, DELETE /api/server-groups/:id). This file adds the
// web page and a small helper for the group count projection used by the
// groups list.

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/mhmhthegreat/gopilot/web"
)

// registerServerGroupsRoutes adds the web UI route for server groups.
// (The API routes are registered in registerHostsRoutes.)
func (s *Server) registerServerGroupsRoutes(r *gin.Engine) {
	r.GET("/servers/groups", s.requireAuth(), s.handleServerGroupsPage)
}

// handleServerGroupsPage renders the server-groups management page.
func (s *Server) handleServerGroupsPage(c *gin.Context) {
	data := web.PageData{
		Title:     "Server Groups",
		Active:    "server_groups",
		Page:      "server_groups.html",
		Username:  c.GetString("username"),
		Role:      c.GetString("role"),
		CSRFToken: s.csrfTokenForRequest(c),
		Nonce:     c.GetString("csp_nonce"),
	}
	s.renderer.RenderPageWithLayout(c.Writer, data)
}

// _ keep imports alive
var _ = http.StatusOK
