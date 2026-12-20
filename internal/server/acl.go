package server

// acl.go: per-user server ACLs (AUTH-12).
//
// Every /api/servers/:id route group (and the per-server web pages) is gated
// by requireServerAccess: a global admin bypasses; anyone else needs a row
// in server_acl (migration 000012) granting them a per-server role. The
// per-server role is stored in the context ("server_role") and
// requireServerRole enforces the EFFECTIVE role — the global role OR the
// per-server role, whichever grants more — on write endpoints inside those
// groups.
//
// ACL management endpoints (global admin only, NOT API-token accessible):
//
//      GET    /api/servers/:id/acl            list ACL rows (with usernames)
//      PUT    /api/servers/:id/acl            upsert {user_id, role}
//      DELETE /api/servers/:id/acl/:userId    remove the row
//
// Backward-compat: existing single-admin installs are unaffected — global
// admins always see all servers, and no rows are required.

import (
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/mrmhthegreat/gopilot/internal/auth"
)

// ctxServerRole is the gin context key holding the user's per-server role
// (set by requireServerAccess).
const ctxServerRole = "server_role"

// requireServerAccess gates a /api/servers/:id (or /servers/:id) route group:
//
//   - Global admins pass unconditionally (bypass — admins always see all
//     servers, which also keeps single-admin installs working).
//   - Everyone else needs a server_acl row (user_id, server_id) whose role
//     becomes the context's server_role. No row => 403 no_server_access.
func (s *Server) requireServerAccess() gin.HandlerFunc {
	return func(c *gin.Context) {
		// Global-admin bypass (also covers API tokens owned by an admin).
		if c.GetString("role") == auth.RoleAdmin {
			c.Set(ctxServerRole, auth.RoleAdmin)
			c.Next()
			return
		}
		sid, err := strconv.ParseInt(c.Param("id"), 10, 64)
		if err != nil || sid <= 0 {
			c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": gin.H{
				"code": "invalid_server_id", "message": "invalid server id",
			}})
			return
		}
		uid := c.GetInt64("user_id")
		var role string
		// s.auth.DB() is always non-nil (the auth service owns the handle),
		// unlike s.db which is optional in tests.
		err = s.auth.DB().QueryRow(
			`SELECT role FROM server_acl WHERE user_id = ? AND server_id = ?`, uid, sid,
		).Scan(&role)
		if errors.Is(err, sql.ErrNoRows) {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": gin.H{
				"code": "no_server_access", "message": "you do not have access to this server",
			}})
			return
		}
		if err != nil {
			s.log.Error("server acl lookup", "err", err, "user", uid, "server", sid)
			c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": gin.H{
				"code": "internal_error", "message": "cannot verify server access",
			}})
			return
		}
		c.Set(ctxServerRole, role)
		c.Set("server_id", sid)
		c.Next()
	}
}

// requireServerRole requires the EFFECTIVE role on the current server to be
// one of minRoles. The effective role is the global role OR the per-server
// role, whichever grants more — so a global viewer with per-server
// "developer" passes developer-level checks on that server, and a global
// developer stays developer even if their per-server row says "viewer".
func (s *Server) requireServerRole(minRoles ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		eff := effectiveRole(c.GetString("role"), c.GetString(ctxServerRole))
		for _, r := range minRoles {
			if eff == r {
				c.Next()
				return
			}
		}
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": gin.H{
			"code": "forbidden", "message": "insufficient role for this server",
		}})
	}
}

// accessibleServers returns the ids of the servers the user may see. all is
// true for a global admin, who sees everything.
func (s *Server) accessibleServers(c *gin.Context) (ids map[int64]bool, all bool, err error) {
	if c.GetString("role") == auth.RoleAdmin {
		return nil, true, nil
	}
	rows, err := s.auth.DB().Query(`SELECT server_id FROM server_acl WHERE user_id = ?`, c.GetInt64("user_id"))
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	ids = map[int64]bool{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, false, err
		}
		ids[id] = true
	}
	return ids, false, rows.Err()
}

// canAccessServer checks access for routes that carry no server id in the
// URL. It answers the request itself when access is refused.
func (s *Server) canAccessServer(c *gin.Context, serverID int64) bool {
	ids, all, err := s.accessibleServers(c)
	if err != nil {
		s.log.Error("server acl lookup", "err", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal_error", "message": "cannot verify server access"}})
		return false
	}
	if !all && !ids[serverID] {
		c.JSON(http.StatusForbidden, gin.H{"error": gin.H{"code": "no_server_access", "message": "you do not have access to this server"}})
		return false
	}
	return true
}

// effectiveRole returns whichever of the global/per-server roles grants more.
func effectiveRole(globalRole, serverRole string) string {
	if roleRank(globalRole) >= roleRank(serverRole) {
		return globalRole
	}
	return serverRole
}

// roleRank maps a role name to its privilege rank.
func roleRank(r string) int {
	switch r {
	case auth.RoleAdmin:
		return 2
	case auth.RoleDeveloper:
		return 1
	case auth.RoleViewer:
		return 0
	default:
		return -1
	}
}

// serverACLRoleNames is the role list the upsert endpoint accepts (mirrors
// the server_acl CHECK constraint).
var serverACLRoleNames = []string{auth.RoleAdmin, auth.RoleDeveloper, auth.RoleViewer}

// registerACLRoutes wires the ACL management endpoints (global admin only,
// API tokens rejected — an admin's leaked token must not be able to grant
// itself server access).
func (s *Server) registerACLRoutes(r *gin.Engine) {
	g := r.Group("/api/servers/:id/acl",
		s.requireAuth(), s.requireRole(auth.RoleAdmin), s.rejectAPITokens())
	g.GET("", s.handleServerACLList)
	g.PUT("", s.handleServerACLUpsert)
	g.DELETE("/:userId", s.handleServerACLDelete)
}

// serverACLEntry is one ACL row (user_id + username for the UI).
type serverACLEntry struct {
	UserID    int64  `json:"user_id"`
	Username  string `json:"username"`
	Role      string `json:"role"`
	CreatedAt int64  `json:"created_at"`
	UpdatedAt int64  `json:"updated_at"`
}

// handleServerACLList returns the ACL rows for the server, joined with
// usernames for the Access modal.
func (s *Server) handleServerACLList(c *gin.Context) {
	sid, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || sid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_id"}})
		return
	}
	rows, err := s.db.Query(
		`SELECT a.user_id, COALESCE(u.username, ''), a.role, a.created_at, a.updated_at
		 FROM server_acl a LEFT JOIN users u ON u.id = a.user_id
		 WHERE a.server_id = ? ORDER BY u.username`,
		sid,
	)
	if err != nil {
		s.log.Error("acl list", "err", err, "server", sid)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal_error"}})
		return
	}
	defer rows.Close()
	out := []serverACLEntry{}
	for rows.Next() {
		var e serverACLEntry
		if err := rows.Scan(&e.UserID, &e.Username, &e.Role, &e.CreatedAt, &e.UpdatedAt); err != nil {
			s.log.Error("acl list scan", "err", err, "server", sid)
			c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal_error"}})
			return
		}
		out = append(out, e)
	}
	c.Header("X-Total-Count", strconv.Itoa(len(out)))
	c.JSON(http.StatusOK, out)
}

// handleServerACLUpsert creates or updates one ACL row:
// body {"user_id": <int>, "role": "admin|developer|viewer"}.
func (s *Server) handleServerACLUpsert(c *gin.Context) {
	sid, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || sid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_id", "message": "invalid server id"}})
		return
	}
	var body struct {
		UserID int64  `json:"user_id" binding:"required"`
		Role   string `json:"role" binding:"required"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "user_id and role are required"}})
		return
	}
	validRole := false
	for _, r := range serverACLRoleNames {
		if body.Role == r {
			validRole = true
			break
		}
	}
	if !validRole {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_role", "message": "role must be one of admin, developer, viewer"}})
		return
	}
	// The user and the server must both exist (FK hygiene + a friendly 404).
	var exists int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM servers WHERE id = ?`, sid).Scan(&exists); err != nil || exists == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "server_not_found", "message": "server not found"}})
		return
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM users WHERE id = ?`, body.UserID).Scan(&exists); err != nil || exists == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "user_not_found", "message": "user not found"}})
		return
	}
	now := time.Now().Unix()
	if _, err := s.db.Exec(
		`INSERT INTO server_acl (user_id, server_id, role, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(user_id, server_id) DO UPDATE SET role = excluded.role, updated_at = excluded.updated_at`,
		body.UserID, sid, body.Role, now, now,
	); err != nil {
		s.log.Error("acl upsert", "err", err, "server", sid, "user", body.UserID)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "save_failed", "message": "failed to save ACL"}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "user_id": body.UserID, "role": body.Role})
}

// handleServerACLDelete removes the ACL row for :userId.
func (s *Server) handleServerACLDelete(c *gin.Context) {
	sid, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || sid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_id", "message": "invalid server id"}})
		return
	}
	uid, err := strconv.ParseInt(c.Param("userId"), 10, 64)
	if err != nil || uid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_user_id", "message": "invalid user id"}})
		return
	}
	res, err := s.db.Exec(`DELETE FROM server_acl WHERE server_id = ? AND user_id = ?`, sid, uid)
	if err != nil {
		s.log.Error("acl delete", "err", err, "server", sid, "user", uid)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "delete_failed", "message": "failed to remove ACL"}})
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "not_found", "message": "no ACL row for that user"}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}
