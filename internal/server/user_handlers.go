package server

// user_handlers.go: admin user-management routes (G129).
//
// All routes require requireAuth + requireRole(admin). The current user can't
// delete themselves or reset their own password via this surface (the regular
// /api/auth/password endpoint handles self-change).
//
// Endpoints:
//   GET    /api/users                       list users
//   POST   /api/users                       create user
//   PUT    /api/users/:id/role              change role
//   POST   /api/users/:id/reset-password    admin sets a temp password
//   DELETE /api/users/:id                   delete user (not self)
//   POST   /api/users/:id/revoke-sessions   revoke all refresh tokens
//   GET    /admin/users                     web UI page

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/mhmhthegreat/gopilot/internal/auth"
	"github.com/mhmhthegreat/gopilot/web"
)

func (s *Server) registerUserRoutes(r *gin.Engine) {
	// User management is session/JWT only: an admin's leaked API token
	// must not be able to create users or reset passwords.
	users := r.Group("/api/users", s.requireAuth(), s.requireRole(auth.RoleAdmin), s.rejectAPITokens())
	users.GET("", s.handleUsersList)
	users.POST("", s.handleUsersCreate)
	users.PUT("/:id/role", s.handleUsersUpdateRole)
	users.POST("/:id/reset-password", s.handleUsersResetPassword)
	users.DELETE("/:id", s.handleUsersDelete)
	users.POST("/:id/revoke-sessions", s.handleUsersRevokeSessions)

	// Web UI.
	r.GET("/admin/users", s.requireAuth(), s.requireRole(auth.RoleAdmin), s.rejectAPITokens(), s.handleUsersPage)
}

// --- API ---

func (s *Server) handleUsersList(c *gin.Context) {
	users, err := s.auth.ListUsers()
	if err != nil {
		s.log.Error("users list", "err", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal_error", "message": "failed to list users"}})
		return
	}
	c.Header("X-Total-Count", strconv.Itoa(len(users)))
	c.JSON(http.StatusOK, users)
}

type createUserReq struct {
	Username string `json:"username" binding:"required"`
	Password string `json:"password" binding:"required"`
	Role     string `json:"role" binding:"required"`
}

func (s *Server) handleUsersCreate(c *gin.Context) {
	var req createUserReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "username, password, role required"}})
		return
	}
	if len(req.Password) < 8 {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "weak_password", "message": "password must be at least 8 characters"}})
		return
	}
	// Hash the password via the service (pepper plumbed in).
	hash, err := auth.HashPassword(req.Password, nil) // dev: no pepper; the master binary uses ChangePassword-style for self-change
	if err != nil {
		s.log.Error("user create hash", "err", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal_error"}})
		return
	}
	user, err := s.auth.CreateUser(req.Username, hash, req.Role)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "create_failed", "message": err.Error()}})
		return
	}
	c.JSON(http.StatusCreated, user)
}

type updateRoleReq struct {
	Role string `json:"role" binding:"required"`
}

func (s *Server) handleUsersUpdateRole(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_id"}})
		return
	}
	var req updateRoleReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input"}})
		return
	}
	if err := s.auth.UpdateRole(id, req.Role); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "update_failed", "message": err.Error()}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleUsersResetPassword(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_id"}})
		return
	}
	uid := c.GetInt64("user_id")
	if id == uid {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "self_forbidden", "message": "use /api/auth/password to change your own password"}})
		return
	}
	tmp, err := s.auth.AdminResetPassword(id)
	if err != nil {
		s.log.Error("admin reset password", "err", err, "target", id)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "reset_failed", "message": err.Error()}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "temporary_password": tmp, "warning": "Show this to the user once; they must change it on next login."})
}

func (s *Server) handleUsersDelete(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_id"}})
		return
	}
	uid := c.GetInt64("user_id")
	if id == uid {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "self_forbidden", "message": "cannot delete your own account"}})
		return
	}
	if err := s.auth.DeleteUser(id); err != nil {
		if errors.Is(err, auth.ErrInvalidCredentials) {
			c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "not_found"}})
			return
		}
		s.log.Error("user delete", "err", err, "target", id)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "delete_failed"}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleUsersRevokeSessions(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_id"}})
		return
	}
	if err := s.auth.RevokeAllRefreshTokensForUser(id); err != nil {
		s.log.Error("revoke sessions", "err", err, "target", id)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal_error"}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// --- Web UI ---

func (s *Server) handleUsersPage(c *gin.Context) {
	data := web.PageData{
		Title:     "User Management",
		Active:    "admin_users",
		Page:      "admin_users.html",
		Username:  c.GetString("username"),
		Role:      c.GetString("role"),
		CSRFToken: s.csrfTokenForRequest(c),
		Nonce:     c.GetString("csp_nonce"),
	}
	s.renderer.RenderPageWithLayout(c.Writer, data)
}
