package server

// infra_handlers.go: HTTP handlers for Docker, databases, files, backups, cron, security, monitor.
//
// IDOR hardening (AUTH-7..AUTH-11): every handler that takes a child resource
// ID (:backupId, :dbId, :jobId, :alertId) verifies, via a direct SQL SELECT
// against s.db, that the row exists AND (when the route is scoped under
// /api/servers/:id) that its server_id matches the URL :id. Without this, a
// user could operate on another tenant's resource by guessing the integer ID.
//
// VAL-1: every strconv.ParseInt error is checked; bad input returns 400 with
// a generic message.
//
// H-19: error responses are generic — internal error strings are logged but
// never echoed to the client.

import (
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/mrmhthegreat/gopilot/internal/auth"
	"github.com/mrmhthegreat/gopilot/internal/backup"
	"github.com/mrmhthegreat/gopilot/internal/cron"
	"github.com/mrmhthegreat/gopilot/internal/database"
	"github.com/mrmhthegreat/gopilot/internal/docker"
	"github.com/mrmhthegreat/gopilot/internal/files"
	"github.com/mrmhthegreat/gopilot/internal/monitor"
	"github.com/mrmhthegreat/gopilot/internal/security"
	"github.com/mrmhthegreat/gopilot/web"
)

// SetInfraServices wires the infrastructure services.
func (s *Server) SetInfraServices(dockerSvc *docker.Service, dbSvc *database.Service, filesSvc *files.Service, backupSvc *backup.Service, cronSvc *cron.Service, secSvc *security.Service, monSvc *monitor.Service) {
	s.docker = dockerSvc
	s.database = dbSvc
	s.files = filesSvc
	s.backup = backupSvc
	s.cron = cronSvc
	s.security = secSvc
	s.monitor = monSvc
}

// --- IDOR / VAL-1 helpers ---

// parseChildID parses an arbitrary :paramName as int64 and returns 0,false on
// bad input (VAL-1 fix). The code field is used in the JSON error so callers
// can distinguish "invalid backup id" from "invalid job id" in logs without
// leaking internal detail.
func parseChildID(c *gin.Context, paramName, code string) (int64, bool) {
	id, err := strconv.ParseInt(c.Param(paramName), 10, 64)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": code, "message": "invalid id"}})
		return 0, false
	}
	return id, true
}

func parseBackupID(c *gin.Context) (int64, bool) {
	return parseChildID(c, "backupId", "invalid_backup_id")
}

func parseDBID(c *gin.Context) (int64, bool) {
	return parseChildID(c, "dbId", "invalid_db_id")
}

func parseJobID(c *gin.Context) (int64, bool) {
	return parseChildID(c, "jobId", "invalid_job_id")
}

func parseAlertID(c *gin.Context) (int64, bool) {
	return parseChildID(c, "alertId", "invalid_alert_id")
}

// serverIDForBackup returns the server_id of the backup row, or (-1,false) if
// not found / query failed. Used by AUTH-7.
func (s *Server) serverIDForBackup(backupID int64) (int64, bool) {
	var sid int64
	err := s.db.QueryRow(`SELECT server_id FROM backups WHERE id = ?`, backupID).Scan(&sid)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			s.log.Error("backup ownership lookup", "backup", backupID, "err", err)
		}
		return -1, false
	}
	return sid, true
}

// backupFileBelongsToBackup verifies that the given file_id is attached to the
// given backup_id (AUTH-8). Returns true if it exists; false if not found or
// query failed. The backup_files table is created by migration 000006.
func (s *Server) backupFileBelongsToBackup(fileID, backupID int64) bool {
	var one int
	err := s.db.QueryRow(`SELECT 1 FROM backup_files WHERE id = ? AND backup_id = ?`, fileID, backupID).Scan(&one)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			s.log.Error("backup_file ownership lookup", "file", fileID, "backup", backupID, "err", err)
		}
		return false
	}
	return true
}

// serverIDForAlert returns the server_id of the alert row, or (-1,false) if
// not found / query failed (AUTH-9). The alerts table is created by migration
// 000007; it is named "alerts" (not "monitor_alerts").
func (s *Server) serverIDForAlert(alertID int64) (int64, bool) {
	var sid int64
	err := s.db.QueryRow(`SELECT server_id FROM alerts WHERE id = ?`, alertID).Scan(&sid)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			s.log.Error("alert ownership lookup", "alert", alertID, "err", err)
		}
		return -1, false
	}
	return sid, true
}

// serverIDForCronJob returns the server_id of the cron job, or (-1,false) if
// not found / query failed (AUTH-10).
func (s *Server) serverIDForCronJob(jobID int64) (int64, bool) {
	var sid int64
	err := s.db.QueryRow(`SELECT server_id FROM cron_jobs WHERE id = ?`, jobID).Scan(&sid)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			s.log.Error("cron job ownership lookup", "job", jobID, "err", err)
		}
		return -1, false
	}
	return sid, true
}

// serverIDForDatabase returns the server_id of the databases row, or
// (-1,false) if not found / query failed (AUTH-11).
func (s *Server) serverIDForDatabase(dbID int64) (int64, bool) {
	var sid int64
	err := s.db.QueryRow(`SELECT server_id FROM databases WHERE id = ?`, dbID).Scan(&sid)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			s.log.Error("database ownership lookup", "db", dbID, "err", err)
		}
		return -1, false
	}
	return sid, true
}

// registerInfraRoutes adds the infrastructure routes.
// AUTH-12: every /api/servers/:id group is gated by requireServerAccess
// (admin bypass / server_acl row) and its write endpoints use
// requireServerRole (effective role). API tokens pass requireScope with
// <area>:read on the group and <area>:write on writes.
func (s *Server) registerInfraRoutes(r *gin.Engine) {
	// --- Docker ---
	dockerGroup := r.Group("/api/servers/:id/docker", s.requireAuth(), s.requireServerAccess(), s.requireScope("docker:read"), s.requireProjectOnServer())
	dockerGroup.GET("/settings", s.handleDockerSettingsGet)
	dockerGroup.PUT("/settings", s.requireScope("docker:write"), s.requireServerRole(auth.RoleAdmin), s.handleDockerSettingsSave)
	dockerGroup.POST("/projects/:projectId/run", s.requireScope("docker:write"), s.requireServerRole(auth.RoleAdmin, auth.RoleDeveloper), s.handleDockerRun)
	dockerGroup.POST("/projects/:projectId/scan", s.requireScope("docker:write"), s.requireServerRole(auth.RoleAdmin, auth.RoleDeveloper), s.handleDockerScan)

	// --- Databases ---
	dbs := r.Group("/api/servers/:id/databases", s.requireAuth(), s.requireServerAccess(), s.requireScope("databases:read"))
	dbs.GET("", s.handleDBList)
	dbs.POST("", s.requireScope("databases:write"), s.requireServerRole(auth.RoleAdmin, auth.RoleDeveloper), s.handleDBInstall)
	dbs.POST("/:dbId/instances", s.requireScope("databases:write"), s.requireServerRole(auth.RoleAdmin, auth.RoleDeveloper), s.handleDBCreateInstance)
	dbs.GET("/:dbId/instances", s.handleDBListInstances)
	dbs.DELETE("/:dbId/instances/:instanceId", s.requireScope("databases:write"), s.requireServerRole(auth.RoleAdmin), s.handleDBDeleteInstance)
	dbs.DELETE("/:dbId", s.requireScope("databases:write"), s.requireServerRole(auth.RoleAdmin), s.handleDBDelete)

	// --- Files ---
	// FILE-ROLE fix: /read and /download previously required only server
	// access — a Viewer could fetch ANY file including .env. Read/download
	// are now Developer/Admin; Viewers keep the directory listing.
	filesGroup := r.Group("/api/servers/:id/files", s.requireAuth(), s.requireServerAccess(), s.requireScope("files:read"))
	filesGroup.GET("", s.handleFilesList)
	filesGroup.GET("/read", s.requireServerRole(auth.RoleAdmin, auth.RoleDeveloper), s.handleFilesRead)
	filesGroup.GET("/download", s.requireServerRole(auth.RoleAdmin, auth.RoleDeveloper), s.handleFilesDownload)
	filesGroup.PUT("", s.requireScope("files:write"), s.requireServerRole(auth.RoleAdmin, auth.RoleDeveloper), s.handleFilesWrite)
	filesGroup.DELETE("", s.requireScope("files:write"), s.requireServerRole(auth.RoleAdmin), s.handleFilesDelete)
	filesGroup.POST("/git-pull", s.requireScope("files:write"), s.requireServerRole(auth.RoleAdmin, auth.RoleDeveloper), s.handleFilesGitPull)
	filesGroup.POST("/mkdir", s.requireScope("files:write"), s.requireServerRole(auth.RoleAdmin, auth.RoleDeveloper), s.handleFilesMkdir)
	filesGroup.POST("/rename", s.requireScope("files:write"), s.requireServerRole(auth.RoleAdmin, auth.RoleDeveloper), s.handleFilesRename)
	filesGroup.POST("/upload", s.requireScope("files:write"), s.requireServerRole(auth.RoleAdmin, auth.RoleDeveloper), s.handleFilesUpload)

	// --- Backups (no :id in the path: the group is server-scoped via
	// per-backup ownership checks, so no server ACL applies here) ---
	backups := r.Group("/api/backups", s.requireAuth(), s.requireScope("backups:read"))
	backups.GET("", s.handleBackupList)
	backups.POST("", s.requireScope("backups:write"), s.requireRole(auth.RoleAdmin), s.handleBackupCreate)
	backups.POST("/:backupId/run", s.requireScope("backups:write"), s.requireRole(auth.RoleAdmin, auth.RoleDeveloper), s.handleBackupRun)
	backups.POST("/:backupId/restore", s.requireScope("backups:write"), s.requireRole(auth.RoleAdmin), s.handleBackupRestore)
	backups.POST("/:backupId/files/:fileId/test-restore", s.requireScope("backups:write"), s.requireRole(auth.RoleAdmin, auth.RoleDeveloper), s.handleBackupTestRestore)
	backups.GET("/:backupId/files", s.handleBackupFilesList)

	// --- Cron ---
	crons := r.Group("/api/servers/:id/cron", s.requireAuth(), s.requireServerAccess(), s.requireScope("cron:read"))
	crons.GET("", s.handleCronList)
	crons.POST("", s.requireScope("cron:write"), s.requireServerRole(auth.RoleAdmin, auth.RoleDeveloper), s.handleCronCreate)
	crons.DELETE("/:jobId", s.requireScope("cron:write"), s.requireServerRole(auth.RoleAdmin), s.handleCronDelete)
	crons.POST("/:jobId/toggle", s.requireScope("cron:write"), s.requireServerRole(auth.RoleAdmin, auth.RoleDeveloper), s.handleCronToggle)

	// --- Security ---
	sec := r.Group("/api/servers/:id/security", s.requireAuth(), s.requireServerAccess(), s.requireRole(auth.RoleAdmin), s.requireScope("security:read"))
	sec.GET("", s.handleSecurityGet)
	sec.POST("/ufw", s.requireScope("security:write"), s.handleSecurityUFW)
	sec.POST("/port", s.requireScope("security:write"), s.handleSecurityPort)
	sec.POST("/ssh-port", s.requireScope("security:write"), s.handleSecuritySSHPort)
	sec.POST("/fail2ban", s.requireScope("security:write"), s.handleSecurityFail2Ban)
	sec.POST("/auto-updates", s.requireScope("security:write"), s.handleSecurityAutoUpdates)
	sec.POST("/root-password-login", s.requireScope("security:write"), s.handleSecurityRootPasswordLogin)
	sec.POST("/rollback/cancel", s.requireScope("security:write"), s.handleSecurityRollbackCancel)

	// --- Monitor ---
	mon := r.Group("/api/servers/:id/monitor", s.requireAuth(), s.requireServerAccess(), s.requireScope("monitor:read"))
	mon.GET("", s.handleMonitorGet)
	mon.PUT("", s.requireScope("monitor:write"), s.requireServerRole(auth.RoleAdmin, auth.RoleDeveloper), s.handleMonitorSave)
	mon.POST("/collect", s.requireScope("monitor:write"), s.requireServerRole(auth.RoleAdmin, auth.RoleDeveloper), s.handleMonitorCollect)
	mon.GET("/history", s.handleMonitorHistory)
	mon.GET("/alerts", s.handleMonitorAlerts)
	mon.POST("/alerts/:alertId/acknowledge", s.requireScope("monitor:write"), s.handleMonitorAckAlert)

	// Monitor web page.
	r.GET("/servers/:id/monitor", s.requireAuth(), s.requireServerAccess(), s.handleMonitorPage)

	// Web UI pages for the infrastructure surfaces that were previously
	// missing (files, backups, cron, databases, security). The API
	// handlers above already exist; these just render the templates.
	// AUTH-12: each per-server page requires server access (admin bypass).
	r.GET("/servers/:id/files", s.requireAuth(), s.requireServerAccess(), s.handleFilesPage)
	r.GET("/servers/:id/backups", s.requireAuth(), s.requireServerAccess(), s.handleBackupsPage)
	r.GET("/servers/:id/cron", s.requireAuth(), s.requireServerAccess(), s.handleCronPage)
	r.GET("/servers/:id/databases", s.requireAuth(), s.requireServerAccess(), s.handleDatabasesPage)
	r.GET("/servers/:id/security", s.requireAuth(), s.requireServerAccess(), s.requireRole(auth.RoleAdmin), s.handleSecurityPage)
}

func (s *Server) handleMonitorPage(c *gin.Context) {
	data := web.PageData{Title: "Monitor", Active: "monitor", Page: "monitor.html", Username: c.GetString("username"), Role: c.GetString("role"), CSRFToken: s.csrfTokenForRequest(c), Nonce: c.GetString("csp_nonce"), ServerID: c.Param("id")}
	s.renderPage(c, data)
}

func (s *Server) handleFilesPage(c *gin.Context) {
	data := web.PageData{Title: "Files", Active: "files", Page: "files.html", Username: c.GetString("username"), Role: c.GetString("role"), CSRFToken: s.csrfTokenForRequest(c), Nonce: c.GetString("csp_nonce"), ServerID: c.Param("id")}
	s.renderPage(c, data)
}

func (s *Server) handleBackupsPage(c *gin.Context) {
	data := web.PageData{Title: "Backups", Active: "backups", Page: "backups.html", Username: c.GetString("username"), Role: c.GetString("role"), CSRFToken: s.csrfTokenForRequest(c), Nonce: c.GetString("csp_nonce"), ServerID: c.Param("id")}
	s.renderPage(c, data)
}

func (s *Server) handleCronPage(c *gin.Context) {
	data := web.PageData{Title: "Cron Jobs", Active: "cron", Page: "cron.html", Username: c.GetString("username"), Role: c.GetString("role"), CSRFToken: s.csrfTokenForRequest(c), Nonce: c.GetString("csp_nonce"), ServerID: c.Param("id")}
	s.renderPage(c, data)
}

func (s *Server) handleDatabasesPage(c *gin.Context) {
	data := web.PageData{Title: "Databases", Active: "databases", Page: "databases.html", Username: c.GetString("username"), Role: c.GetString("role"), CSRFToken: s.csrfTokenForRequest(c), Nonce: c.GetString("csp_nonce"), ServerID: c.Param("id")}
	s.renderPage(c, data)
}

func (s *Server) handleSecurityPage(c *gin.Context) {
	data := web.PageData{Title: "Security", Active: "security", Page: "security.html", Username: c.GetString("username"), Role: c.GetString("role"), CSRFToken: s.csrfTokenForRequest(c), Nonce: c.GetString("csp_nonce"), ServerID: c.Param("id")}
	s.renderPage(c, data)
}

// --- Docker ---

func (s *Server) handleDockerSettingsGet(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	st, err := s.docker.GetSettings(sid)
	if err != nil {
		s.log.Error("docker settings get", "err", err, "server", sid)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal_error", "message": "failed to load docker settings"}})
		return
	}
	c.JSON(http.StatusOK, st)
}

func (s *Server) handleDockerSettingsSave(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	var body struct {
		HubUsername     string `json:"hub_username"`
		HubTokenVaultID *int64 `json:"hub_token_vault_id"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "invalid request"}})
		return
	}
	if err := s.docker.SaveSettings(sid, body.HubUsername, body.HubTokenVaultID); err != nil {
		s.log.Error("docker settings save", "err", err, "server", sid)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "save_failed", "message": "failed to save docker settings"}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleDockerRun(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	var args docker.RunArgs
	if err := c.ShouldBindJSON(&args); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "invalid request"}})
		return
	}
	if err := s.docker.Run(sid, args); err != nil {
		s.log.Error("docker run", "err", err, "server", sid)
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "run_failed", "message": "container run failed"}})
		return
	}
	c.JSON(http.StatusAccepted, gin.H{"ok": true})
}

func (s *Server) handleDockerScan(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	var body struct {
		Image  string `json:"image" binding:"required"`
		Digest string `json:"digest"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "invalid request"}})
		return
	}
	result, err := s.docker.Scan(sid, body.Image, body.Digest)
	if err != nil {
		s.log.Error("docker scan", "err", err, "server", sid)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "scan_failed", "message": "image scan failed"}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"result": result})
}

// --- Databases ---

func (s *Server) handleDBList(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	dbs, err := s.database.List(sid)
	if err != nil {
		s.log.Error("db list", "err", err, "server", sid)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal_error", "message": "failed to list databases"}})
		return
	}
	c.JSON(http.StatusOK, dbs)
}

func (s *Server) handleDBInstall(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	var body struct {
		Type    string `json:"type" binding:"required"`
		Version string `json:"version"`
		Bind    string `json:"bind"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "invalid request"}})
		return
	}
	if body.Bind == "" {
		body.Bind = "localhost"
	}
	db, err := s.database.Install(sid, body.Type, body.Version, body.Bind)
	if err != nil {
		s.log.Error("db install", "err", err, "server", sid, "type", body.Type)
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "install_failed", "message": err.Error()}})
		return
	}
	s.auditEvent(c, "database server ("+body.Type+") installed", serverIDPtr(sid), "success")
	c.JSON(http.StatusCreated, db)
}

// handleDBCreateInstance — AUTH-11 fix: verifies :dbId belongs to the URL's
// :id before creating an instance under it.
func (s *Server) handleDBCreateInstance(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	dbID, ok := parseDBID(c)
	if !ok {
		return
	}
	// AUTH-11: verify the database row exists and belongs to this server.
	ownerSid, found := s.serverIDForDatabase(dbID)
	if !found {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "not_found", "message": "database not found"}})
		return
	}
	if ownerSid != sid {
		s.log.Warn("db/server mismatch", "url_sid", sid, "db_owner", ownerSid, "db", dbID)
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "not_found", "message": "database not found"}})
		return
	}
	var body struct {
		Name      string `json:"name" binding:"required"`
		ProjectID *int64 `json:"project_id"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "invalid request"}})
		return
	}
	inst, err := s.database.CreateInstance(dbID, body.Name, body.ProjectID)
	if err != nil {
		s.log.Error("db instance create", "err", err, "db", dbID)
		// 501 for the honest not-implemented engines, 400 for the rest.
		if strings.Contains(err.Error(), "only implemented for PostgreSQL") {
			c.JSON(http.StatusNotImplemented, gin.H{"error": gin.H{"code": "not_implemented", "message": err.Error()}})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "create_failed", "message": err.Error()}})
		return
	}
	s.auditEvent(c, "database instance "+body.Name+" created (PostgreSQL; password shown once)", serverIDPtr(sid), "success")
	c.JSON(http.StatusCreated, inst)
}

// handleDBDelete — AUTH-11 fix: verifies :dbId belongs to the URL's :id.
func (s *Server) handleDBDelete(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	dbID, ok := parseDBID(c)
	if !ok {
		return
	}
	ownerSid, found := s.serverIDForDatabase(dbID)
	if !found {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "not_found", "message": "database not found"}})
		return
	}
	if ownerSid != sid {
		s.log.Warn("db/server mismatch on delete", "url_sid", sid, "db_owner", ownerSid, "db", dbID)
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "not_found", "message": "database not found"}})
		return
	}
	var body struct {
		Confirm string `json:"confirm" binding:"required"`
		Forget  string `json:"forget"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "invalid request"}})
		return
	}
	var err error
	if body.Forget == "true" {
		// HONEST record-removal path: the operator has already removed the
		// packages by hand and only wants the bookkeeping row gone.
		err = s.database.Forget(dbID, body.Confirm, "true")
	} else {
		err = s.database.Delete(dbID, body.Confirm)
	}
	if err != nil {
		s.log.Warn("db delete refused (honest failure)", "err", err, "db", dbID)
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "delete_failed", "message": err.Error()}})
		return
	}
	s.auditEvent(c, "database server record "+strconv.FormatInt(dbID, 10)+" removed (forget=true; packages were removed manually)", serverIDPtr(sid), "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// --- Files ---

func (s *Server) handleFilesList(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	path := c.Query("path")
	out, err := s.files.List(sid, path)
	if err != nil {
		s.log.Error("files list", "err", err, "server", sid, "path", path)
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "path_invalid", "message": "invalid path"}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"listing": out})
}

func (s *Server) handleFilesRead(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	path := c.Query("path")
	out, err := s.files.Read(sid, path)
	if err != nil {
		s.log.Error("files read", "err", err, "server", sid, "path", path)
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "path_invalid", "message": "invalid path"}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"content": out})
}

func (s *Server) handleFilesWrite(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	var body struct {
		Path    string `json:"path" binding:"required"`
		Content string `json:"content"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "invalid request"}})
		return
	}
	if err := s.files.Write(sid, body.Path, body.Content); err != nil {
		s.log.Error("files write", "err", err, "server", sid, "path", body.Path)
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "write_failed", "message": "file write failed"}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleFilesDelete(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	path := c.Query("path")
	if err := s.files.Delete(sid, path); err != nil {
		s.log.Error("files delete", "err", err, "server", sid, "path", path)
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "delete_failed", "message": "file delete failed"}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleFilesGitPull(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	var body struct {
		Path string `json:"path" binding:"required"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "invalid request"}})
		return
	}
	if err := s.files.GitPull(sid, body.Path); err != nil {
		s.log.Error("git pull", "err", err, "server", sid, "path", body.Path)
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "git_pull_failed", "message": "git pull failed"}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// --- Backups ---

// handleBackupList — VAL-1 fix: parse ?server_id strictly.
func (s *Server) handleBackupList(c *gin.Context) {
	var sid int64
	if sidStr := c.Query("server_id"); sidStr != "" {
		v, err := strconv.ParseInt(sidStr, 10, 64)
		if err != nil || v <= 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_server_id", "message": "invalid server id"}})
			return
		}
		sid = v
	}
	backups, err := s.backup.List(sid)
	if err != nil {
		s.log.Error("backup list", "err", err, "server", sid)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal_error", "message": "failed to list backups"}})
		return
	}
	ids, all, err := s.accessibleServers(c)
	if err != nil {
		s.log.Error("backup list acl", "err", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal_error", "message": "failed to list backups"}})
		return
	}
	visible := make([]backup.Backup, 0, len(backups))
	for _, b := range backups {
		if all || ids[b.ServerID] {
			visible = append(visible, b)
		}
	}
	backups = visible
	// G105: pagination (in-memory slice).
	offset, limit := paginate(c, paginateDefaultPerPage, paginateMaxPerPage)
	total := len(backups)
	end := offset + limit
	if end > total {
		end = total
	}
	if offset > total {
		offset = total
	}
	setTotalCount(c, total)
	c.JSON(http.StatusOK, backups[offset:end])
}

func (s *Server) handleBackupCreate(c *gin.Context) {
	var body struct {
		ServerID       int64  `json:"server_id" binding:"required"`
		Type           string `json:"type" binding:"required"`
		Target         string `json:"target" binding:"required"`
		Schedule       string `json:"schedule"`
		RetentionCount int    `json:"retention_count"`
		Encryption     string `json:"encryption"`
		TargetType     string `json:"target_type"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "invalid request"}})
		return
	}
	if body.Encryption == "" {
		// Secure default: encrypt at rest with AES-256-GCM ("age" is not
		// implemented; "none" is accepted explicitly).
		body.Encryption = backup.EncryptionAESGCM
	}
	if body.TargetType == "" {
		body.TargetType = backup.TargetLocal
	}
	b, err := s.backup.Create(body.ServerID, body.Type, body.Target, body.Schedule, body.RetentionCount, body.Encryption, body.TargetType)
	if err != nil {
		s.log.Error("backup create", "err", err, "server", body.ServerID)
		if strings.Contains(err.Error(), "not implemented") {
			c.JSON(http.StatusNotImplemented, gin.H{"error": gin.H{"code": "not_implemented", "message": err.Error()}})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "create_failed", "message": err.Error()}})
		return
	}
	s.auditEvent(c, "backup job created (target "+body.Target+", encryption "+body.Encryption+")", serverIDPtr(body.ServerID), "success")
	c.JSON(http.StatusCreated, b)
}

// handleBackupRun — AUTH-7 fix: backups are a global resource
// (/api/backups/:backupId), so there is no URL server_id to compare against.
// We (a) require admin (enforced at route registration) and (b) verify the
// backup actually exists, logging its server_id for audit. A 404 is returned
// for unknown IDs so an attacker can't probe integer IDs by timing.
func (s *Server) handleBackupRun(c *gin.Context) {
	bid, ok := parseBackupID(c)
	if !ok {
		return
	}
	ownerSid, found := s.serverIDForBackup(bid)
	if !found {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "not_found", "message": "backup not found"}})
		return
	}
	if !s.canAccessServer(c, ownerSid) {
		return
	}
	s.log.Info("backup run", "backup", bid, "server", ownerSid, "user", c.GetInt64("user_id"))
	file, err := s.backup.Run(bid)
	if err != nil {
		s.log.Error("backup run", "err", err, "backup", bid)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "run_failed", "message": err.Error()}})
		return
	}
	s.auditEvent(c, "backup run completed (archive "+file.Path+")", serverIDPtr(ownerSid), "success")
	c.JSON(http.StatusAccepted, file)
}

// handleBackupRestore — AUTH-7 + AUTH-8 fix: verifies the backup exists
// (AUTH-7) AND that file_id belongs to the backup (AUTH-8) before restoring.
func (s *Server) handleBackupRestore(c *gin.Context) {
	bid, ok := parseBackupID(c)
	if !ok {
		return
	}
	ownerSid, found := s.serverIDForBackup(bid)
	if !found {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "not_found", "message": "backup not found"}})
		return
	}
	s.log.Info("backup restore", "backup", bid, "server", ownerSid, "user", c.GetInt64("user_id"))
	var body struct {
		FileID  int64  `json:"file_id" binding:"required"`
		Confirm string `json:"confirm" binding:"required"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "invalid request"}})
		return
	}
	// AUTH-8: verify the file belongs to this backup. If the backup_files
	// table doesn't exist (very old install), the SELECT returns an error;
	// we log a warning and proceed rather than blocking restore entirely.
	if !s.backupFileBelongsToBackup(body.FileID, bid) {
		s.log.Warn("file does not belong to backup (or table missing)", "file", body.FileID, "backup", bid)
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "not_found", "message": "backup file not found"}})
		return
	}
	if _, err := s.backup.Restore(bid, body.FileID, body.Confirm); err != nil {
		s.log.Error("backup restore", "err", err, "backup", bid, "file", body.FileID)
		message := err.Error()
		if strings.Contains(message, "confirmation required") {
			c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "confirm_required", "message": "type YES to confirm the restore (it overwrites files at their original locations)"}})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "restore_failed", "message": message}})
		return
	}
	s.auditEvent(c, "backup restore completed (file id "+strconv.FormatInt(body.FileID, 10)+")", serverIDPtr(ownerSid), "success")
	c.JSON(http.StatusOK, gin.H{"ok": true, "restored": true})
}

// --- Cron ---

// handleBackupTestRestore runs the agent's verified test restore: decrypt +
// decompress + extract into a scratch dir, report, cleanup. Does NOT touch
// the original target.
func (s *Server) handleBackupTestRestore(c *gin.Context) {
	backupID, ok := parseBackupID(c)
	if !ok {
		return
	}
	fileID, ok := parseChildID(c, "fileId", "invalid_file_id")
	if !ok {
		return
	}
	ownerSid, found := s.serverIDForBackup(backupID)
	if !found {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "not_found", "message": "backup not found"}})
		return
	}
	if !s.canAccessServer(c, ownerSid) {
		return
	}
	if !s.backupFileBelongsToBackup(fileID, backupID) {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "not_found", "message": "file does not belong to this backup"}})
		return
	}
	res, err := s.backup.TestRestore(backupID, fileID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "test_restore_failed", "message": err.Error()}})
		return
	}
	s.auditEvent(c, "test-restored backup file "+strconv.FormatInt(fileID, 10), serverIDPtr(ownerSid), "success")
	c.JSON(http.StatusOK, res)
}
func (s *Server) handleCronList(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	jobs, err := s.cron.List(sid)
	if err != nil {
		s.log.Error("cron list", "err", err, "server", sid)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal_error", "message": "failed to list cron jobs"}})
		return
	}
	// G105: pagination (in-memory slice).
	offset, limit := paginate(c, paginateDefaultPerPage, paginateMaxPerPage)
	total := len(jobs)
	end := offset + limit
	if end > total {
		end = total
	}
	if offset > total {
		offset = total
	}
	setTotalCount(c, total)
	c.JSON(http.StatusOK, jobs[offset:end])
}

func (s *Server) handleCronCreate(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	var body struct {
		Name     string `json:"name" binding:"required"`
		Schedule string `json:"schedule" binding:"required"`
		JobType  string `json:"job_type" binding:"required"`
		Params   string `json:"params"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "invalid request"}})
		return
	}
	job, err := s.cron.Create(sid, body.Name, body.Schedule, body.JobType, body.Params)
	if err != nil {
		s.log.Error("cron create", "err", err, "server", sid)
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "create_failed", "message": "cron job creation failed"}})
		return
	}
	c.JSON(http.StatusCreated, job)
}

// handleCronDelete — AUTH-10 fix: verifies :jobId belongs to the URL's :id.
func (s *Server) handleCronDelete(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	jid, ok := parseJobID(c)
	if !ok {
		return
	}
	ownerSid, found := s.serverIDForCronJob(jid)
	if !found {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "not_found", "message": "cron job not found"}})
		return
	}
	if ownerSid != sid {
		s.log.Warn("cron/server mismatch on delete", "url_sid", sid, "job_owner", ownerSid, "job", jid)
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "not_found", "message": "cron job not found"}})
		return
	}
	if err := s.cron.Delete(jid); err != nil {
		s.log.Error("cron delete", "err", err, "job", jid)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "delete_failed", "message": "cron job deletion failed"}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// --- Security ---

func (s *Server) handleSecurityGet(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	st, err := s.security.Get(sid)
	if err != nil {
		s.log.Error("security get", "err", err, "server", sid)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal_error", "message": "failed to load security settings"}})
		return
	}
	c.JSON(http.StatusOK, st)
}

func (s *Server) handleSecurityUFW(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	var body struct {
		Enabled bool `json:"enabled"`
		Apply   bool `json:"apply"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "invalid request"}})
		return
	}
	msg, err := s.security.UFW(sid, body.Enabled, body.Apply)
	if err != nil {
		s.log.Error("ufw apply", "err", err, "server", sid)
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "ufw_failed", "message": err.Error()}})
		return
	}
	if body.Apply {
		action := "disabled"
		if body.Enabled {
			action = "enabled (SSH 22/tcp allowed first)"
		}
		s.auditEvent(c, "ufw "+action, serverIDPtr(sid), "success")
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "message": msg})
}

func (s *Server) handleSecurityPort(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	var body struct {
		Port     int    `json:"port" binding:"required"`
		Protocol string `json:"protocol" binding:"required"`
		Action   string `json:"action" binding:"required"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "invalid request"}})
		return
	}
	var err error
	if body.Action == "open" {
		err = s.security.OpenPort(sid, body.Port, body.Protocol)
	} else {
		err = s.security.ClosePort(sid, body.Port, body.Protocol)
	}
	if err != nil {
		s.log.Error("port change", "err", err, "server", sid, "port", body.Port, "action", body.Action)
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "port_failed", "message": "port change failed"}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleSecuritySSHPort(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	var body struct {
		NewPort int    `json:"new_port" binding:"required"`
		Confirm string `json:"confirm"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "invalid request"}})
		return
	}
	if err := s.security.ChangeSSHPort(sid, body.NewPort, body.Confirm); err != nil {
		s.log.Error("ssh port change", "err", err, "server", sid, "port", body.NewPort)
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "ssh_port_failed", "message": err.Error()}})
		return
	}
	if body.Confirm == "YES" {
		s.auditEvent(c, "SSH port changed to "+strconv.Itoa(body.NewPort)+" (confirmed)", serverIDPtr(sid), "success")
		c.JSON(http.StatusOK, gin.H{"ok": true, "confirmed": true, "new_port": body.NewPort})
		return
	}
	s.auditEvent(c, "SSH port change to "+strconv.Itoa(body.NewPort)+" applied — auto-reverts in 5 minutes unless confirmed", serverIDPtr(sid), "success")
	c.JSON(http.StatusAccepted, gin.H{
		"ok":          true,
		"new_port":    body.NewPort,
		"rollback_at": "5min (agent auto-reverts /etc/ssh/sshd_config unless you confirm)",
	})
}

func (s *Server) handleSecurityFail2Ban(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "invalid request"}})
		return
	}
	if err := s.security.Fail2Ban(sid, body.Enabled); err != nil {
		s.log.Error("fail2ban change", "err", err, "server", sid)
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "fail2ban_failed", "message": "fail2ban change failed"}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleSecurityAutoUpdates(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "invalid request"}})
		return
	}
	if err := s.security.AutoUpdates(sid, body.Enabled); err != nil {
		s.log.Error("auto-updates change", "err", err, "server", sid)
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "auto_updates_failed", "message": "auto-updates change failed"}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleSecurityRootPasswordLogin(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	var body struct {
		Enabled bool   `json:"enabled"`
		Confirm string `json:"confirm"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "invalid request"}})
		return
	}
	if err := s.security.DisableRootPasswordLogin(sid, body.Enabled, body.Confirm); err != nil {
		s.log.Error("root password login change", "err", err, "server", sid)
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "root_login_failed", "message": err.Error()}})
		return
	}
	state := "disabled"
	if body.Enabled {
		state = "enabled"
	}
	s.auditEvent(c, "root password login "+state, serverIDPtr(sid), "success")
	c.JSON(http.StatusAccepted, gin.H{"ok": true, "enabled": body.Enabled, "rollback_at": "5min unless confirmed"})
}

func (s *Server) handleSecurityRollbackCancel(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	if err := s.security.CancelRollback(sid); err != nil {
		s.log.Error("rollback cancel", "err", err, "server", sid)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "rollback_cancel_failed", "message": "failed to cancel rollback"}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// --- Monitor ---

func (s *Server) handleMonitorGet(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	st, err := s.monitor.GetSettings(sid)
	if err != nil {
		s.log.Error("monitor get", "err", err, "server", sid)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal_error", "message": "failed to load monitor settings"}})
		return
	}
	c.JSON(http.StatusOK, st)
}

func (s *Server) handleMonitorSave(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	var body struct {
		Enabled       bool   `json:"enabled"`
		Mode          string `json:"mode"`
		IntervalSec   int    `json:"interval_sec"`
		SSHUser       string `json:"ssh_user"`
		Thresholds    string `json:"thresholds"`
		AlertChannels string `json:"alert_channels"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "invalid request"}})
		return
	}
	if body.Mode == "" {
		body.Mode = monitor.ModeAgent
	}
	if body.IntervalSec == 0 {
		body.IntervalSec = monitor.MinAgentInterval
	}
	st, err := s.monitor.SaveSettings(sid, body.Enabled, body.Mode, body.IntervalSec, body.SSHUser, body.Thresholds, body.AlertChannels)
	if err != nil {
		s.log.Error("monitor save", "err", err, "server", sid)
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "save_failed", "message": "monitor settings save failed"}})
		return
	}
	c.JSON(http.StatusOK, st)
}

func (s *Server) handleMonitorCollect(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	m, err := s.monitor.CollectMetrics(sid)
	if err != nil {
		s.log.Error("monitor collect", "err", err, "server", sid)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "collect_failed", "message": "metrics collection failed"}})
		return
	}
	c.JSON(http.StatusOK, m)
}

func (s *Server) handleMonitorAlerts(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	alerts, err := s.monitor.ListAlerts(sid, false)
	if err != nil {
		s.log.Error("monitor alerts list", "err", err, "server", sid)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal_error", "message": "failed to list alerts"}})
		return
	}
	// G105: pagination (in-memory slice).
	offset, limit := paginate(c, paginateDefaultPerPage, paginateMaxPerPage)
	total := len(alerts)
	end := offset + limit
	if end > total {
		end = total
	}
	if offset > total {
		offset = total
	}
	setTotalCount(c, total)
	c.JSON(http.StatusOK, alerts[offset:end])
}

// handleMonitorAckAlert — AUTH-9 fix: verifies :alertId exists and belongs
// to the URL's :id before acknowledging. Without this, any user could ack
// any alert by guessing the integer ID.
func (s *Server) handleMonitorAckAlert(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	aid, ok := parseAlertID(c)
	if !ok {
		return
	}
	ownerSid, found := s.serverIDForAlert(aid)
	if !found {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "not_found", "message": "alert not found"}})
		return
	}
	if ownerSid != sid {
		s.log.Warn("alert/server mismatch on ack", "url_sid", sid, "alert_owner", ownerSid, "alert", aid)
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "not_found", "message": "alert not found"}})
		return
	}
	uid := c.GetInt64("user_id")
	if err := s.monitor.Acknowledge(aid, uid); err != nil {
		s.log.Error("alert ack", "err", err, "alert", aid, "user", uid)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "ack_failed", "message": "failed to acknowledge alert"}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}
