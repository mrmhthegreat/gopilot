package server

// infra_ext_handlers.go: handlers for the routes added with the file-manager
// upgrade (mkdir/rename/upload/download), backup file listing, cron toggle,
// per-instance database management, and monitor history.

import (
	"encoding/base64"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
)

// --- Files: mkdir / rename / upload / download ---

func (s *Server) handleFilesMkdir(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	var body struct {
		Path string `json:"path" binding:"required"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "path required"}})
		return
	}
	if err := s.files.Mkdir(sid, body.Path); err != nil {
		s.log.Error("files mkdir", "err", err, "server", sid, "path", body.Path)
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "mkdir_failed", "message": err.Error()}})
		return
	}
	s.auditEvent(c, "file manager: created directory "+body.Path, serverIDPtr(sid), "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleFilesRename(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	var body struct {
		From string `json:"from" binding:"required"`
		To   string `json:"to" binding:"required"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "from and to required"}})
		return
	}
	if err := s.files.Rename(sid, body.From, body.To); err != nil {
		s.log.Error("files rename", "err", err, "server", sid, "from", body.From, "to", body.To)
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "rename_failed", "message": err.Error()}})
		return
	}
	s.auditEvent(c, "file manager: renamed "+body.From+" to "+body.To, serverIDPtr(sid), "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleFilesUpload(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	var body struct {
		Path       string `json:"path" binding:"required"`
		ContentB64 string `json:"content_b64" binding:"required"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "path and content_b64 required"}})
		return
	}
	if _, err := base64.StdEncoding.DecodeString(body.ContentB64); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "content_b64 is not valid base64"}})
		return
	}
	if err := s.files.Upload(sid, body.Path, body.ContentB64); err != nil {
		s.log.Error("files upload", "err", err, "server", sid, "path", body.Path)
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "upload_failed", "message": err.Error()}})
		return
	}
	s.auditEvent(c, "file manager: uploaded "+body.Path, serverIDPtr(sid), "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// handleFilesDownload streams a file back to the browser, decoding the
// agent's base64 payload and letting the client save it.
func (s *Server) handleFilesDownload(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	path := c.Query("path")
	res, err := s.files.Download(sid, path)
	if err != nil {
		s.log.Error("files download", "err", err, "server", sid, "path", path)
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "download_failed", "message": err.Error()}})
		return
	}
	content, err := base64.StdEncoding.DecodeString(res.ContentB64)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "decode_failed"}})
		return
	}
	s.auditEvent(c, "file manager: downloaded "+path, serverIDPtr(sid), "success")
	c.Data(http.StatusOK, "application/octet-stream", content)
}

// --- Backups: file listing ---

func (s *Server) handleBackupFilesList(c *gin.Context) {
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
	files, err := s.backup.Files(bid)
	if err != nil {
		s.log.Error("backup files list", "err", err, "backup", bid)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal_error", "message": "failed to list backup files"}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"backup_id": bid, "server_id": ownerSid, "files": files})
}

// --- Cron: toggle ---

func (s *Server) handleCronToggle(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	jid, ok := parseJobID(c)
	if !ok {
		return
	}
	ownerSid, found := s.serverIDForCronJob(jid)
	if !found || ownerSid != sid {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "not_found", "message": "cron job not found"}})
		return
	}
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "enabled required"}})
		return
	}
	if err := s.cron.Toggle(jid, body.Enabled); err != nil {
		s.log.Error("cron toggle", "err", err, "job", jid)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "toggle_failed", "message": "toggle failed"}})
		return
	}
	state := "enabled"
	if !body.Enabled {
		state = "disabled"
	}
	s.auditEvent(c, "cron job "+strconv.FormatInt(jid, 10)+" "+state, serverIDPtr(sid), "success")
	c.JSON(http.StatusOK, gin.H{"ok": true, "enabled": body.Enabled})
}

// --- Databases: instances ---

// handleDBListInstances returns the per-project databases of a DB server
// (AUTH-11: the :dbId must belong to the URL's server).
func (s *Server) handleDBListInstances(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	dbID, ok := parseDBID(c)
	if !ok {
		return
	}
	ownerSid, found := s.serverIDForDatabase(dbID)
	if !found || ownerSid != sid {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "not_found", "message": "database not found"}})
		return
	}
	instances, err := s.database.ListInstances(dbID)
	if err != nil {
		s.log.Error("db instances list", "err", err, "db", dbID)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal_error", "message": "failed to list instances"}})
		return
	}
	c.JSON(http.StatusOK, instances)
}

// handleDBDeleteInstance drops an individual PostgreSQL database + user via
// the agent and removes the record. Other engines surface the agent's
// honest not-implemented error.
func (s *Server) handleDBDeleteInstance(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	dbID, ok := parseDBID(c)
	if !ok {
		return
	}
	instanceID, err := strconv.ParseInt(c.Param("instanceId"), 10, 64)
	if err != nil || instanceID <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_instance_id"}})
		return
	}
	ownerSid, found := s.serverIDForDatabase(dbID)
	if !found || ownerSid != sid {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "not_found", "message": "database not found"}})
		return
	}
	var body struct {
		Confirm string `json:"confirm" binding:"required"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "confirm required (YES)"}})
		return
	}
	if err := s.database.DeleteInstance(dbID, instanceID, body.Confirm); err != nil {
		s.log.Error("db instance delete", "err", err, "db", dbID, "instance", instanceID)
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "delete_failed", "message": err.Error()}})
		return
	}
	s.auditEvent(c, "database instance "+strconv.FormatInt(instanceID, 10)+" dropped", serverIDPtr(sid), "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// --- Monitor: history ---

// handleMonitorHistory returns stored metric samples so the monitor page's
// charts start populated instead of empty.
func (s *Server) handleMonitorHistory(c *gin.Context) {
	sid, ok := parseServerID(c)
	if !ok {
		return
	}
	hours := 2
	if h := c.Query("hours"); h != "" {
		if v, err := strconv.Atoi(h); err == nil && v > 0 {
			hours = v
		}
	}
	samples, err := s.monitor.History(sid, hours)
	if err != nil {
		s.log.Error("monitor history", "err", err, "server", sid)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal_error", "message": "failed to load history"}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"samples": samples, "hours": hours})
}
