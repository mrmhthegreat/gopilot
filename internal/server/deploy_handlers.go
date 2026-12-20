package server

// m4_handlers.go: HTTP handlers for deployments.

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/mrmhthegreat/gopilot/internal/auth"
	"github.com/mrmhthegreat/gopilot/internal/deploy"
	"github.com/mrmhthegreat/gopilot/internal/notify"
	"github.com/mrmhthegreat/gopilot/internal/vault"
	"github.com/mrmhthegreat/gopilot/web"
)

// SetDeployService wires the deploy service.
func (s *Server) SetDeployService(deploySvc *deploy.Service) {
	s.deploy = deploySvc
}

// registerDeployRoutes adds the deploy routes.
func (s *Server) registerDeployRoutes(r *gin.Engine) {
	if s.deploy == nil {
		return
	}

	// Projects (Admin/Developer read; Admin create/delete).
	// AUTH-12: requireServerAccess gates the group; requireServerRole checks
	// the effective role. API tokens pass requireScope: reads need
	// deploy:read, writes deploy:write (in addition to the role checks).
	projects := r.Group("/api/servers/:id/projects", s.requireAuth(), s.requireServerAccess(), s.requireScope("deploy:read"), s.requireProjectOnServer())
	projects.GET("", s.handleProjectsList)
	projects.POST("", s.requireScope("deploy:write"), s.requireServerRole(auth.RoleAdmin, auth.RoleDeveloper), s.handleProjectCreate)
	projects.GET("/:projectId", s.handleProjectGet)
	// Per-project settings (branch, start command).
	projects.PUT("/:projectId", s.requireScope("deploy:write"), s.requireServerRole(auth.RoleAdmin, auth.RoleDeveloper), s.handleProjectUpdate)
	projects.POST("/:projectId/delete", s.requireScope("deploy:write"), s.requireServerRole(auth.RoleAdmin), s.handleProjectDelete)
	projects.POST("/:projectId/deploy", s.requireScope("deploy:write"), s.requireServerRole(auth.RoleAdmin, auth.RoleDeveloper), s.handleProjectDeploy)
	projects.POST("/:projectId/rollback", s.requireScope("deploy:write"), s.requireServerRole(auth.RoleAdmin, auth.RoleDeveloper), s.handleProjectRollback)
	projects.GET("/:projectId/deployments", s.handleProjectDeployments)
	projects.GET("/:projectId/deployments/:deploymentId/log", s.handleProjectDeploymentLog)
	// Environment variable manager (vault-encrypted values).
	projects.GET("/:projectId/env", s.handleProjectEnvList)
	projects.PUT("/:projectId/env", s.requireScope("deploy:write"), s.requireServerRole(auth.RoleAdmin, auth.RoleDeveloper), s.handleProjectEnvSet)
	projects.DELETE("/:projectId/env/:name", s.requireScope("deploy:write"), s.requireServerRole(auth.RoleAdmin, auth.RoleDeveloper), s.handleProjectEnvDelete)
	// Deploy keys for private repos (public half only is retrievable;
	// the private half is vault-sealed and never leaves the server).
	projects.GET("/:projectId/deploy-key", s.handleProjectDeployKeyGet)
	projects.POST("/:projectId/deploy-key", s.requireScope("deploy:write"), s.requireServerRole(auth.RoleAdmin, auth.RoleDeveloper), s.handleProjectDeployKeyGenerate)
	// Webhook secret setup (H-02 fix: vault-encrypted envelope; plaintext
	// is returned exactly once and never stored).
	projects.POST("/:projectId/webhook/setup", s.requireScope("deploy:write"), s.requireServerRole(auth.RoleAdmin, auth.RoleDeveloper), s.handleProjectWebhookSetup)

	// Zip upload.
	projects.POST("/:projectId/upload", s.requireScope("deploy:write"), s.requireServerRole(auth.RoleAdmin, auth.RoleDeveloper), s.handleProjectUpload)

	// Public GitHub webhook (H-01/H-04 fix): deliberately OUTSIDE the
	// requireAuth group — GitHub calls it unauthenticated; the HMAC-SHA256
	// signature (verified with the vault-decrypted per-project secret) is
	// the authentication. CSRF-exempt via middleware.go (CSRF-3).
	r.POST("/api/servers/:id/projects/:projectId/webhook", s.handleProjectWebhook)

	// Web UI. AUTH-12: the projects page is gated by server access.
	r.GET("/servers/:id/projects", s.requireAuth(), s.requireServerAccess(), s.handleProjectsPage)
}

// requireProjectOnServer rejects a project id that belongs to a different
// server than the one in the URL. Access is granted per server, so without
// this check access to one server would reach the projects of all of them.
func (s *Server) requireProjectOnServer() gin.HandlerFunc {
	return func(c *gin.Context) {
		raw := c.Param("projectId")
		if raw == "" {
			return
		}
		notFound := func() {
			c.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "not_found", "message": "project not found"}})
		}
		pid, err := strconv.ParseInt(raw, 10, 64)
		sid, ok := parseServerIDParam(c)
		if err != nil || !ok {
			notFound()
			return
		}
		p, err := s.deploy.Get(pid)
		if err != nil {
			s.log.Error("project lookup", "err", err, "project", pid)
			c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal_error", "message": "cannot load the project"}})
			return
		}
		if p == nil || p.ServerID != sid {
			notFound()
		}
	}
}

func parseServerIDParam(c *gin.Context) (int64, bool) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	return id, err == nil
}

// --- Projects ---

func (s *Server) handleProjectsList(c *gin.Context) {
	sid, _ := strconv.ParseInt(c.Param("id"), 10, 64)
	projects, err := s.deploy.List(sid)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"message": err.Error()}})
		return
	}
	// G105: pagination (in-memory slice).
	offset, limit := paginate(c, paginateDefaultPerPage, paginateMaxPerPage)
	total := len(projects)
	end := offset + limit
	if end > total {
		end = total
	}
	if offset > total {
		offset = total
	}
	setTotalCount(c, total)
	c.JSON(http.StatusOK, projects[offset:end])
}

func (s *Server) handleProjectCreate(c *gin.Context) {
	sid, _ := strconv.ParseInt(c.Param("id"), 10, 64)
	var req deploy.CreateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"message": err.Error()}})
		return
	}
	req.ServerID = sid
	p, err := s.deploy.Create(req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "create_failed", "message": err.Error()}})
		return
	}
	c.JSON(http.StatusCreated, p)
}

func (s *Server) handleProjectGet(c *gin.Context) {
	pid, _ := strconv.ParseInt(c.Param("projectId"), 10, 64)
	p, err := s.deploy.Get(pid)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"message": err.Error()}})
		return
	}
	if p == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "not_found"}})
		return
	}
	c.JSON(http.StatusOK, p)
}

func (s *Server) handleProjectDelete(c *gin.Context) {
	pid, _ := strconv.ParseInt(c.Param("projectId"), 10, 64)
	var body struct {
		Confirm string `json:"confirm" binding:"required"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"message": err.Error()}})
		return
	}
	if err := s.deploy.Delete(pid, body.Confirm); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "delete_failed", "message": err.Error()}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleProjectDeploy(c *gin.Context) {
	pid, _ := strconv.ParseInt(c.Param("projectId"), 10, 64)
	uid := c.GetInt64("user_id")
	// Optional commit pin: {"commit": "<sha>"} deploys that exact
	// commit instead of the branch head.
	var body struct {
		Commit string `json:"commit"`
	}
	_ = c.ShouldBindJSON(&body)
	// v0.1.1: deploys run IN THE BACKGROUND. A build can take minutes;
	// holding the HTTP request open the whole time caused timeouts and
	// duplicate clicks. The UI follows progress on the deployment log
	// endpoint and the notification bus, and sees the final status on
	// the deployment row.
	dep, err := s.deploy.StartDeploy(pid, "user:"+strconv.FormatInt(uid, 10), c.ClientIP(), body.Commit)
	if err != nil {
		s.publishDeploy(pid, "failed", err.Error())
		s.auditEvent(c, "deploy of project "+strconv.FormatInt(pid, 10)+" FAILED: "+err.Error(), nil, "failure")
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "deploy_failed", "message": err.Error()}})
		return
	}
	s.auditEvent(c, "deploy of project "+strconv.FormatInt(pid, 10)+" started (release "+dep.Release+")", nil, "success")
	c.JSON(http.StatusAccepted, gin.H{"id": dep.ID, "status": dep.Status, "release": dep.Release, "log": "/api/servers/" + c.Param("id") + "/projects/" + c.Param("projectId") + "/deployments/" + strconv.FormatInt(dep.ID, 10) + "/log"})
}

// handleProjectDeploymentLog streams the live/persisted step log of one
// deployment. While the deploy runs, this returns the in-memory lines; once
// finished, the persisted log from the deployments row.
func (s *Server) handleProjectDeploymentLog(c *gin.Context) {
	pid, err := strconv.ParseInt(c.Param("projectId"), 10, 64)
	if err != nil || pid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_project_id"}})
		return
	}
	depID, err := strconv.ParseInt(c.Param("deploymentId"), 10, 64)
	if err != nil || depID <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_deployment_id"}})
		return
	}
	logText, err := s.deploy.DeploymentLog(pid, depID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "log_failed", "message": err.Error()}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"log": logText})
}

// handleProjectUpdate — POST branch / start command changes.
func (s *Server) handleProjectUpdate(c *gin.Context) {
	pid, err := strconv.ParseInt(c.Param("projectId"), 10, 64)
	if err != nil || pid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_project_id"}})
		return
	}
	var body struct {
		Branch       *string `json:"branch"`
		StartCommand *string `json:"start_command"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || (body.Branch == nil && body.StartCommand == nil) {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "provide branch and/or start_command"}})
		return
	}
	p, err := s.deploy.UpdateSettings(pid, body.Branch, body.StartCommand)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "update_failed", "message": err.Error()}})
		return
	}
	s.auditEvent(c, "updated project "+strconv.FormatInt(pid, 10), nil, "success")
	c.JSON(http.StatusOK, p)
}

// --- Environment variable manager (vault-encrypted values) ---

// handleProjectEnvList returns the env var NAMES for a project. Values are
// never listed: the plaintext exists only transiently during a deploy.
func (s *Server) handleProjectEnvList(c *gin.Context) {
	pid, err := strconv.ParseInt(c.Param("projectId"), 10, 64)
	if err != nil || pid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_project_id"}})
		return
	}
	vars, err := s.deploy.ListEnvVars(pid)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"message": "failed to list env vars"}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"vars": vars})
}

// handleProjectEnvSet stores (or replaces) one vault-encrypted env var.
func (s *Server) handleProjectEnvSet(c *gin.Context) {
	pid, err := strconv.ParseInt(c.Param("projectId"), 10, 64)
	if err != nil || pid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_project_id"}})
		return
	}
	var body struct {
		Name  string `json:"name" binding:"required"`
		Value string `json:"value" binding:"required"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "name and value are required"}})
		return
	}
	if err := s.deploy.SetEnvVar(pid, body.Name, body.Value); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "set_failed", "message": err.Error()}})
		return
	}
	s.auditEvent(c, "set env var "+body.Name+" on project "+strconv.FormatInt(pid, 10), nil, "success")
	c.JSON(http.StatusOK, gin.H{"ok": true, "name": body.Name})
}

// handleProjectEnvDelete removes one env var.
func (s *Server) handleProjectEnvDelete(c *gin.Context) {
	pid, err := strconv.ParseInt(c.Param("projectId"), 10, 64)
	if err != nil || pid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_project_id"}})
		return
	}
	name := c.Param("name")
	if err := s.deploy.DeleteEnvVar(pid, name); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"message": "failed to delete env var"}})
		return
	}
	s.auditEvent(c, "deleted env var "+name+" on project "+strconv.FormatInt(pid, 10), nil, "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// --- Deploy keys (private repos) ---

// handleProjectDeployKeyGet returns the PUBLIC half of the deploy key
// (authorized_keys format) so the operator can paste it into GitHub/GitLab.
func (s *Server) handleProjectDeployKeyGet(c *gin.Context) {
	pid, err := strconv.ParseInt(c.Param("projectId"), 10, 64)
	if err != nil || pid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_project_id"}})
		return
	}
	pub, err := s.deploy.DeployKeyPublic(pid)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"message": "failed to load deploy key"}})
		return
	}
	if pub == "" {
		c.JSON(http.StatusOK, gin.H{"public_key": "", "message": "no deploy key yet; POST to generate one"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"public_key": pub})
}

// handleProjectDeployKeyGenerate creates (or rotates) the ed25519 deploy
// keypair. The public key is returned; the private half is vault-sealed.
func (s *Server) handleProjectDeployKeyGenerate(c *gin.Context) {
	pid, err := strconv.ParseInt(c.Param("projectId"), 10, 64)
	if err != nil || pid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_project_id"}})
		return
	}
	pub, err := s.deploy.GenerateDeployKey(pid)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "generate_failed", "message": err.Error()}})
		return
	}
	s.auditEvent(c, "rotated deploy key on project "+strconv.FormatInt(pid, 10), nil, "success")
	c.JSON(http.StatusOK, gin.H{"public_key": pub, "instructions": "add this key to your repository's deploy keys (read-only is enough for cloning)"})
}

func (s *Server) handleProjectRollback(c *gin.Context) {
	pid, _ := strconv.ParseInt(c.Param("projectId"), 10, 64)
	uid := c.GetInt64("user_id")
	dep, err := s.deploy.Rollback(pid, "user:"+strconv.FormatInt(uid, 10))
	if err != nil {
		s.auditEvent(c, "rollback of project "+strconv.FormatInt(pid, 10)+" FAILED: "+err.Error(), nil, "failure")
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "rollback_failed", "message": err.Error()}})
		return
	}
	s.publishDeploy(pid, dep.Status, "rollback finished")
	s.auditEvent(c, "rollback of project "+strconv.FormatInt(pid, 10)+" completed", nil, "success")
	c.JSON(http.StatusAccepted, dep)
}

// publishDeploy pushes a deploy status event onto the live notification bus
// (the notifications WebSocket streams it to every open browser).
func (s *Server) publishDeploy(projectID int64, status, message string) {
	if s.bus == nil {
		return
	}
	var sid int64
	_ = s.db.QueryRow(`SELECT server_id FROM projects WHERE id = ?`, projectID).Scan(&sid)
	sev := "info"
	if status == "failed" || status == "rolled_back" {
		sev = "warning"
	}
	s.bus.Publish(notify.Event{
		Type: notify.EventDeployStatus, ServerID: sid, Severity: sev,
		Message: fmt.Sprintf("Project %d deploy: %s (%s)", projectID, status, message),
	})
}

func (s *Server) handleProjectDeployments(c *gin.Context) {
	pid, _ := strconv.ParseInt(c.Param("projectId"), 10, 64)
	deps, err := s.deploy.ListDeployments(pid)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"message": err.Error()}})
		return
	}
	c.JSON(http.StatusOK, deps)
}

// handleProjectWebhook handles GitHub webhook auto-deploy. This endpoint is
// PUBLIC (no JWT auth) but verifies the HMAC-SHA256 signature with the
// project's webhook secret.
//
// Fixes applied:
//   - H-01: route is exempted from CSRF in middleware.go (regex match).
//   - H-03: request body is limited to 10 MB via MaxBytesReader.
//   - OPS-3: deploy is triggered asynchronously so GitHub gets a fast 200.
func (s *Server) handleProjectWebhook(c *gin.Context) {
	pid, err := strconv.ParseInt(c.Param("projectId"), 10, 64)
	if err != nil || pid <= 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "not_found"}})
		return
	}
	p, err := s.deploy.Get(pid)
	if err != nil || p == nil || !p.WebhookEnabled {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "not_found"}})
		return
	}
	// H-03 fix: limit body size to 10 MB.
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 10<<20)
	secret, err := s.getWebhookSecret(pid)
	if err != nil {
		// H-19: log the details, return a generic message. Fail closed —
		// without the secret we cannot verify the HMAC signature.
		s.log.Error("webhook: cannot load secret", "err", err, "project_id", pid)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "webhook_secret_unavailable", "message": "webhook secret is unavailable"}})
		return
	}
	if secret == "" {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "no_webhook_secret"}})
		return
	}
	if err := deploy.VerifyWebhookSignature(c.Request, secret); err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": gin.H{"code": "signature_invalid"}})
		return
	}
	if !deploy.IsPushEvent(c.Request) {
		c.JSON(http.StatusOK, gin.H{"ok": true, "message": "ignored non-push event"})
		return
	}
	// BRANCH fix: a push on ANY branch used to trigger a deploy. Only a
	// push to the project's tracked branch deploys now; other pushes get
	// a 200 "ignored" so GitHub does not disable the webhook.
	var payload struct {
		Ref   string `json:"ref"`
		After string `json:"after"`
	}
	if err := c.ShouldBindJSON(&payload); err == nil {
		if !deploy.BranchMatches(payload.Ref, p.Branch) {
			c.JSON(http.StatusOK, gin.H{"ok": true, "message": "ignored push to " + payload.Ref + " (project tracks " + p.Branch + ")"})
			return
		}
	}
	// OPS-3 fix: trigger the deploy asynchronously and return 200 immediately.
	triggerIP := c.ClientIP()
	commit := ""
	if len(payload.After) >= 7 {
		commit = payload.After
	}
	if _, err := s.deploy.StartDeploy(pid, "webhook:"+triggerIP, triggerIP, commit); err != nil {
		s.log.Error("webhook deploy start", "err", err, "project_id", pid)
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "message": "deploy queued"})
}

// handleProjectUpload handles zip upload (safe extraction with zip-slip protection).
//
// Fixes applied:
//   - LEAK-3: body size limited to 100 MB.
//   - LEAK-5: uses os.MkdirTemp for a unique extraction dir + cleans up.
//   - OPS-4: no longer leaks the master FS path to the client.
func (s *Server) handleProjectUpload(c *gin.Context) {
	pid, err := strconv.ParseInt(c.Param("projectId"), 10, 64)
	if err != nil || pid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_project_id"}})
		return
	}
	p, err := s.deploy.Get(pid)
	if err != nil || p == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "not_found"}})
		return
	}
	// ParseMultipartForm's argument only limits memory use (the rest spills
	// to disk), so the body itself needs a hard cap.
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 100<<20)
	if err := c.Request.ParseMultipartForm(16 << 20); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"message": "upload too large or invalid"}})
		return
	}
	file, _, err := c.Request.FormFile("zip")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"message": "zip file required"}})
		return
	}
	defer file.Close()
	tmp, err := os.CreateTemp("", "gopilot-upload-*.zip")
	if err != nil {
		s.log.Error("upload tmp", "err", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"message": "upload failed"}})
		return
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, file); err != nil {
		s.log.Error("upload copy", "err", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"message": "upload failed"}})
		return
	}
	if err := tmp.Close(); err != nil {
		s.log.Error("upload close", "err", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"message": "upload failed"}})
		return
	}
	// LEAK-5 fix: unique extraction dir + cleanup.
	dest, err := os.MkdirTemp("", "gopilot-extract-*")
	if err != nil {
		s.log.Error("extract tmp", "err", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"message": "extract failed"}})
		return
	}
	defer os.RemoveAll(dest)
	if err := deploy.SafeExtract(tmp.Name(), dest); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "extract_failed", "message": err.Error()}})
		return
	}
	// OPS-4 fix: don't leak the FS path. Return a project-scoped upload ID.
	c.JSON(http.StatusOK, gin.H{"ok": true, "upload_id": strconv.FormatInt(pid, 10)})
}

// getWebhookSecret returns the plaintext webhook secret for a project.
//
// H-02 fix: the settings row holds a vault envelope
// ({"ct": b64, "n": b64, "wk": b64} — the same shape the TOTP encryptor
// adapter in cmd/master/helpers.go persists), which is decrypted here at
// verify time only. Legacy rows that still hold the raw plaintext (written
// by the pre-vault SetWebhookSecret) are transparently re-encrypted and
// saved back on first read when the vault is unsealed. When the vault is
// sealed we fail closed: we cannot decrypt envelopes, and we refuse to hand
// out a legacy plaintext row because that would silently keep the insecure
// format alive.
func (s *Server) getWebhookSecret(projectID int64) (string, error) {
	var stored string
	err := s.auth.DB().QueryRow(`SELECT value FROM settings WHERE key = ?`, deploy.WebhookSecretSettingsKey(projectID)).Scan(&stored)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read webhook secret settings row: %w", err)
	}
	if stored == "" {
		return "", nil
	}

	// Vault envelope? Same JSON layout as auth.decryptTOTPSecret: a map
	// with "ct" (ciphertext), "n" (nonce) and "wk" (wrapped data key),
	// all base64-encoded by encoding/json.
	var raw map[string]json.RawMessage
	if jsonErr := json.Unmarshal([]byte(stored), &raw); jsonErr == nil {
		if _, hasCT := raw["ct"]; hasCT {
			var ct, nonce, wk []byte
			if err := json.Unmarshal(raw["ct"], &ct); err != nil {
				return "", fmt.Errorf("parse webhook ct: %w", err)
			}
			if err := json.Unmarshal(raw["n"], &nonce); err != nil {
				return "", fmt.Errorf("parse webhook nonce: %w", err)
			}
			if err := json.Unmarshal(raw["wk"], &wk); err != nil {
				return "", fmt.Errorf("parse webhook wrapped key: %w", err)
			}
			pt, err := s.vault.Decrypt(&vault.EncryptedSecret{
				WrappedDataKey: wk,
				EncryptedValue: ct,
				Nonce:          nonce,
			})
			if err != nil {
				return "", fmt.Errorf("vault decrypt webhook secret: %w", err)
			}
			return string(pt), nil
		}
	}

	// Legacy plaintext row: re-encrypt with the vault (read -> encrypt ->
	// save back) when unsealed, otherwise fail closed.
	if s.vault.State() != vault.Unsealed {
		return "", errors.New("webhook secret is stored as legacy plaintext and the vault is sealed; unseal the vault so it can be migrated to a vault envelope")
	}
	es, err := s.vault.Encrypt([]byte(stored))
	if err != nil {
		return "", fmt.Errorf("vault encrypt legacy webhook secret: %w", err)
	}
	encJSON, err := json.Marshal(map[string][]byte{"ct": es.EncryptedValue, "n": es.Nonce, "wk": es.WrappedDataKey})
	if err != nil {
		return "", fmt.Errorf("encode migrated webhook envelope: %w", err)
	}
	if _, err := s.auth.DB().Exec(
		`INSERT OR REPLACE INTO settings (key, value, updated_at) VALUES (?, ?, ?)`,
		deploy.WebhookSecretSettingsKey(projectID), string(encJSON), time.Now(),
	); err != nil {
		return "", fmt.Errorf("persist migrated webhook secret: %w", err)
	}
	s.log.Info("webhook secret migrated from plaintext to vault envelope", "project_id", projectID)
	return stored, nil
}

// handleProjectWebhookSetup provisions (or rotates) a project's webhook
// secret. H-02 fix: the plaintext is vault-encrypted before it is stored —
// the settings table only ever sees the envelope {"ct","n","wk"}, and the
// projects row only sees the SHA-256 hash. The plaintext is returned exactly
// once ({"secret": ..., "note": "shown once"}) and never persisted.
//
// Body: {"generate": true} for a fresh 32-byte random secret
// (base64 RawURLEncoding), or {"secret": "..."} to install a caller-chosen
// secret. Requires admin or developer.
func (s *Server) handleProjectWebhookSetup(c *gin.Context) {
	pid, err := strconv.ParseInt(c.Param("projectId"), 10, 64)
	if err != nil || pid <= 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "not_found"}})
		return
	}
	p, err := s.deploy.Get(pid)
	if err != nil {
		s.log.Error("webhook setup: load project", "err", err, "project_id", pid)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"message": "internal error"}})
		return
	}
	if p == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "not_found"}})
		return
	}
	var req struct {
		Generate bool   `json:"generate"`
		Secret   string `json:"secret"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "invalid request"}})
		return
	}
	secret := req.Secret
	if req.Generate {
		b := make([]byte, 32)
		if _, err := readRandom(b); err != nil {
			s.log.Error("webhook setup: rng", "err", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal_error", "message": "cannot generate secret"}})
			return
		}
		secret = base64.RawURLEncoding.EncodeToString(b)
	}
	if secret == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "provide generate=true or a non-empty secret"}})
		return
	}
	// Fail closed when the vault is sealed (the sealed-gate middleware
	// already returns 503 for API routes, but be explicit here too).
	if s.vault.State() != vault.Unsealed {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": gin.H{"code": "vault_sealed", "message": "webhook secret setup requires an unsealed vault"}})
		return
	}
	es, err := s.vault.Encrypt([]byte(secret))
	if err != nil {
		s.log.Error("webhook setup: vault encrypt", "err", err, "project_id", pid)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal_error", "message": "cannot encrypt webhook secret", "correlation_id": correlationID()}})
		return
	}
	encJSON, err := json.Marshal(map[string][]byte{"ct": es.EncryptedValue, "n": es.Nonce, "wk": es.WrappedDataKey})
	if err != nil {
		s.log.Error("webhook setup: encode envelope", "err", err, "project_id", pid)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal_error", "message": "cannot encode webhook secret", "correlation_id": correlationID()}})
		return
	}
	if err := s.deploy.SetWebhookSecretVaulted(pid, secret, string(encJSON)); err != nil {
		s.log.Error("webhook setup: store secret", "err", err, "project_id", pid)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal_error", "message": "cannot store webhook secret", "correlation_id": correlationID()}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"secret": secret, "note": "shown once"})
}

// --- Web UI ---

func (s *Server) handleProjectsPage(c *gin.Context) {
	data := web.PageData{Title: "Deploy", Active: "projects", Page: "projects.html", Username: c.GetString("username"), Role: c.GetString("role"), CSRFToken: s.csrfTokenForRequest(c), Nonce: c.GetString("csp_nonce"), ServerID: c.Param("id")}
	s.renderPage(c, data)
}
