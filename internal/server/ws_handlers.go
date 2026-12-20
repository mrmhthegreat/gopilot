package server

// ws_handlers.go: WebSocket endpoints on :8443 for the web UI (G14, G15,
// G16, G18).
//
// Endpoints:
//   GET /ws/deploy/:projectId     live deploy progress (polls deployments table)
//   GET /ws/metrics/:serverId     live metrics push (polls monitor.CollectMetrics)
//   GET /ws/notifications         heartbeat feed (real impl would subscribe to events)
//   GET /ws/terminal/:serverId    live PTY terminal (admin + one-time 2FA ticket;
//                                 the handler lives in terminal_ws.go)
//
// Auth: the JWT is read from the gopilot_session cookie or the
// ?access_token=<jwt> query param (the latter is needed because browsers can't
// set Authorization headers on WebSocket handshakes). If the token is missing
// or invalid, the upgrade is refused with 401.
//
// Liveness: a ping/pong cycle (30s ping, 90s pong wait) keeps proxies from
// killing idle connections, mirroring the agent ws (LEAK-1). Inbound messages
// are size-limited to 1 MiB; the first three endpoints are push-only (the
// terminal one processes typed input/resize/ping messages).

import (
	"database/sql"

	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"

	"github.com/mrmhthegreat/gopilot/internal/auth"
	"github.com/mrmhthegreat/gopilot/internal/notify"
)

// wsUpgrader is the shared upgrader for the four UI WebSocket endpoints.
//
// CheckOrigin now actually CHECKS the Origin header instead of returning
// true unconditionally. The old "CSP protects us" argument was wrong: CSP
// is enforced by the VICTIM's browser on the VICTIM's pages — an attacker's
// page is free to open WebSockets anywhere, and SameSite=Strict only
// protects cookie-based auth. These endpoints ride a JWT that can also be
// passed via ?access_token, and /ws/terminal is a ROOT SHELL, so a
// cross-site WebSocket hijack (CSWSH) is game over.
//
// Policy:
//   - Origin present (browser): accepted only if its host matches the
//     request's Host — i.e. the connection is same-origin.
//   - Origin absent (curl, wscat, the Go client): accepted — non-browser
//     clients never send Origin, and they still need the JWT.
var wsUpgrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 4096,
	CheckOrigin: func(r *http.Request) bool {
		origin := r.Header.Get("Origin")
		if origin == "" {
			return true // non-browser client (no Origin header) — JWT still required
		}
		u, err := url.Parse(origin)
		if err != nil {
			return false
		}
		// Same-origin: the browser only knows how to reach this server via
		// the host it's currently browsing.
		return u.Host == r.Host
	},
}

// ws liveness constants — mirror the agent ws for consistency.
const (
	wsUIReadLimit  = 1 << 20 // 1 MiB
	wsUIPongWait   = 90 * time.Second
	wsUIPingPeriod = 30 * time.Second
	wsUIWriteWait  = 10 * time.Second
)

// registerWSRoutes wires the four UI WebSocket endpoints onto the router.
// All four require JWT auth (via cookie or ?access_token query param); the
// terminal endpoint additionally requires the admin role (requireRole reads
// the claims set by requireWSAuth).
func (s *Server) registerWSRoutes(r *gin.Engine) {
	ws := r.Group("", s.requireWSAuth())
	ws.GET("/ws/deploy/:projectId", s.handleWSDeploy)
	ws.GET("/ws/metrics/:serverId", s.handleWSMetrics)
	ws.GET("/ws/notifications", s.handleWSNotifications)
	ws.GET("/ws/terminal/:serverId", s.requireRole(auth.RoleAdmin), s.handleWSTerminal)
}

// requireWSAuth authenticates the WebSocket handshake. Browsers cannot attach
// Authorization headers to ws:// upgrades, so we accept the JWT from either
// the cookie (preferred) or a ?access_token query parameter.
func (s *Server) requireWSAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		token := s.extractToken(c)
		if token == "" {
			if q := c.Query("access_token"); q != "" {
				token = q
			}
		}
		if token == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": gin.H{
				"code": "unauthorized", "message": "authentication required",
			}})
			return
		}
		claims, err := s.jwt.VerifyAccessToken(token)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": gin.H{
				"code": "unauthorized", "message": "invalid or expired token",
			}})
			return
		}
		c.Set("user_id", claims.UserID)
		c.Set("username", claims.Username)
		c.Set("role", claims.Role)
		c.Set("jwt_id", claims.ID)
		c.Next()
	}
}

// wsUpgrade performs the upgrade and installs the standard read-limit /
// pong-handler / ping-writer liveness plumbing. Returns the conn + a cleanup
// function the caller must defer.
func wsUpgrade(c *gin.Context) (*websocket.Conn, bool) {
	ws, err := wsUpgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		// Upgrade already wrote an error response; nothing more to do.
		return nil, false
	}
	ws.SetReadLimit(wsUIReadLimit)
	ws.SetReadDeadline(time.Now().Add(wsUIPongWait))
	ws.SetPongHandler(func(string) error {
		ws.SetReadDeadline(time.Now().Add(wsUIPongWait))
		return nil
	})
	return ws, true
}

// wsPingLoop runs in a goroutine, sending periodic pings to keep the
// connection alive through proxies. Stops when either the ping write fails,
// the done channel closes, or the conn is closed.
func wsPingLoop(ws *websocket.Conn, done <-chan struct{}) {
	ticker := time.NewTicker(wsUIPingPeriod)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			ws.SetWriteDeadline(time.Now().Add(wsUIWriteWait))
			if err := ws.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		case <-done:
			return
		}
	}
}

// wsWriteJSON sends a JSON message with a write deadline. Returns the error
// from the write (a deadline error means the client is gone).
func wsWriteJSON(ws *websocket.Conn, v any) error {
	ws.SetWriteDeadline(time.Now().Add(wsUIWriteWait))
	return ws.WriteJSON(v)
}

// --- /ws/deploy/:projectId ---

// handleWSDeploy polls the latest deployment for a project every 2s and
// pushes {status, log_line} messages. Closes when the deployment reaches a
// terminal state (success | failed | rolled_back) or after 10 minutes.
func (s *Server) handleWSDeploy(c *gin.Context) {
	pid, err := strconv.ParseInt(c.Param("projectId"), 10, 64)
	if err != nil || pid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_project_id"}})
		return
	}
	var serverID int64
	if err := s.auth.DB().QueryRow(`SELECT server_id FROM projects WHERE id = ?`, pid).Scan(&serverID); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "not_found", "message": "project not found"}})
		return
	}
	if !s.canAccessServer(c, serverID) {
		return
	}
	ws, ok := wsUpgrade(c)
	if !ok {
		return
	}
	defer ws.Close()
	done := make(chan struct{})
	defer close(done)
	go wsPingLoop(ws, done)

	// Drain inbound messages so pong frames get processed; ignore their content.
	go func() {
		for {
			if _, _, err := ws.ReadMessage(); err != nil {
				return
			}
		}
	}()

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	deadline := time.NewTimer(10 * time.Minute)
	defer ticker.Stop()
	var lastStatus string
	var lastLog string
	for {
		select {
		case <-ticker.C:
			status, logMsg, err := s.latestDeployment(pid)
			if err != nil {
				_ = wsWriteJSON(ws, gin.H{"error": "lookup_failed", "message": "deployment lookup failed"})
				return
			}
			if status != lastStatus || logMsg != lastLog {
				lastStatus = status
				lastLog = logMsg
				if err := wsWriteJSON(ws, gin.H{"status": status, "log_line": logMsg}); err != nil {
					return
				}
			}
			if isTerminalDeploy(status) {
				_ = wsWriteJSON(ws, gin.H{"status": status, "log_line": logMsg, "terminal": true})
				return
			}
		case <-deadline.C:
			_ = wsWriteJSON(ws, gin.H{"error": "timeout", "message": "10 minute limit reached"})
			return
		case <-done:
			return
		}
	}
}

// latestDeployment returns the status + log_path of the most recent deployment
// for the project.
func (s *Server) latestDeployment(projectID int64) (status, logMsg string, err error) {
	var s2, l sql.NullString
	err = s.db.QueryRow(
		`SELECT status, log_path FROM deployments WHERE project_id = ? ORDER BY started_at DESC LIMIT 1`,
		projectID,
	).Scan(&s2, &l)
	if errors.Is(err, sql.ErrNoRows) {
		return "pending", "", nil
	}
	if err != nil {
		return "", "", err
	}
	return s2.String, l.String, nil
}

// isTerminalDeploy returns true for statuses that won't change anymore.
func isTerminalDeploy(status string) bool {
	switch status {
	case "success", "failed", "rolled_back":
		return true
	}
	return false
}

// --- /ws/metrics/:serverId ---

// handleWSMetrics pushes monitor.CollectMetrics() output every 10s. Closes on
// client disconnect or after 1 hour.
func (s *Server) handleWSMetrics(c *gin.Context) {
	sid, err := strconv.ParseInt(c.Param("serverId"), 10, 64)
	if err != nil || sid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_server_id"}})
		return
	}
	if !s.canAccessServer(c, sid) {
		return
	}
	if s.monitor == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": gin.H{"code": "monitor_unavailable"}})
		return
	}
	ws, ok := wsUpgrade(c)
	if !ok {
		return
	}
	defer ws.Close()
	done := make(chan struct{})
	defer close(done)
	go wsPingLoop(ws, done)

	go func() {
		for {
			if _, _, err := ws.ReadMessage(); err != nil {
				return
			}
		}
	}()

	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	deadline := time.NewTimer(time.Hour)
	defer deadline.Stop()
	// Push an immediate first sample so the UI doesn't wait 10s for data.
	if m, err := s.monitor.CollectMetrics(sid); err == nil {
		_ = wsWriteJSON(ws, m)
	}
	for {
		select {
		case <-ticker.C:
			m, err := s.monitor.CollectMetrics(sid)
			if err != nil {
				_ = wsWriteJSON(ws, gin.H{"error": "collect_failed", "message": err.Error()})
				continue
			}
			if err := wsWriteJSON(ws, m); err != nil {
				return
			}
		case <-deadline.C:
			_ = wsWriteJSON(ws, gin.H{"error": "timeout", "message": "1 hour limit reached"})
			return
		case <-done:
			return
		}
	}
}

// --- /ws/notifications ---

// handleWSNotifications is the live notification feed. It subscribes to the
// shared event bus and streams REAL events — alerts, server online/offline
// transitions, deploy status changes, backup completions, SSL renewals —
// to the browser, plus a heartbeat every 30s so the UI can show liveness.
// (The old implementation sent only the heartbeat.)
func (s *Server) handleWSNotifications(c *gin.Context) {
	ws, ok := wsUpgrade(c)
	if !ok {
		return
	}
	defer ws.Close()
	done := make(chan struct{})
	defer close(done)
	go wsPingLoop(ws, done)

	go func() {
		for {
			if _, _, err := ws.ReadMessage(); err != nil {
				return
			}
		}
	}()

	// Initial hello so the UI knows the socket is up.
	_ = wsWriteJSON(ws, gin.H{"type": "hello", "ts": time.Now().Unix()})

	// Subscribe to the real event feed (if wired).
	var events <-chan notify.Event
	var cancelSub func()
	if s.bus != nil {
		events, cancelSub = s.bus.Subscribe(128)
		defer cancelSub()
	}

	heartbeat := time.NewTicker(30 * time.Second)
	defer heartbeat.Stop()
	for {
		select {
		case <-heartbeat.C:
			if err := wsWriteJSON(ws, gin.H{"type": "heartbeat", "ts": time.Now().Unix()}); err != nil {
				return
			}
		case evt, open := <-events:
			if !open {
				events = nil
				continue
			}
			// Access can change while the socket is open, so look it up
			// per event. Events without a server go to admins only.
			if ids, all, err := s.accessibleServers(c); err != nil || (!all && !ids[evt.ServerID]) {
				continue
			}
			if err := wsWriteJSON(ws, evt); err != nil {
				return
			}
		case <-done:
			return
		}
	}
}
