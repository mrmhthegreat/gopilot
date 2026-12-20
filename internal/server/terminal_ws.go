package server

// terminal_ws.go: the REAL web terminal (PTY) browser endpoint + the 2FA
// re-auth ticket flow (G16; docs/THREAT_MODEL.md section 6.3, docs/
// ARCHITECTURE.md section 8.4).
//
// Data path:
//
//      browser ──(input b64)──> GET /ws/terminal/:serverId?ticket=...  (:8443)
//                                         │
//                                         ├── terminal.input / terminal.resize commands
//                                         │     via the AgentHub (mTLS agent WS on :8444)
//                                         ▼
//                                    Agent PTY (internal/agent/actions_terminal.go)
//                                         │
//      terminal.output events ── hub.handleEvent ──> terminal.Router ──> browser
//
// Security (threat model 6.3 / R1):
//   - Admin-only (requireAuth + requireRole(RoleAdmin) on both endpoints).
//   - Terminal feature OFF by default; the WS endpoint 403s when disabled.
//   - A one-time 2FA re-auth ticket (60s TTL, single-use, 32 hex chars) must
//     be obtained via POST /api/terminal/session and presented on the WS
//     handshake. 2FA-enabled admins must supply a valid, non-replayed TOTP
//     code to get one; admins with 2FA disabled still get a ticket (documented
//     below) — the session JWT + admin role is then the only gate.
//   - Hard session cap: 30 minutes. Idle timeout: 5 minutes. BOTH the
//     browser's keystrokes AND the PTY output reset the idle timer (we chose
//     the forgiving variant so a long-running command that produces output —
//     e.g. `tail -f` — does not kill an actively-watched session; the threat
//     model only requires that *some* idle cutoff exists).
//   - Max 1 concurrent terminal session per server (enforced atomically by
//     terminal.Router.Register).
//   - Fully audited: session start and end are recorded in the hash-chained
//     audit journal (s.audit — Journal.Record) with user, server, duration,
//     and recorded byte count.
//   - Recording: every output chunk is appended to the terminal Session's
//     Recording (10 MiB cap, drop-oldest) via the terminal Router + Manager.

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
)

// Terminal session limits (mirrored on the Agent side; see
// internal/agent/actions_terminal.go).
const (
	terminalTicketTTL   = 60 * time.Second // one-time 2FA re-auth ticket lifetime
	terminalIdleTimeout = 5 * time.Minute  // no input AND no output for this long -> close
	terminalHardCap     = 30 * time.Minute // absolute session lifetime cap
	terminalReadSlice   = 30 * time.Second // read-deadline slice (bounds idle-close latency)
	terminalMaxInputB64 = 96 * 1024        // max base64 input payload from the browser
	terminalMaxRowsCols = 500              // resize bound (matches the agent)
	terminalStartRows   = 24               // initial PTY size; the UI resizes right after
	terminalStartCols   = 80
)

// AgentCommander sends a typed command to the Agent managing the given server
// and returns the raw JSON result envelope. Implemented by the master's
// hubCommandAdapter (cmd/master/helpers.go) which signs + routes through the
// agenthub; fakes implement it in tests.
type AgentCommander interface {
	SendCommand(serverID int64, action string, params map[string]any) (string, error)
}

// --- 2FA re-auth tickets (threat model 6.3: fresh 2FA per session) ---

// terminalTicket is a single-use WS admission ticket bound to one admin + one
// server, valid for terminalTicketTTL.
type terminalTicket struct {
	serverID int64
	userID   int64
	expires  time.Time
}

// terminalTicketStore is an in-memory single-use ticket store.
type terminalTicketStore struct {
	mu      sync.Mutex
	tickets map[string]terminalTicket
}

func newTerminalTicketStore() *terminalTicketStore {
	return &terminalTicketStore{tickets: map[string]terminalTicket{}}
}

// issue mints a new single-use ticket (32 hex chars = 128 bits) bound to the
// admin + server, prunes expired entries, and returns the ticket value.
func (s *terminalTicketStore) issue(serverID, userID int64, ttl time.Duration) string {
	b := make([]byte, 16)
	if _, err := readRandom(b); err != nil {
		// crypto/rand never fails on Linux; keep a defensive fallback.
		panic("terminal ticket: entropy source failed: " + err.Error())
	}
	ticket := hexEncode(b)
	s.mu.Lock()
	defer s.mu.Unlock()
	// Prune expired tickets so the map cannot grow unboundedly.
	now := time.Now()
	for k, t := range s.tickets {
		if now.After(t.expires) {
			delete(s.tickets, k)
		}
	}
	s.tickets[ticket] = terminalTicket{serverID: serverID, userID: userID, expires: now.Add(ttl)}
	return ticket
}

// consume validates AND burns a ticket (single-use). The ticket must be
// unexpired and bound to the same server + user as the WS request.
func (s *terminalTicketStore) consume(ticket string, serverID, userID int64) bool {
	if len(ticket) < 16 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tickets[ticket]
	delete(s.tickets, ticket) // single-use: burn whether valid or not
	if !ok || time.Now().After(t.expires) || t.serverID != serverID || t.userID != userID {
		return false
	}
	return true
}

// --- POST /api/terminal/session (requireAuth + Admin) ---

// handleTerminalSession issues the one-time 2FA re-auth ticket required to
// open a terminal WebSocket.
//
// 2FA policy (documented): when the admin has 2FA enabled, a valid TOTP code
// must be supplied and is verified via auth.Service.VerifyTOTP (which also
// enforces timestep replay protection). When 2FA is DISABLED, the TOTP check
// is skipped but a ticket is still issued — an account without 2FA cannot be
// re-authenticated with a second factor by definition; the remaining gates
// (admin role, session JWT, enabled terminal, single-use ticket, audit trail)
// still apply. Enabling 2FA is strongly recommended for anyone allowed to
// use the terminal.
func (s *Server) handleTerminalSession(c *gin.Context) {
	if s.terminal == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": gin.H{"code": "terminal_unavailable", "message": "terminal service unavailable"}})
		return
	}
	var req struct {
		ServerID int64  `json:"server_id" binding:"required"`
		TOTPCode string `json:"totp_code"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.ServerID <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "server_id is required"}})
		return
	}
	if !s.terminal.Enabled() {
		c.JSON(http.StatusForbidden, gin.H{"error": gin.H{"code": "terminal_disabled", "message": "web terminal is disabled (enable in settings)"}})
		return
	}
	// Verify the server exists (fail fast with a precise error).
	if s.db == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": gin.H{"code": "db_unavailable", "message": "database not wired"}})
		return
	}
	var uuid string
	if err := s.db.QueryRow(`SELECT uuid FROM servers WHERE id = ?`, req.ServerID).Scan(&uuid); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "server_not_found", "message": "server not found"}})
		return
	}

	uid := c.GetInt64("user_id")
	user, err := s.auth.GetUserByID(uid)
	if err != nil || user == nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": gin.H{"code": "unauthorized", "message": "unknown user"}})
		return
	}
	if user.TOTPEnabled {
		if req.TOTPCode == "" {
			c.JSON(http.StatusUnauthorized, gin.H{"error": gin.H{"code": "totp_required", "message": "2FA code is required to start a terminal session"}})
			return
		}
		if err := s.auth.VerifyTOTP(uid, req.TOTPCode); err != nil {
			s.log.Warn("terminal 2FA re-auth failed", "user", user.Username, "server", req.ServerID, "ip", c.ClientIP())
			c.JSON(http.StatusUnauthorized, gin.H{"error": gin.H{"code": "totp_invalid", "message": "invalid 2FA code"}})
			return
		}
	}

	ticket := s.termTickets.issue(req.ServerID, uid, terminalTicketTTL)
	s.log.Info("terminal ticket issued", "user", user.Username, "server", req.ServerID, "ip", c.ClientIP())
	c.JSON(http.StatusOK, gin.H{"ticket": ticket, "expires_in": "60s"})
}

// --- GET /ws/terminal/:serverId?ticket=... ---

// termWSConn serializes writes to the browser WebSocket. The read loop (this
// handler), the ping loop, and the terminal Router (agent output) all write
// concurrently; gorilla/websocket allows ONE concurrent writer, so every
// write goes through this wrapper. It also tracks the last-activity time:
// BOTH browser input AND forwarded PTY output reset the idle timer (see the
// file-header comment for the rationale).
type termWSConn struct {
	ws      *websocket.Conn
	mu      sync.Mutex
	lastAct atomic.Int64 // unix nano of the last input or output
}

func newTermWSConn(ws *websocket.Conn) *termWSConn {
	c := &termWSConn{ws: ws}
	c.lastAct.Store(time.Now().UnixNano())
	return c
}

// WriteMessage implements terminal.WSConnWriter (used by the Router to push
// PTY output) with a write deadline and the one-writer mutex. Every message
// pushed to the browser also refreshes the idle timer — PTY output counts as
// activity (the forgiving idle policy; see the file-header comment).
func (t *termWSConn) WriteMessage(messageType int, data []byte) error {
	t.lastAct.Store(time.Now().UnixNano())
	t.mu.Lock()
	defer t.mu.Unlock()
	t.ws.SetWriteDeadline(time.Now().Add(wsUIWriteWait))
	return t.ws.WriteMessage(messageType, data)
}

// writeJSON marshals and writes a JSON message through the mutex. Unlike
// PTY-output forwards, liveness pongs do NOT refresh the idle timer — only
// real input/output keeps a session alive.
func (t *termWSConn) writeJSON(v any, touch bool) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if touch {
		t.lastAct.Store(time.Now().UnixNano())
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.ws.SetWriteDeadline(time.Now().Add(wsUIWriteWait))
	return t.ws.WriteMessage(websocket.TextMessage, b)
}

// touch marks activity (browser input).
func (t *termWSConn) touch() { t.lastAct.Store(time.Now().UnixNano()) }

// idleFor returns the time since the last input OR output.
func (t *termWSConn) idleFor() time.Duration {
	return time.Since(time.Unix(0, t.lastAct.Load()))
}

// handleWSTerminal upgrades the browser and bridges it to the Agent PTY.
func (s *Server) handleWSTerminal(c *gin.Context) {
	// --- Pre-upgrade gates (rejected requests get a proper HTTP status) ---
	sid, err := strconv.ParseInt(c.Param("serverId"), 10, 64)
	if err != nil || sid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_server_id", "message": "invalid server id"}})
		return
	}
	// Threat model 6.3: fresh 2FA re-auth per terminal session. The ticket is
	// consumed here — a second connection attempt with the same ticket 403s.
	ticket := c.Query("ticket")
	uid := c.GetInt64("user_id")
	if ticket == "" || !s.termTickets.consume(ticket, sid, uid) {
		c.JSON(http.StatusForbidden, gin.H{"error": gin.H{"code": "invalid_ticket", "message": "missing, expired, or already-used ticket (request a fresh one via POST /api/terminal/session)"}})
		return
	}
	if s.terminal == nil || !s.terminal.Enabled() {
		c.JSON(http.StatusForbidden, gin.H{"error": gin.H{"code": "terminal_disabled", "message": "web terminal is disabled"}})
		return
	}
	if s.agentCmd == nil || s.termRouter == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": gin.H{"code": "terminal_unavailable", "message": "terminal backend not wired"}})
		return
	}
	if s.db == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": gin.H{"code": "db_unavailable", "message": "database not wired"}})
		return
	}
	var serverUUID string
	if err := s.db.QueryRow(`SELECT uuid FROM servers WHERE id = ?`, sid).Scan(&serverUUID); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "server_not_found", "message": "server not found"}})
		return
	}
	username := c.GetString("username")

	// --- Upgrade ---
	ws, ok := wsUpgrade(c)
	if !ok {
		return
	}
	defer ws.Close()
	// The read loop below owns the read deadline (short slices); the default
	// pong handler would extend it to 90s and blur the idle cutoff, so make
	// pongs a no-op here. Pongs from the browser keep the PING alive, not the
	// idle timer — only real input/output reset idleness.
	ws.SetPongHandler(func(string) error { return nil })

	conn := newTermWSConn(ws)
	if err := s.termRouter.Register(serverUUID, conn); err != nil {
		// Max 1 concurrent terminal per server (atomic check).
		_ = conn.writeJSON(gin.H{"type": "error", "message": err.Error()}, true)
		return
	}
	defer s.termRouter.Unregister(serverUUID)

	// Ping loop keeps intermediaries from killing the socket. WriteControl is
	// safe to call concurrently with WriteMessage (gorilla contract).
	done := make(chan struct{})
	defer close(done)
	go func() {
		ticker := time.NewTicker(wsUIPingPeriod)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if err := ws.WriteControl(websocket.PingMessage, nil, time.Now().Add(wsUIWriteWait)); err != nil {
					return
				}
			case <-done:
				return
			}
		}
	}()

	started := time.Now()

	// --- Start the Agent-side PTY session ---
	startOut, err := s.agentCmd.SendCommand(sid, "terminal.start", map[string]any{
		"rows": terminalStartRows, "cols": terminalStartCols,
	})
	if err != nil {
		_ = conn.writeJSON(gin.H{"type": "error", "message": "agent unreachable: " + err.Error()}, true)
		s.auditTerminal(username, &sid, c.ClientIP(), "failure",
			fmt.Sprintf("terminal.session action=start failed: agent command error: %s", truncateAudit(err.Error())))
		return
	}
	var startResp struct {
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal([]byte(startOut), &startResp); err != nil || startResp.SessionID == "" {
		_ = conn.writeJSON(gin.H{"type": "error", "message": "agent returned no terminal session"}, true)
		s.auditTerminal(username, &sid, c.ClientIP(), "failure",
			"terminal.session action=start failed: no session_id in agent response")
		return
	}
	agentSessionID := startResp.SessionID

	// Master-side session bookkeeping: recording + activity tracking. The
	// session ID is the AGENT's session id so terminal.output events (which
	// carry it) append to the right recording via the Router.
	if _, serr := s.terminal.StartSession(agentSessionID, uid, username, sid); serr != nil {
		// Should not happen (Enabled() was checked), but fail closed.
		_ = conn.writeJSON(gin.H{"type": "error", "message": "session rejected"}, true)
		return
	}
	s.auditTerminal(username, &sid, c.ClientIP(), "success",
		fmt.Sprintf("terminal.session action=start server_id=%d", sid))

	// closeReason is captured by the deferred cleanup for the audit entry.
	closeReason := "client disconnected"
	defer func() {
		// End-of-session cleanup: kill the Agent PTY (best-effort), close the
		// Manager session, and write the end-of-session audit entry with
		// user / server / duration / recorded bytes.
		_, _ = s.agentCmd.SendCommand(sid, "terminal.kill", map[string]any{"session_id": agentSessionID})
		recBytes := s.terminal.RecordingLen(agentSessionID)
		s.terminal.EndSession(agentSessionID, closeReason)
		s.auditTerminal(username, &sid, c.ClientIP(), "success",
			fmt.Sprintf("terminal.session action=end server_id=%d duration=%s bytes=%d reason=%s",
				sid, time.Since(started).Round(time.Second), recBytes, closeReason))
	}()

	// Tell the browser the session is live (it resizes immediately).
	_ = conn.writeJSON(gin.H{"type": "started", "session_id": agentSessionID}, true)

	// --- Read loop: browser input / resize / ping ---
	for {
		// Compute the next read-deadline slice: the smaller of the idle
		// timeout and the hard cap, capped at terminalReadSlice so timeouts
		// are re-evaluated even if a pong stretched the deadline.
		idleLeft := terminalIdleTimeout - conn.idleFor()
		hardLeft := terminalHardCap - time.Since(started)
		if hardLeft <= 0 {
			_ = conn.writeJSON(gin.H{"type": "error", "message": "session expired: 30-minute hard cap reached"}, true)
			closeReason = "max session duration reached (30m)"
			return
		}
		if idleLeft <= 0 {
			_ = conn.writeJSON(gin.H{"type": "error", "message": "session closed: 5-minute idle timeout"}, true)
			closeReason = "idle timeout (5m)"
			return
		}
		slice := idleLeft
		if hardLeft < slice {
			slice = hardLeft
		}
		if slice > terminalReadSlice {
			slice = terminalReadSlice
		}
		ws.SetReadDeadline(time.Now().Add(slice))

		_, msg, err := ws.ReadMessage()
		if err != nil {
			// Deadline hit or the browser went away. Distinguish via the
			// clocks, not the error text.
			if time.Since(started) >= terminalHardCap {
				_ = conn.writeJSON(gin.H{"type": "error", "message": "session expired: 30-minute hard cap reached"}, true)
				closeReason = "max session duration reached (30m)"
			} else if conn.idleFor() >= terminalIdleTimeout {
				_ = conn.writeJSON(gin.H{"type": "error", "message": "session closed: 5-minute idle timeout"}, true)
				closeReason = "idle timeout (5m)"
			}
			return
		}
		conn.touch() // browser input resets the idle timer

		var in struct {
			Type string `json:"type"`
			Data string `json:"data"` // base64 (for input)
			Rows int    `json:"rows"`
			Cols int    `json:"cols"`
		}
		if err := json.Unmarshal(msg, &in); err != nil {
			_ = conn.writeJSON(gin.H{"type": "error", "message": "malformed message"}, true)
			continue
		}
		switch in.Type {
		case "input":
			if in.Data == "" {
				continue
			}
			if len(in.Data) > terminalMaxInputB64 {
				_ = conn.writeJSON(gin.H{"type": "error", "message": "input too large"}, true)
				continue
			}
			// Validate the base64 before spending a round-trip on it.
			if _, derr := base64.StdEncoding.DecodeString(in.Data); derr != nil {
				_ = conn.writeJSON(gin.H{"type": "error", "message": "input is not valid base64"}, true)
				continue
			}
			if _, cerr := s.agentCmd.SendCommand(sid, "terminal.input", map[string]any{
				"session_id": agentSessionID, "data_b64": in.Data,
			}); cerr != nil {
				_ = conn.writeJSON(gin.H{"type": "error", "message": "terminal input failed: " + cerr.Error()}, true)
				closeReason = "agent input error: " + truncateAudit(cerr.Error())
				return
			}
			s.terminal.TouchActivity(agentSessionID)
		case "resize":
			if in.Rows < 2 || in.Rows > terminalMaxRowsCols || in.Cols < 2 || in.Cols > terminalMaxRowsCols {
				_ = conn.writeJSON(gin.H{"type": "error", "message": "resize out of range"}, true)
				continue
			}
			if _, cerr := s.agentCmd.SendCommand(sid, "terminal.resize", map[string]any{
				"session_id": agentSessionID, "cols": in.Cols, "rows": in.Rows,
			}); cerr != nil {
				_ = conn.writeJSON(gin.H{"type": "error", "message": "terminal resize failed: " + cerr.Error()}, true)
				closeReason = "agent resize error: " + truncateAudit(cerr.Error())
				return
			}
		case "ping":
			if perr := conn.writeJSON(gin.H{"type": "pong", "ts": time.Now().Unix()}, false); perr != nil {
				closeReason = "write to browser failed"
				return
			}
		default:
			// Unknown types are ignored to stay forward-compatible.
		}
	}
}

// auditTerminal writes a terminal audit entry to the hash-chained journal
// (C-10). Failures are logged but never break the terminal flow — the audit
// journal is best-effort on the hot path, and the session-end entry is
// written during cleanup where no response can carry the error anyway.
func (s *Server) auditTerminal(username string, serverID *int64, sourceIP, result, what string) {
	if s.audit == nil {
		return
	}
	if _, err := s.audit.Record(username, what, serverID, sourceIP, result); err != nil {
		s.log.Error("terminal audit record failed", "err", err, "what", what)
	}
}

// truncateAudit bounds agent error strings so they can never overflow the
// audit journal's 512-char `what` column.
func truncateAudit(s string) string {
	if len(s) > 200 {
		return s[:200]
	}
	return s
}
