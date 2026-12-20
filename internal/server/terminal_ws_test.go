package server

// terminal_ws_test.go: tests for the web terminal (G16) — the 2FA re-auth
// ticket flow, the /ws/terminal browser endpoint, and the terminal Router.
//
// These tests do NOT spawn real PTYs (the Agent-side PTY tests live in
// internal/agent/terminal_action_test.go behind a linux build tag); the
// Agent is faked with a fakeAgentCommander.

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/mrmhthegreat/gopilot/internal/audit"
	"github.com/mrmhthegreat/gopilot/internal/auth"
	"github.com/mrmhthegreat/gopilot/internal/proto"
	"github.com/mrmhthegreat/gopilot/internal/terminal"
	"github.com/mrmhthegreat/gopilot/internal/vault"
	_ "modernc.org/sqlite"
)

// --- fakes / helpers ---

// fakeAgentCommander records typed commands sent by the WS handler and
// returns canned responses.
type fakeAgentCommander struct {
	mu        sync.Mutex
	calls     []string
	failStart bool
	startID   string
}

func (f *fakeAgentCommander) SendCommand(serverID int64, action string, params map[string]any) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, action)
	if f.failStart && action == "terminal.start" {
		return "", errors.New("agent for srv-uuid-test is not connected")
	}
	switch action {
	case "terminal.start":
		id := f.startID
		if id == "" {
			id = "agent-sess-1"
		}
		b, _ := json.Marshal(map[string]string{"session_id": id})
		return string(b), nil
	default:
		b, _ := json.Marshal(map[string]bool{"ok": true})
		return string(b), nil
	}
}

func (f *fakeAgentCommander) has(action string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if c == action {
			return true
		}
	}
	return false
}

func (f *fakeAgentCommander) setFailStart(v bool) {
	f.mu.Lock()
	f.failStart = v
	f.mu.Unlock()
}

// terminalEnv is a Server wired for terminal tests: migrations applied, a
// server row inserted, the terminal Manager enabled, the Router + a fake
// AgentCommander installed, and an audit journal backed by a MemoryStore.
type terminalEnv struct {
	srv        *Server
	authSvc    *auth.Service
	db         *sql.DB
	cmd        *fakeAgentCommander
	termMgr    *terminal.Manager
	auditMem   *audit.MemoryStore
	serverID   int64
	serverUUID string
	httpSrv    *httptest.Server
	session    string // admin gopilot_session cookie (set by start)
	csrf       string // per-session CSRF token (set by start)
	started    bool
}

func newTerminalEnv(t *testing.T) *terminalEnv {
	t.Helper()
	db, err := sql.Open("sqlite", "file:gp_term_"+sanitizeDSNName(t.Name())+"?mode=memory&cache=shared")
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	applyMigrationsToDB(t, db)
	// The servers table arrives with migration 000002 (the terminal
	// endpoints look the server's UUID up by numeric id).
	if _, err := db.Exec(readMigrationOrFail(t, "../db/migrations/000002_servers.up.sql")); err != nil {
		t.Fatalf("apply 000002: %v", err)
	}

	jwtSvc := auth.NewJWTService(newEd25519Key(t))
	authSvc := auth.New(db, jwtSvc, nil)
	v := vault.New()
	if _, err := v.Init("test-passphrase"); err != nil {
		t.Fatalf("vault Init: %v", err)
	}
	srv := New(authSvc, v, jwtSvc, testLogger())
	srv.SetDB(db)

	// One managed server row.
	res, err := db.Exec(
		`INSERT INTO servers (uuid, name, ip, status, created_at, updated_at)
                 VALUES ('srv-uuid-test', 'test-host', '10.0.0.9', 'offline', datetime('now'), datetime('now'))`)
	if err != nil {
		t.Fatalf("insert server: %v", err)
	}
	serverID, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("server id: %v", err)
	}

	// Terminal manager (enabled), Router with recording sink, fake agent.
	termMgr := terminal.NewManager(db)
	termMgr.SetEnabled(true)
	srv.SetSitesServices(nil, nil, termMgr)
	srv.SetTerminalRouter(terminal.NewRouterWithManager(termMgr))
	cmd := &fakeAgentCommander{}
	srv.SetAgentCommander(cmd)

	// Audit journal backed by the in-memory storer so the tests can assert
	// the terminal.session start/end entries.
	auditMem := audit.NewMemoryStore()
	srv.SetAuditJournal(audit.New(auditMem, []byte("test-hmac-key")))

	env := &terminalEnv{
		srv: srv, authSvc: authSvc, db: db, cmd: cmd,
		termMgr:    termMgr,
		auditMem:   auditMem,
		serverID:   serverID,
		serverUUID: "srv-uuid-test",
	}
	return env
}

// start registers + logs in an admin (returning session cookie + CSRF token),
// and starts the httptest server. Idempotent per env.
func (e *terminalEnv) start(t *testing.T) (sessionCookie, csrfToken string) {
	t.Helper()
	if !e.started {
		r := e.srv.Router()
		ts := httptest.NewServer(r)
		t.Cleanup(ts.Close)
		e.httpSrv = ts
		e.started = true
		e.session, e.csrf = adminSession(t, r, e.authSvc)
	}
	return e.session, e.csrf
}

// sessionTicket logs an admin in, then POSTs /api/terminal/session to obtain
// a one-time ticket. Pass the expected TOTP behavior in totpCode.
func (e *terminalEnv) sessionTicket(t *testing.T, totpCode string) string {
	t.Helper()
	session, csrf := e.start(t)
	body, _ := json.Marshal(map[string]any{"server_id": e.serverID, "totp_code": totpCode})
	req := httptest.NewRequest("POST", "/api/terminal/session", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: "gopilot_session", Value: session})
	req.Header.Set("X-CSRF-Token", csrf)
	w := httptest.NewRecorder()
	e.srv.Router().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/terminal/session: status %d body %s", w.Code, w.Body.String())
	}
	var resp struct {
		Ticket    string `json:"ticket"`
		ExpiresIn string `json:"expires_in"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode ticket response: %v", err)
	}
	if resp.Ticket == "" || len(resp.Ticket) < 16 {
		t.Fatalf("bad ticket %q", resp.Ticket)
	}
	if resp.ExpiresIn != "60s" {
		t.Errorf("expires_in = %q, want 60s", resp.ExpiresIn)
	}
	return resp.Ticket
}

// dial opens the terminal WebSocket with the given raw query string and
// session cookie. On failure the raw HTTP response carries the status code.
func (e *terminalEnv) dial(t *testing.T, query string) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	url := "ws" + strings.TrimPrefix(e.httpSrv.URL, "http") + "/ws/terminal/" + strconv.FormatInt(e.serverID, 10)
	if query != "" {
		url += "?" + query
	}
	header := http.Header{}
	if e.session != "" {
		header.Set("Cookie", "gopilot_session="+e.session)
	}
	dialer := &websocket.Dialer{HandshakeTimeout: 5 * time.Second}
	return dialer.Dial(url, header)
}

// readJSON reads one WS message and unmarshals it into v.
func readWSJSON(t *testing.T, ws *websocket.Conn, v any) {
	t.Helper()
	ws.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, msg, err := ws.ReadMessage()
	if err != nil {
		t.Fatalf("read ws message: %v", err)
	}
	if err := json.Unmarshal(msg, v); err != nil {
		t.Fatalf("unmarshal %s: %v", msg, err)
	}
}

// waitFor polls until cond() is true or the deadline passes.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// readMigrationOrFail reads a migration file (relative path).
func readMigrationOrFail(t *testing.T, relPath string) string {
	t.Helper()
	b, err := readFile(relPath)
	if err != nil {
		t.Fatalf("read migration %s: %v", relPath, err)
	}
	return string(b)
}

// --- ticket flow ---

// TestTerminalTicketIssuedWithout2FA verifies that an admin WITHOUT 2FA gets
// a ticket with no TOTP check (documented policy: 2FA-disabled admins skip
// the TOTP verification but still receive a single-use ticket).
func TestTerminalTicketIssuedWithout2FA(t *testing.T) {
	env := newTerminalEnv(t)
	ticket := env.sessionTicket(t, "")
	if len(ticket) != 32 {
		t.Errorf("ticket = %d chars, want 32 hex chars", len(ticket))
	}
}

// TestTerminalTicketRequiresAdmin verifies non-admins cannot mint tickets.
func TestTerminalTicketRequiresAdmin(t *testing.T) {
	env := newTerminalEnv(t)
	r := env.srv.Router()
	ts := httptest.NewServer(r)
	t.Cleanup(ts.Close)

	// Create a developer directly and log in.
	hash, _ := auth.HashPassword("devpass123", nil)
	if _, err := env.authSvc.CreateUser("dev", hash, auth.RoleDeveloper); err != nil {
		t.Fatalf("create dev: %v", err)
	}
	body, _ := json.Marshal(map[string]string{"username": "dev", "password": "devpass123"})
	req := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("dev login: %d %s", w.Code, w.Body.String())
	}
	var devSession string
	for _, c := range w.Result().Cookies() {
		if c.Name == "gopilot_session" {
			devSession = c.Value
		}
	}
	// CSRF token for the dev session.
	req2 := httptest.NewRequest("GET", "/api/auth/me", nil)
	req2.AddCookie(&http.Cookie{Name: "gopilot_session", Value: devSession})
	w2 := httptest.NewRecorder()
	r.ServeHTTP(w2, req2)
	csrf := w2.Header().Get("X-CSRF-Token")

	body3, _ := json.Marshal(map[string]any{"server_id": env.serverID})
	req3 := httptest.NewRequest("POST", "/api/terminal/session", strings.NewReader(string(body3)))
	req3.Header.Set("Content-Type", "application/json")
	req3.AddCookie(&http.Cookie{Name: "gopilot_session", Value: devSession})
	req3.Header.Set("X-CSRF-Token", csrf)
	w3 := httptest.NewRecorder()
	r.ServeHTTP(w3, req3)
	if w3.Code != http.StatusForbidden {
		t.Errorf("developer POST /api/terminal/session: status %d, want 403", w3.Code)
	}
}

// TestTerminalTicketDisabledTerminal verifies no ticket is issued while the
// terminal feature is disabled.
func TestTerminalTicketDisabledTerminal(t *testing.T) {
	env := newTerminalEnv(t)
	env.termMgr.SetEnabled(false)
	session, csrf := env.start(t)

	body, _ := json.Marshal(map[string]any{"server_id": env.serverID})
	req := httptest.NewRequest("POST", "/api/terminal/session", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: "gopilot_session", Value: session})
	req.Header.Set("X-CSRF-Token", csrf)
	w := httptest.NewRecorder()
	env.srv.Router().ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Errorf("POST /api/terminal/session while disabled: status %d, want 403", w.Code)
	}
}

// --- /ws/terminal endpoint ---

// TestTerminalWSRequiresTicket verifies the WS endpoint refuses connections
// without a valid ticket (403), and that tickets are single-use.
func TestTerminalWSRequiresTicket(t *testing.T) {
	env := newTerminalEnv(t)
	env.start(t)

	// No ticket -> 403.
	if _, resp, err := env.dial(t, ""); err == nil {
		t.Fatal("dial without ticket should fail")
	} else if resp.StatusCode != http.StatusForbidden {
		t.Errorf("no-ticket status = %d, want 403", resp.StatusCode)
	}
	// Garbage ticket -> 403.
	if _, resp, err := env.dial(t, "ticket=deadbeefdeadbeefdeadbeef"); err == nil {
		t.Fatal("dial with garbage ticket should fail")
	} else if resp.StatusCode != http.StatusForbidden {
		t.Errorf("garbage-ticket status = %d, want 403", resp.StatusCode)
	}

	// Valid ticket: upgrade happens, then the socket closes when the "agent"
	// cannot provide a session (failStart simulates an unreachable agent).
	ticket := env.sessionTicket(t, "")
	env.cmd.setFailStart(true)
	ws, resp, err := env.dial(t, "ticket="+ticket)
	if err != nil {
		t.Fatalf("dial with valid ticket: %v (status %v)", err, resp)
	}
	defer ws.Close()
	var msg struct {
		Type    string `json:"type"`
		Message string `json:"message"`
	}
	readWSJSON(t, ws, &msg)
	if msg.Type != "error" || !strings.Contains(msg.Message, "agent unreachable") {
		t.Errorf("first message = %+v, want agent-unreachable error", msg)
	}
	// The server closes the socket after the start failure.
	ws.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, _, err := ws.ReadMessage(); err == nil {
		t.Error("server should close the WS after a terminal.start failure")
	}

	// Single-use: the SAME ticket must be rejected on a second attempt.
	if _, resp2, err := env.dial(t, "ticket="+ticket); err == nil {
		t.Fatal("dial with consumed ticket should fail")
	} else if resp2.StatusCode != http.StatusForbidden {
		t.Errorf("consumed-ticket status = %d, want 403", resp2.StatusCode)
	}
}

// TestTerminalWSDisabledAfterTicket verifies a ticket minted while enabled is
// refused once the terminal is disabled (the WS re-checks Enabled()).
func TestTerminalWSDisabledAfterTicket(t *testing.T) {
	env := newTerminalEnv(t)
	ticket := env.sessionTicket(t, "")
	env.termMgr.SetEnabled(false)

	if _, resp, err := env.dial(t, "ticket="+ticket); err == nil {
		t.Fatal("dial while disabled should fail")
	} else if resp.StatusCode != http.StatusForbidden {
		t.Errorf("disabled status = %d, want 403", resp.StatusCode)
	}
}

// TestTerminalWSFullFlow exercises the whole bridge: ticket -> upgrade ->
// terminal.start -> router-delivered output -> input/resize/ping -> exit ->
// terminal.kill + audit end entry.
func TestTerminalWSFullFlow(t *testing.T) {
	env := newTerminalEnv(t)
	ticket := env.sessionTicket(t, "")

	ws, resp, err := env.dial(t, "ticket="+ticket)
	if err != nil {
		t.Fatalf("dial: %v (status %v)", err, resp)
	}
	defer ws.Close()

	// 1. The "started" handshake message with the agent session id.
	var started struct {
		Type      string `json:"type"`
		SessionID string `json:"session_id"`
	}
	readWSJSON(t, ws, &started)
	if started.Type != "started" || started.SessionID != "agent-sess-1" {
		t.Fatalf("started message = %+v", started)
	}
	if !env.cmd.has("terminal.start") {
		t.Error("terminal.start was never sent to the agent")
	}
	// Master-side Manager session must exist (keyed by the agent session id).
	if env.termMgr.ActiveSessions() != 1 {
		t.Errorf("active sessions = %d, want 1", env.termMgr.ActiveSessions())
	}

	// 2. Router-delivered output reaches the browser and is recorded.
	out := "hello from the pty"
	evt := proto.Event{
		ServerID: env.serverUUID,
		Type:     "terminal.output",
		Payload: map[string]any{
			"session_id": "agent-sess-1",
			"data_b64":   base64.StdEncoding.EncodeToString([]byte(out)),
		},
	}
	if err := env.srv.termRouter.DeliverTerminalOutput(env.serverUUID, evt); err != nil {
		t.Fatalf("deliver output: %v", err)
	}
	var outMsg struct {
		Type string `json:"type"`
		Data string `json:"data"`
	}
	readWSJSON(t, ws, &outMsg)
	if outMsg.Type != "output" {
		t.Fatalf("output message type = %q", outMsg.Type)
	}
	dec, err := base64.StdEncoding.DecodeString(outMsg.Data)
	if err != nil {
		t.Fatalf("bad b64 from server: %v", err)
	}
	if string(dec) != out {
		t.Errorf("output = %q, want %q", dec, out)
	}
	// Recording wired through the Router into the Manager session.
	if got := env.termMgr.RecordingLen("agent-sess-1"); got != len(out) {
		t.Errorf("recording length = %d, want %d", got, len(out))
	}

	// 3. Input and resize messages are forwarded as typed commands.
	enc := base64.StdEncoding.EncodeToString([]byte("ls -la\n"))
	if err := ws.WriteJSON(map[string]any{"type": "input", "data": enc}); err != nil {
		t.Fatalf("write input: %v", err)
	}
	if err := ws.WriteJSON(map[string]any{"type": "resize", "rows": 40, "cols": 120}); err != nil {
		t.Fatalf("write resize: %v", err)
	}
	waitFor(t, "terminal.input command", func() bool { return env.cmd.has("terminal.input") })
	waitFor(t, "terminal.resize command", func() bool { return env.cmd.has("terminal.resize") })

	// The ping gets a pong. The malformed message written just before is
	// tolerated (it produces an {"type":"error"} reply but does NOT kill
	// the session), so the read order is: error, then pong.
	if err := ws.WriteMessage(websocket.TextMessage, []byte("this is not json")); err != nil {
		t.Fatalf("write malformed: %v", err)
	}
	if err := ws.WriteJSON(map[string]any{"type": "ping"}); err != nil {
		t.Fatalf("write ping: %v", err)
	}
	var malformedReply struct {
		Type    string `json:"type"`
		Message string `json:"message"`
	}
	readWSJSON(t, ws, &malformedReply)
	if malformedReply.Type != "error" {
		t.Errorf("malformed-message reply type = %q, want error", malformedReply.Type)
	}
	var pong struct {
		Type string `json:"type"`
	}
	readWSJSON(t, ws, &pong)
	if pong.Type != "pong" {
		t.Errorf("pong message type = %q", pong.Type)
	}

	// 4. terminal.exit (bash exited on the agent) closes the browser session.
	evtExit := proto.Event{
		ServerID: env.serverUUID,
		Type:     "terminal.exit",
		Payload:  map[string]any{"session_id": "agent-sess-1"},
	}
	if err := env.srv.termRouter.DeliverTerminalOutput(env.serverUUID, evtExit); err != nil {
		t.Fatalf("deliver exit: %v", err)
	}
	var exitMsg struct {
		Type string `json:"type"`
	}
	readWSJSON(t, ws, &exitMsg)
	if exitMsg.Type != "exit" {
		t.Errorf("exit message type = %q", exitMsg.Type)
	}

	// 5. Client closes -> server runs the cleanup: terminal.kill, EndSession,
	// and the end-of-session audit entry with duration + bytes.
	ws.Close()
	waitFor(t, "terminal.kill cleanup command", func() bool { return env.cmd.has("terminal.kill") })
	waitFor(t, "manager session end", func() bool { return env.termMgr.ActiveSessions() == 0 })

	entries, err := env.auditMem.AllEntries()
	if err != nil {
		t.Fatalf("audit entries: %v", err)
	}
	var sawStart, sawEnd bool
	for _, e := range entries {
		if !strings.Contains(e.What, "terminal.session") {
			continue
		}
		if e.Who != "admin" {
			t.Errorf("audit who = %q, want admin", e.Who)
		}
		if e.ServerID == nil || *e.ServerID != env.serverID {
			t.Errorf("audit server_id = %v, want %d", e.ServerID, env.serverID)
		}
		if strings.Contains(e.What, "action=start") {
			sawStart = true
		}
		if strings.Contains(e.What, "action=end") {
			sawEnd = true
			if !strings.Contains(e.What, "bytes=") || !strings.Contains(e.What, "duration=") || !strings.Contains(e.What, "reason=") {
				t.Errorf("end audit entry missing duration/bytes/reason: %s", e.What)
			}
		}
	}
	if !sawStart || !sawEnd {
		t.Errorf("audit entries: sawStart=%v sawEnd=%v; entries: %+v", sawStart, sawEnd, entries)
	}
}

// TestTerminalWSOnePerServer verifies the max-1-concurrent-terminal-per-server
// rule: a second browser connection is refused with an error message.
func TestTerminalWSOnePerServer(t *testing.T) {
	env := newTerminalEnv(t)
	ticket1 := env.sessionTicket(t, "")
	ws1, resp, err := env.dial(t, "ticket="+ticket1)
	if err != nil {
		t.Fatalf("first dial: %v (status %v)", err, resp)
	}
	defer ws1.Close()
	var started struct {
		Type string `json:"type"`
	}
	readWSJSON(t, ws1, &started)
	if started.Type != "started" {
		t.Fatalf("first session did not start: %+v", started)
	}

	// Second session on the same server: needs its own ticket.
	ticket2 := env.sessionTicket(t, "")
	ws2, resp2, err := env.dial(t, "ticket="+ticket2)
	if err != nil {
		t.Fatalf("second dial should upgrade: %v (status %v)", err, resp2)
	}
	defer ws2.Close()
	var err2 struct {
		Type    string `json:"type"`
		Message string `json:"message"`
	}
	readWSJSON(t, ws2, &err2)
	if err2.Type != "error" || !strings.Contains(err2.Message, "already active") {
		t.Errorf("second session message = %+v, want already-active error", err2)
	}
	ws2.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, _, err := ws2.ReadMessage(); err == nil {
		t.Error("second session socket should be closed after the refusal")
	}
}

// --- Router unit tests ---

// fakeWSConnWriter captures messages written through the Router.
type fakeWSConnWriter struct {
	mu       sync.Mutex
	messages [][]byte
	closed   bool
}

func (f *fakeWSConnWriter) WriteMessage(mt int, data []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return errors.New("connection closed")
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	f.messages = append(f.messages, cp)
	return nil
}

func (f *fakeWSConnWriter) last() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.messages) == 0 {
		return nil
	}
	return f.messages[len(f.messages)-1]
}

// TestTerminalRouterDeliversOutput verifies the Router forwards decoded
// output to the registered writer and records it in the Manager.
func TestTerminalRouterDeliversOutput(t *testing.T) {
	mgr := terminal.NewManager(nil)
	mgr.SetEnabled(true)
	mgr.StartSession("sess-1", 1, "admin", 7)
	router := terminal.NewRouterWithManager(mgr)

	if err := router.Register("srv-uuid-x", &fakeWSConnWriter{}); err != nil {
		t.Fatalf("register: %v", err)
	}
	// Duplicate registration must fail (max 1 per server).
	if err := router.Register("srv-uuid-x", &fakeWSConnWriter{}); err == nil {
		t.Fatal("duplicate registration should fail")
	}

	// Delivering for an unregistered server errors (log-and-drop upstream).
	if err := router.DeliverTerminalOutput("srv-unknown", proto.Event{
		Type: "terminal.output",
		Payload: map[string]any{
			"session_id": "sess-1", "data_b64": base64.StdEncoding.EncodeToString([]byte("x")),
		},
	}); err == nil {
		t.Fatal("delivery for unknown server should error")
	}

	fake := &fakeWSConnWriter{}
	router.Unregister("srv-uuid-x")
	if err := router.Register("srv-uuid-x", fake); err != nil {
		t.Fatalf("re-register: %v", err)
	}

	payload := "pty bytes here"
	err := router.DeliverTerminalOutput("srv-uuid-x", proto.Event{
		Type: "terminal.output",
		Payload: map[string]any{
			"session_id": "sess-1",
			"data_b64":   base64.StdEncoding.EncodeToString([]byte(payload)),
		},
	})
	if err != nil {
		t.Fatalf("deliver: %v", err)
	}
	var msg struct {
		Type string `json:"type"`
		Data string `json:"data"`
	}
	if err := json.Unmarshal(fake.last(), &msg); err != nil {
		t.Fatalf("unmarshal forwarded message: %v", err)
	}
	if msg.Type != "output" {
		t.Errorf("forwarded type = %q, want output", msg.Type)
	}
	dec, _ := base64.StdEncoding.DecodeString(msg.Data)
	if string(dec) != payload {
		t.Errorf("forwarded payload = %q, want %q", dec, payload)
	}
	// Recording appended through the Manager sink.
	if got := mgr.RecordingLen("sess-1"); got != len(payload) {
		t.Errorf("recording = %d bytes, want %d", got, len(payload))
	}

	// Bad base64 is rejected, not forwarded.
	if err := router.DeliverTerminalOutput("srv-uuid-x", proto.Event{
		Type: "terminal.output",
		Payload: map[string]any{
			"session_id": "sess-1", "data_b64": "!!!not-base64!!!",
		},
	}); err == nil {
		t.Fatal("bad base64 delivery should error")
	}

	// terminal.exit is forwarded as a {"type":"exit"} message.
	if err := router.DeliverTerminalOutput("srv-uuid-x", proto.Event{
		Type:    "terminal.exit",
		Payload: map[string]any{"session_id": "sess-1"},
	}); err != nil {
		t.Fatalf("deliver exit: %v", err)
	}
	var exitMsg struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(fake.last(), &exitMsg); err != nil {
		t.Fatalf("unmarshal exit message: %v", err)
	}
	if exitMsg.Type != "exit" {
		t.Errorf("exit type = %q, want exit", exitMsg.Type)
	}
}

// TestTerminalRouterRecordsCappedOutput verifies the 10 MiB drop-oldest
// recording cap in Manager.RecordOutput.
func TestTerminalRouterRecordsCappedOutput(t *testing.T) {
	mgr := terminal.NewManager(nil)
	mgr.SetEnabled(true)
	mgr.StartSession("sess-1", 1, "admin", 7)

	chunk := make([]byte, 1<<20) // 1 MiB
	for i := range chunk {
		chunk[i] = byte(i)
	}
	for i := 0; i < 12; i++ {
		mgr.RecordOutput("sess-1", chunk)
	}
	if got := mgr.RecordingLen("sess-1"); got != 10<<20 {
		t.Errorf("recording = %d bytes, want capped at %d", got, 10<<20)
	}
}
