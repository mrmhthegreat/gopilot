package terminal

// router.go: the Master-side terminal event router.
//
// The agenthub routes "terminal.output" / "terminal.exit" events coming from
// Agents (over the :8444 mTLS agent WebSocket) through the Hub's
// TerminalRouter interface. This file is the concrete implementation: a
// mutex-guarded map of serverUUID -> the ONE live browser WebSocket for that
// server (the WS endpoint enforces max one concurrent terminal per server).
//
// Flow (docs/THREAT_MODEL.md section 6.3, docs/ARCHITECTURE.md section 8.4):
//
//	browser WS --(input b64)--> master /ws/terminal/:serverId
//	      |                              |
//	      |                     terminal.input command (agent hub)
//	      |                              |
//	      |                     Agent PTY (internal/agent/actions_terminal.go)
//	      |                              |
//	      <-- {"type":"output"} -- Router.DeliverTerminalOutput <--
//	            (agent WS event "terminal.output")
//
// Every forwarded chunk is also appended to the terminal Manager session's
// Recording (10 MiB cap, drop-oldest — see Manager.RecordOutput).

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/mhmhthegreat/gopilot/internal/proto"
)

// WSConnWriter is the subset of a browser WebSocket the Router needs.
// *gorilla/websocket.Conn satisfies it; tests use fakes.
type WSConnWriter interface {
	WriteMessage(messageType int, data []byte) error
}

// Router routes terminal events from Agents to the live browser WebSocket
// for that server. It implements agenthub.TerminalRouter.
type Router struct {
	mu    sync.RWMutex
	conns map[string]WSConnWriter // serverUUID -> browser conn

	// mgr is the terminal session Manager (optional). When set, every
	// forwarded output chunk is appended to the session Recording and
	// refreshes its LastActivity.
	mgr *Manager
}

// NewRouter creates an empty Router with no recording sink.
func NewRouter() *Router {
	return &Router{conns: make(map[string]WSConnWriter)}
}

// NewRouterWithManager creates a Router that also records forwarded output
// into the Manager's sessions.
func NewRouterWithManager(mgr *Manager) *Router {
	r := NewRouter()
	r.mgr = mgr
	return r
}

// Register associates the browser connection for a server. Returns an error
// if a session is already live for that server (max 1 concurrent terminal
// per server — enforced here so the check is atomic with the registration).
func (r *Router) Register(serverUUID string, w WSConnWriter) error {
	if w == nil {
		return fmt.Errorf("terminal router: nil connection")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.conns[serverUUID]; ok {
		return fmt.Errorf("a terminal session is already active for this server")
	}
	r.conns[serverUUID] = w
	return nil
}

// Unregister removes the browser connection for a server (no-op if absent).
func (r *Router) Unregister(serverUUID string) {
	r.mu.Lock()
	delete(r.conns, serverUUID)
	r.mu.Unlock()
}

// Has reports whether a terminal session is live for the server.
func (r *Router) Has(serverUUID string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.conns[serverUUID]
	return ok
}

// Count returns the number of live routed sessions (for diagnostics).
func (r *Router) Count() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.conns)
}

// terminalEventPayload is the wire shape of the Agent's terminal events:
// {"session_id": "...", "data_b64": "..."} (data_b64 only on terminal.output).
type terminalEventPayload struct {
	SessionID string `json:"session_id"`
	DataB64   string `json:"data_b64"`
}

// DeliverTerminalOutput implements agenthub.TerminalRouter. It decodes the
// Agent's terminal.output / terminal.exit events and forwards them to the
// browser WebSocket registered for that server:
//
//	terminal.output -> {"type":"output","data":"<b64>"}   (re-encoded, validated)
//	terminal.exit   -> {"type":"exit","session_id":"..."}
//
// Output chunks are appended to the Manager session's Recording when wired.
func (r *Router) DeliverTerminalOutput(serverUUID string, evt proto.Event) error {
	if evt.Type != "terminal.output" && evt.Type != "terminal.exit" {
		return fmt.Errorf("terminal router: unsupported event type %q", evt.Type)
	}
	// The payload was JSON-encoded by the Agent as a map; re-marshal + unmarshal
	// through the typed struct so unknown shapes fail loudly instead of
	// type-asserting on any.
	raw, err := json.Marshal(evt.Payload)
	if err != nil {
		return fmt.Errorf("terminal router: re-marshal payload: %w", err)
	}
	var p terminalEventPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return fmt.Errorf("terminal router: bad payload: %w", err)
	}

	r.mu.RLock()
	conn, ok := r.conns[serverUUID]
	r.mu.RUnlock()
	if !ok {
		return fmt.Errorf("terminal router: no live browser session for server %s", serverUUID)
	}

	switch evt.Type {
	case "terminal.exit":
		msg, _ := json.Marshal(map[string]string{"type": "exit", "session_id": p.SessionID})
		if err := conn.WriteMessage(1, msg); err != nil { // 1 = TextMessage
			return fmt.Errorf("terminal router: write exit: %w", err)
		}
		return nil
	default: // terminal.output
		data, err := base64.StdEncoding.DecodeString(p.DataB64)
		if err != nil {
			return fmt.Errorf("terminal router: bad base64 payload: %w", err)
		}
		// Recording: append the decoded chunk to the session Recording
		// (10 MiB cap, drop-oldest) and refresh its activity timestamp.
		if r.mgr != nil && p.SessionID != "" {
			r.mgr.RecordOutput(p.SessionID, data)
		}
		msg, _ := json.Marshal(map[string]string{"type": "output", "data": base64.StdEncoding.EncodeToString(data)})
		if err := conn.WriteMessage(1, msg); err != nil { // 1 = TextMessage
			return fmt.Errorf("terminal router: write output: %w", err)
		}
		return nil
	}
}
