// Package agenthub manages live Agent connections on the Master and routes
// commands to the correct Agent over the mTLS WebSocket.
//
// Design (see docs/ARCHITECTURE.md):
//   - Agents connect outbound to :8444/agent over WSS with a client cert.
//   - The hub keeps a map of server-UUID -> *agentConn.
//   - When the Master needs to send a command to a server, it calls
//     hub.Send(serverUUID, command), which writes the command to the
//     agent's WebSocket and waits for the response.
//   - Heartbeats from Agents update the server's last_seen_at.
//   - If an Agent disconnects, its entry is removed and the server is
//     marked offline.
package agenthub

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/mrmhthegreat/gopilot/internal/proto"
)

// Hub holds all live Agent connections.
type Hub struct {
	mu     sync.RWMutex
	conns  map[string]*agentConn // server-UUID -> conn
	db     *sql.DB
	log    *slog.Logger
	signer *CommandSigner

	// revMu guards revocationChecker. The WS handler reads this on every
	// upgrade; the server layer installs it once at startup (C-11).
	revMu             sync.RWMutex
	revocationChecker func(serial string) bool

	// termMu guards terminalRouter. The server layer installs the
	// TerminalRouter (internal/terminal.Router) once at startup; the WS
	// reader dispatches terminal.output events to it so PTY output
	// reaches the right browser WebSocket.
	termMu         sync.RWMutex
	terminalRouter TerminalRouter

	// statusMu guards statusObserver (server status transitions).
	statusMu       sync.RWMutex
	statusObserver func(serverID int64, serverName, oldStatus, newStatus string)
}

// TerminalRouter receives terminal events (terminal.output / terminal.exit)
// routed from an Agent's WebSocket. Implemented by terminal.Router, which
// maps serverUUID -> the live browser terminal connection.
type TerminalRouter interface {
	DeliverTerminalOutput(serverUUID string, evt proto.Event) error
}

// SetTerminalRouter installs the terminal event router. Passing nil disables
// routing (events are then logged and dropped). Safe to call concurrently
// with DeliverTerminalOutput.
func (h *Hub) SetTerminalRouter(tr TerminalRouter) {
	h.termMu.Lock()
	h.terminalRouter = tr
	h.termMu.Unlock()
}

// DeliverTerminalOutput forwards a terminal event from an Agent to the
// installed TerminalRouter (which owns the browser WebSocket connections).
// If no router is installed the event is logged and dropped — the terminal
// is an optional feature, so a missing router must never kill the agent WS.
func (h *Hub) DeliverTerminalOutput(serverUUID string, evt proto.Event) error {
	h.termMu.RLock()
	tr := h.terminalRouter
	h.termMu.RUnlock()
	if tr == nil {
		return errors.New("no terminal router installed")
	}
	return tr.DeliverTerminalOutput(serverUUID, evt)
}

// agentConn is one live Agent connection.
type agentConn struct {
	serverUUID string
	send       chan []byte // outbound to the agent

	// pending maps a CommandID to the per-command response channel created
	// by Hub.Send. DeliverResponse looks up the channel by resp.CommandID
	// and delivers the response (CONC-5 / CONC-6). Keying by CommandID
	// (instead of a single shared recv channel) prevents a response for
	// command A from being handed to a caller blocked on command B.
	pending   map[string]chan proto.Response
	pendingMu sync.Mutex

	ctx    context.Context
	cancel context.CancelFunc
}

// CommandSigner signs commands with the master's Ed25519 signing keys.
//
// Rotation (R-rot2): the signer holds a list of ACTIVE keys ordered oldest →
// newest. New commands are signed with the NEWEST active key; older keys stay
// loaded for the 7-day overlap window so key.rotate commands can still be
// signed by the key agents already trust (SignWith). Keys are added via
// AddKey; nothing removes them in-process — retirement is enforced at load
// time by internal/signing (rows past their retire_at are not loaded).
type CommandSigner struct {
	mu   sync.RWMutex
	keys []*signerKey // ordered by createdAt ascending; last = newest
}

// signerKey is one loaded signing key.
type signerKey struct {
	keyID     string
	priv      ed25519.PrivateKey
	createdAt int64 // unix seconds
}

// NewCommandSigner creates a signer with one initial key.
func NewCommandSigner(priv ed25519.PrivateKey, keyID string) *CommandSigner {
	s := &CommandSigner{}
	s.AddKey(priv, keyID, time.Now().Unix())
	return s
}

// AddKey appends an active key. Keys are kept ordered by createdAt ascending
// (ties broken by insertion order), so the last entry is always the newest.
// Adding a duplicate key_id is a no-op.
func (s *CommandSigner) AddKey(priv ed25519.PrivateKey, keyID string, createdAt int64) {
	if priv == nil || keyID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.keys {
		if k.keyID == keyID {
			return
		}
	}
	s.keys = append(s.keys, &signerKey{keyID: keyID, priv: priv, createdAt: createdAt})
	// Keep the oldest → newest ordering stable even when callers pass
	// out-of-order createdAt values (e.g. a re-imported legacy key).
	sort.SliceStable(s.keys, func(i, j int) bool {
		return s.keys[i].createdAt < s.keys[j].createdAt
	})
}

// Sign signs a command in place with the NEWEST active key.
func (s *CommandSigner) Sign(c *proto.Command) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.keys) == 0 {
		return errors.New("signer: no active signing keys")
	}
	k := s.keys[len(s.keys)-1]
	c.KeyID = k.keyID
	return c.Sign(k.priv)
}

// SignWith signs a command with the SPECIFIC named key. Used by rotation so
// the key.rotate command itself is signed by the OLD key (still trusted by
// every connected agent) rather than the new key nobody has yet.
func (s *CommandSigner) SignWith(keyID string, c *proto.Command) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, k := range s.keys {
		if k.keyID == keyID {
			c.KeyID = k.keyID
			return c.Sign(k.priv)
		}
	}
	return fmt.Errorf("signer: unknown signing key %q", keyID)
}

// NewestKeyID returns the key_id of the newest active key, or "" when the
// signer holds no keys.
func (s *CommandSigner) NewestKeyID() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.keys) == 0 {
		return ""
	}
	return s.keys[len(s.keys)-1].keyID
}

// NewestPubKeyB64 returns the base64 public key of the newest active key
// ("" when the signer holds no keys). Fresh agent enrollments pin this value.
func (s *CommandSigner) NewestPubKeyB64() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.keys) == 0 {
		return ""
	}
	k := s.keys[len(s.keys)-1]
	return base64.StdEncoding.EncodeToString(k.priv.Public().(ed25519.PublicKey))
}

// ActivePubKeys returns the base64 public keys of all active keys, NEWEST
// first. Agents can use this to learn the full overlap set.
func (s *CommandSigner) ActivePubKeys() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.keys))
	for i := len(s.keys) - 1; i >= 0; i-- {
		out = append(out, base64.StdEncoding.EncodeToString(s.keys[i].priv.Public().(ed25519.PublicKey)))
	}
	return out
}

// New creates a Hub.
func New(db *sql.DB, log *slog.Logger, signer *CommandSigner) *Hub {
	return &Hub{
		conns:  map[string]*agentConn{},
		db:     db,
		log:    log,
		signer: signer,
	}
}

// DB returns the underlying *sql.DB (used by command adapters that need to
// look up server UUIDs by ID).
func (h *Hub) DB() *sql.DB { return h.db }

// Signer returns the hub's CommandSigner (used by the rotation endpoint to
// inspect the newest key and by tests to verify signing behaviour).
func (h *Hub) Signer() *CommandSigner { return h.signer }

// SetRevocationChecker installs a callback the WebSocket handler uses to
// refuse upgrades when the peer's client certificate serial has been
// revoked (C-11). Passing nil disables the check. Safe to call concurrently
// with RevocationChecker.
func (h *Hub) SetRevocationChecker(fn func(serial string) bool) {
	h.revMu.Lock()
	h.revocationChecker = fn
	h.revMu.Unlock()
}

// RevocationChecker reports whether the given certificate serial has been
// revoked. Returns false (i.e. "not revoked") when no checker has been
// installed. Called by the WS handler on every upgrade (C-11).
func (h *Hub) RevocationChecker(serial string) bool {
	h.revMu.RLock()
	fn := h.revocationChecker
	h.revMu.RUnlock()
	if fn == nil {
		return false
	}
	return fn(serial)
}

// Register adds a new Agent connection. If a connection for this server
// already exists, the old one is cancelled and all of its pending response
// channels are failed with "connection replaced" so blocked Send callers
// return immediately instead of waiting for the full 30s timeout (CONC-7).
func (h *Hub) Register(serverUUID string) (*agentConn, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if old, ok := h.conns[serverUUID]; ok {
		old.cancel()
		old.failPending("connection replaced")
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &agentConn{
		serverUUID: serverUUID,
		send:       make(chan []byte, 16),
		pending:    make(map[string]chan proto.Response),
		ctx:        ctx,
		cancel:     cancel,
	}
	h.conns[serverUUID] = c
	h.updateServerStatus(serverUUID, "online", "")
	h.log.Info("agent connected", "server", serverUUID)
	return c, nil
}

// Unregister removes an Agent connection, cancels its context, fails any
// pending Send callers with "agent disconnected", and marks the server
// offline.
func (h *Hub) Unregister(serverUUID string) {
	h.mu.RLock()
	c := h.conns[serverUUID]
	h.mu.RUnlock()
	h.unregisterConn(serverUUID, c)
}

// unregisterConn removes c, but only while it is still the current connection
// for the server. When an agent reconnects before its old socket has timed
// out, the old handler exits after the new connection is registered; removing
// by UUID alone would drop the new, healthy connection.
func (h *Hub) unregisterConn(serverUUID string, c *agentConn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	current, ok := h.conns[serverUUID]
	if c != nil {
		c.cancel()
		c.failPending("agent disconnected")
		if ok && current != c {
			return // already replaced by a newer connection
		}
		delete(h.conns, serverUUID)
	}
	h.updateServerStatus(serverUUID, "offline", "agent disconnected")
	h.log.Info("agent disconnected", "server", serverUUID)
}

// Disconnect closes the live connection of a server's Agent, if there is one.
// Revoking a certificate or deleting a server must also end the session that
// is already open, not only refuse the next one.
func (h *Hub) Disconnect(serverUUID string) {
	h.mu.RLock()
	c, ok := h.conns[serverUUID]
	h.mu.RUnlock()
	if ok {
		c.cancel() // the WebSocket writer closes the socket when ctx ends
	}
}

// IsOnline returns whether an Agent for the given server is connected.
func (h *Hub) IsOnline(serverUUID string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	_, ok := h.conns[serverUUID]
	return ok
}

// Send signs a command with the newest active signing key and sends it to
// the named Agent, then waits for the specific response keyed by
// cmd.CommandID (CONC-5 / CONC-6).
func (h *Hub) Send(serverUUID string, cmd *proto.Command, timeout time.Duration) (*proto.Response, error) {
	if err := h.signer.Sign(cmd); err != nil {
		return nil, fmt.Errorf("sign command: %w", err)
	}
	return h.SendSigned(serverUUID, cmd, timeout)
}

// SendSigned sends an ALREADY-SIGNED command (cmd.Signature must be set) and
// waits for the response. This is the delivery path used by rotation, where
// the command must be signed by a specific (old) key rather than the newest.
func (h *Hub) SendSigned(serverUUID string, cmd *proto.Command, timeout time.Duration) (*proto.Response, error) {
	h.mu.RLock()
	c, ok := h.conns[serverUUID]
	h.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("agent for %s is not connected", serverUUID)
	}
	if cmd.CommandID == "" {
		return nil, errors.New("command missing CommandID")
	}
	if len(cmd.Signature) == 0 {
		return nil, errors.New("command not signed; use Hub.Send or CommandSigner.Sign first")
	}

	// Register the per-command response channel before anything else, so a
	// reply that races ahead of our second select is queued, not dropped.
	respCh := make(chan proto.Response, 1)
	c.pendingMu.Lock()
	c.pending[cmd.CommandID] = respCh
	c.pendingMu.Unlock()
	defer func() {
		c.pendingMu.Lock()
		delete(c.pending, cmd.CommandID)
		c.pendingMu.Unlock()
	}()

	payload, err := json.Marshal(cmd)
	if err != nil {
		return nil, fmt.Errorf("marshal command: %w", err)
	}

	select {
	case c.send <- payload:
	case <-time.After(5 * time.Second):
		return nil, errors.New("send timeout: agent not consuming")
	case <-c.ctx.Done():
		return nil, errors.New("agent connection closed")
	}

	select {
	case resp := <-respCh:
		return &resp, nil
	case <-time.After(timeout):
		return nil, errors.New("response timeout")
	case <-c.ctx.Done():
		return nil, errors.New("agent connection closed")
	}
}

// RotateSigningKey switches the master to a new signing key WITHOUT breaking
// live agents:
//
//  1. Every connected agent receives a key.rotate command carrying the new
//     public key + key_id, SIGNED BY THE OLD (still-trusted) KEY. Agents add
//     the new key to their trusted set and persist it to disk.
//  2. Only after the pushes, the new key becomes the signer's newest key, so
//     every subsequent command is signed with it.
//
// Per-agent push failures are logged and do NOT abort the rotation — the
// rotation is already persisted by the caller (internal/signing rows); an
// agent that missed the push keeps verifying with the old key during the
// overlap window and picks the new key up on its next key.rotate/re-enroll.
// Returns the number of agents that acknowledged the rotation.
func (h *Hub) RotateSigningKey(newPriv ed25519.PrivateKey, newKeyID string) int {
	oldKeyID := h.signer.NewestKeyID()
	if oldKeyID == "" {
		h.log.Error("key rotation: no current signing key to sign key.rotate with")
		return 0
	}
	if newPriv == nil || newKeyID == "" {
		h.log.Error("key rotation: new key material missing")
		return 0
	}
	pubB64 := base64.StdEncoding.EncodeToString(newPriv.Public().(ed25519.PublicKey))
	now := time.Now().Unix()

	notified := 0
	for _, uuid := range h.ConnectedServers() {
		cmd := &proto.Command{
			ServerID:  uuid,
			CommandID: proto.NewCommandID(),
			Action:    proto.ActionKeyRotate,
			Params: map[string]any{
				"new_pub_b64": pubB64,
				"key_id":      newKeyID,
			},
		}
		if err := h.signer.SignWith(oldKeyID, cmd); err != nil {
			h.log.Error("key rotation: sign key.rotate", "server", uuid, "err", err)
			continue
		}
		resp, err := h.SendSigned(uuid, cmd, 10*time.Second)
		if err != nil {
			h.log.Warn("key rotation: push to agent failed (agent keeps old key for the overlap window)",
				"server", uuid, "err", err)
			continue
		}
		if !resp.OK {
			h.log.Warn("key rotation: agent rejected key.rotate", "server", uuid, "err", resp.Error)
			continue
		}
		notified++
	}

	// Flip the active signing pointer only after every push attempt.
	h.signer.AddKey(newPriv, newKeyID, now)
	h.log.Info("signing key rotated", "old_key", oldKeyID, "new_key", newKeyID, "agents_notified", notified)
	return notified
}

// DeliverResponse routes a response from an Agent to the waiting Send caller
// by looking up the response channel keyed by resp.CommandID (CONC-5 /
// CONC-6). If no caller is waiting (e.g. it already timed out and removed
// its entry, or the CommandID is unknown) the response is dropped with an
// error so the caller can log it.
func (h *Hub) DeliverResponse(serverUUID string, resp proto.Response) error {
	h.mu.RLock()
	c, ok := h.conns[serverUUID]
	h.mu.RUnlock()
	if !ok {
		return errors.New("no connection for server")
	}
	c.pendingMu.Lock()
	ch, ok := c.pending[resp.CommandID]
	c.pendingMu.Unlock()
	if !ok {
		return errors.New("no pending request for command_id")
	}
	select {
	case ch <- resp:
		return nil
	default:
		// Channel is buffered(1) and already occupied — shouldn't happen in
		// normal operation, but be defensive against a duplicate reply.
		return errors.New("response channel full")
	}
}

// Outbound returns the channel an Agent's WebSocket reader should consume.
func (c *agentConn) Outbound() <-chan []byte { return c.send }

// Context returns the connection's context.
func (c *agentConn) Context() context.Context { return c.ctx }

// failPending delivers an error response to every Send caller currently
// blocked on this connection, so they return immediately instead of waiting
// for the full timeout (CONC-7). The caller must NOT hold pendingMu. Each
// channel is buffered(1) so the non-blocking send cannot stall.
func (c *agentConn) failPending(msg string) {
	c.pendingMu.Lock()
	defer c.pendingMu.Unlock()
	for cmdID, ch := range c.pending {
		select {
		case ch <- proto.Response{CommandID: cmdID, OK: false, Error: msg}:
		default:
		}
	}
}

// SetStatusObserver installs a callback fired when a server's status
// TRANSITIONS (e.g. offline -> online). The master uses it to publish
// server.online / server.offline events on the notification bus. The
// callback receives the numeric server id + name (so the UI can render a
// friendly message) and must never block (it is called on the WS read
// path).
func (h *Hub) SetStatusObserver(fn func(serverID int64, serverName, oldStatus, newStatus string)) {
	h.statusMu.Lock()
	h.statusObserver = fn
	h.statusMu.Unlock()
}

// notifyStatusChange runs the observer for a detected transition.
func (h *Hub) notifyStatusChange(serverID int64, serverName, oldStatus, newStatus string) {
	h.statusMu.RLock()
	fn := h.statusObserver
	h.statusMu.RUnlock()
	if fn != nil {
		fn(serverID, serverName, oldStatus, newStatus)
	}
}

// setServerStatus updates a server's status, detecting the transition and
// firing the status observer when the value actually changed.
func (h *Hub) setServerStatus(serverUUID, status, msg string) {
	if h.db == nil {
		return
	}
	var (
		sid       int64
		name      string
		oldStatus string
	)
	err := h.db.QueryRow(`SELECT id, name, status FROM servers WHERE uuid = ?`, serverUUID).
		Scan(&sid, &name, &oldStatus)
	if err != nil {
		// Row may not exist yet (enrollment race); fall back to the blind update.
		_, _ = h.db.Exec(
			`UPDATE servers SET status = ?, status_message = ?, last_seen_at = ?, updated_at = ? WHERE uuid = ?`,
			status, msg, time.Now(), time.Now(), serverUUID,
		)
		return
	}
	_, err = h.db.Exec(
		`UPDATE servers SET status = ?, status_message = ?, last_seen_at = ?, updated_at = ? WHERE uuid = ?`,
		status, msg, time.Now(), time.Now(), serverUUID,
	)
	if err != nil {
		h.log.Error("update server status", "server", serverUUID, "err", err)
		return
	}
	if oldStatus != status {
		h.notifyStatusChange(sid, name, oldStatus, status)
	}
}

// updateServerStatus updates the servers table (and fires the status
// observer on a transition — see SetStatusObserver).
func (h *Hub) updateServerStatus(serverUUID, status, msg string) {
	h.setServerStatus(serverUUID, status, msg)
}

// RecordHeartbeat updates last_seen_at and marks the server online (firing
// the status observer on an offline -> online transition).
func (h *Hub) RecordHeartbeat(serverUUID string) {
	if h.db == nil {
		return
	}
	h.setServerStatus(serverUUID, "online", "")
}

// ConnectedServers returns the UUIDs of all connected Agents.
func (h *Hub) ConnectedServers() []string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]string, 0, len(h.conns))
	for k := range h.conns {
		out = append(out, k)
	}
	return out
}
