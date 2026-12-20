package agent

// actions_terminal.go: the web-terminal PTY actions.
//
// The web terminal is the ONE explicit shell path in GoPilot (Invariant I3 in
// docs/THREAT_MODEL.md is "no arbitrary shell" — the terminal is the tightly
// gated exception, see section 6.3 / R1). The browser talks to a Master WS
// endpoint; the Master forwards typed terminal.* actions over the EXISTING
// mTLS agent WebSocket, and the Agent bridges them onto a local PTY:
//
//	terminal.start   {rows, cols}             -> {session_id}   (Response)
//	terminal.input   {session_id, data_b64}   -> writes to PTY stdin
//	terminal.resize  {session_id, cols, rows} -> pty.Setsize
//	terminal.kill    {session_id}             -> closes the PTY + kills bash
//
// PTY output is pushed asynchronously to the Master as proto.Events:
//
//	terminal.output {session_id, data_b64}    (every read chunk)
//	terminal.exit   {session_id}              (bash exited / PTY closed)
//
// Security caps enforced here (docs/THREAT_MODEL.md section 6.3):
//   - max 2 concurrent PTY sessions per Agent,
//   - 5-minute idle timeout (a reaper goroutine kills idle sessions),
//   - 30-minute hard lifetime cap,
//   - decoded input writes capped at 64 KiB per message,
//   - all sessions are killed when the agent WS closes / the agent shuts down.
//
// This file uses github.com/creack/pty and only builds on Unix-likes; the
// agent targets Linux servers (the tests are tagged //go:build linux).

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/creack/pty"

	"github.com/mhmhthegreat/gopilot/internal/proto"
)

// Terminal session caps (threat model 6.3 / R1).
const (
	maxTerminalSessions = 2                // hard cap of concurrent PTYs per Agent
	terminalIdleTimeout = 5 * time.Minute  // reaper kills sessions idle longer
	terminalMaxLifetime = 30 * time.Minute // hard lifetime cap per session
	terminalReadBuf     = 64 * 1024        // PTY read chunk size
	terminalMaxInput    = 64 * 1024        // max decoded size of one input write
	terminalMaxRowsCols = 500              // rows/cols upper bound
)

// terminalSession is one live PTY bridged to the Master.
type terminalSession struct {
	id           string
	ptmx         *os.File // the pty master fd (we read/write this)
	cmd          *exec.Cmd
	startedAt    time.Time
	lastActivity time.Time
	closed       chan struct{}
	closeOnce    sync.Once
}

// Agent-wide terminal session bookkeeping. The Executor methods below are
// invoked from the agent's command goroutines, so access is mutex-guarded.
var (
	termMu         sync.Mutex
	termSessions   = map[string]*terminalSession{}
	termReaperOnce sync.Once
)

// startTerminalReaper lazily starts the idle/hard-cap reaper goroutine (once
// per process) when the first session is created.
func (e *Executor) startTerminalReaper() {
	termReaperOnce.Do(func() {
		go func() {
			ticker := time.NewTicker(30 * time.Second)
			defer ticker.Stop()
			for range ticker.C {
				e.reapTerminalSessions()
			}
		}()
	})
}

// reapTerminalSessions kills sessions past the idle timeout or hard lifetime
// cap. It runs every 30s from the reaper goroutine.
func (e *Executor) reapTerminalSessions() {
	now := time.Now()
	termMu.Lock()
	var doomed []*terminalSession
	for id, s := range termSessions {
		if now.Sub(s.lastActivity) > terminalIdleTimeout ||
			now.Sub(s.startedAt) > terminalMaxLifetime {
			doomed = append(doomed, s)
			delete(termSessions, id)
		}
	}
	termMu.Unlock()
	for _, s := range doomed {
		e.log.Info("terminal session reaped", "session_id", s.id,
			"idle", now.Sub(s.lastActivity).Round(time.Second).String(),
			"lifetime", now.Sub(s.startedAt).Round(time.Second).String())
		s.close()
		e.pushTerminalEvent("terminal.exit", s.id, nil)
	}
}

// terminalStart opens a new PTY running /bin/bash and returns its session id.
func (e *Executor) terminalStart(ctx context.Context, params map[string]any) (any, error) {
	rows := getInt(params, "rows")
	cols := getInt(params, "cols")
	if rows <= 0 {
		rows = 24 // xterm.js default
	}
	if cols <= 0 {
		cols = 80
	}
	if rows < 2 || rows > terminalMaxRowsCols {
		return nil, fmt.Errorf("rows must be 2-%d", terminalMaxRowsCols)
	}
	if cols < 2 || cols > terminalMaxRowsCols {
		return nil, fmt.Errorf("cols must be 2-%d", terminalMaxRowsCols)
	}

	// Hard cap: at most maxTerminalSessions concurrent PTYs.
	termMu.Lock()
	if len(termSessions) >= maxTerminalSessions {
		termMu.Unlock()
		return nil, fmt.Errorf("terminal session limit reached (max %d)", maxTerminalSessions)
	}
	// Reserve the slot before starting the process so two racing starts
	// cannot both pass the cap.
	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		termMu.Unlock()
		return nil, fmt.Errorf("terminal.start: session id: %w", err)
	}
	sess := &terminalSession{
		id:           hex.EncodeToString(idBytes),
		startedAt:    time.Now(),
		lastActivity: time.Now(),
		closed:       make(chan struct{}),
	}
	termSessions[sess.id] = sess
	termMu.Unlock()

	// Open the PTY. bash is started with a fixed argument array (no shell
	// string is ever interpolated); the env is the agent's env plus a sane
	// TERM/HOME so bash renders an interactive prompt.
	cmd := exec.Command("/bin/bash")
	cmd.Env = append(os.Environ(),
		"TERM=xterm-256color",
		"HOME=/root",
	)
	ws := &pty.Winsize{Rows: uint16(rows), Cols: uint16(cols)}
	ptmx, err := pty.StartWithSize(cmd, ws)
	if err != nil {
		termMu.Lock()
		delete(termSessions, sess.id)
		termMu.Unlock()
		return nil, fmt.Errorf("terminal.start: pty: %w", err)
	}
	sess.ptmx = ptmx
	sess.cmd = cmd
	e.startTerminalReaper()
	e.log.Info("terminal session started", "session_id", sess.id, "pid", cmd.Process.Pid)

	// Reader goroutine: pump PTY output to the Master as terminal.output
	// events, then push terminal.exit when the PTY closes (bash exited).
	go func() {
		defer func() {
			// Session over: clean up + notify the Master.
			termMu.Lock()
			if cur, ok := termSessions[sess.id]; ok && cur == sess {
				delete(termSessions, sess.id)
			}
			termMu.Unlock()
			sess.close()
			e.pushTerminalEvent("terminal.exit", sess.id, nil)
		}()
		buf := make([]byte, terminalReadBuf)
		for {
			n, rerr := ptmx.Read(buf)
			if n > 0 {
				chunk := make([]byte, n)
				copy(chunk, buf[:n])
				e.pushTerminalEvent("terminal.output", sess.id, chunk)
			}
			if rerr != nil {
				return
			}
		}
	}()

	return map[string]any{"session_id": sess.id}, nil
}

// terminalInput writes base64-encoded keystrokes to the PTY stdin.
func (e *Executor) terminalInput(ctx context.Context, params map[string]any) (any, error) {
	sess, err := lookupTerminalSession(params)
	if err != nil {
		return nil, err
	}
	data, err := base64.StdEncoding.DecodeString(getString(params, "data_b64"))
	if err != nil {
		return nil, fmt.Errorf("terminal.input: bad base64: %w", err)
	}
	if len(data) == 0 {
		return map[string]any{"ok": true, "bytes": 0}, nil
	}
	if len(data) > terminalMaxInput {
		return nil, fmt.Errorf("terminal.input: decoded input too large (%d > %d)", len(data), terminalMaxInput)
	}
	// A short write on a PTY fd is practically impossible (it's a pipe with
	// a large buffer), but check anyway so we never silently drop input.
	if _, werr := sess.ptmx.Write(data); werr != nil {
		return nil, fmt.Errorf("terminal.input: write: %w", werr)
	}
	termMu.Lock()
	sess.lastActivity = time.Now()
	termMu.Unlock()
	return map[string]any{"ok": true, "bytes": len(data)}, nil
}

// terminalResize resizes the PTY window.
func (e *Executor) terminalResize(ctx context.Context, params map[string]any) (any, error) {
	sess, err := lookupTerminalSession(params)
	if err != nil {
		return nil, err
	}
	rows := getInt(params, "rows")
	cols := getInt(params, "cols")
	if rows < 2 || rows > terminalMaxRowsCols {
		return nil, fmt.Errorf("rows must be 2-%d", terminalMaxRowsCols)
	}
	if cols < 2 || cols > terminalMaxRowsCols {
		return nil, fmt.Errorf("cols must be 2-%d", terminalMaxRowsCols)
	}
	if err := pty.Setsize(sess.ptmx, &pty.Winsize{Rows: uint16(rows), Cols: uint16(cols)}); err != nil {
		return nil, fmt.Errorf("terminal.resize: %w", err)
	}
	termMu.Lock()
	sess.lastActivity = time.Now()
	termMu.Unlock()
	return map[string]any{"ok": true, "rows": rows, "cols": cols}, nil
}

// terminalKill closes a session at the Master's request (browser disconnected).
func (e *Executor) terminalKill(ctx context.Context, params map[string]any) (any, error) {
	id := getString(params, "session_id")
	if id == "" {
		return nil, fmt.Errorf("terminal.kill: session_id is required")
	}
	termMu.Lock()
	sess, ok := termSessions[id]
	if ok {
		delete(termSessions, id)
	}
	termMu.Unlock()
	if !ok {
		// Already gone (bash exited or was reaped) — treat as success so the
		// Master's cleanup is idempotent.
		return map[string]any{"ok": true, "already_closed": true}, nil
	}
	sess.close()
	e.log.Info("terminal session killed", "session_id", id)
	return map[string]any{"ok": true}, nil
}

// KillAllTerminalSessions kills every live PTY. Called when the agent's WS
// to the Master closes (Agent.Run returns) and on agent shutdown, so a
// dropped connection can never leave orphaned root shells behind.
func (e *Executor) KillAllTerminalSessions() {
	termMu.Lock()
	sessions := make([]*terminalSession, 0, len(termSessions))
	for id, s := range termSessions {
		sessions = append(sessions, s)
		delete(termSessions, id)
	}
	termMu.Unlock()
	for _, s := range sessions {
		e.log.Info("terminal session killed (agent disconnect)", "session_id", s.id)
		s.close()
	}
}

// lookupTerminalSession fetches a session by the session_id param.
func lookupTerminalSession(params map[string]any) (*terminalSession, error) {
	id := getString(params, "session_id")
	if id == "" {
		return nil, fmt.Errorf("session_id is required")
	}
	termMu.Lock()
	defer termMu.Unlock()
	sess, ok := termSessions[id]
	if !ok {
		return nil, fmt.Errorf("unknown terminal session %q", id)
	}
	return sess, nil
}

// close terminates the PTY and its process. Idempotent (closeOnce): both the
// reader goroutine and terminalKill/killAll may race to close a session.
func (s *terminalSession) close() {
	s.closeOnce.Do(func() {
		close(s.closed)
		if s.ptmx != nil {
			_ = s.ptmx.Close() // sends SIGHUP to the session on Linux
		}
		if s.cmd != nil && s.cmd.Process != nil {
			_ = s.cmd.Process.Kill()
			// Reap the zombie without blocking the caller; cmd.Wait in the
			// reader goroutine would also work, but the reader may already
			// have returned.
			go func(c *exec.Cmd) { _ = c.Wait() }(s.cmd)
		}
	})
}

// pushTerminalEvent sends an asynchronous terminal event to the Master via
// the Agent's WS (log-and-drop when no sender is wired, e.g. in tests).
func (e *Executor) pushTerminalEvent(evtType, sessionID string, data []byte) {
	e.eventMu.RLock()
	fn := e.sendEvent
	e.eventMu.RUnlock()
	if fn == nil {
		e.log.Debug("terminal event dropped (no event sender wired)",
			"type", evtType, "session_id", sessionID, "bytes", len(data))
		return
	}
	payload := map[string]any{"session_id": sessionID}
	if data != nil {
		payload["data_b64"] = base64.StdEncoding.EncodeToString(data)
	}
	fn(proto.Event{Type: evtType, Payload: payload})
}
