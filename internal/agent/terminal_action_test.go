//go:build linux

package agent

// terminal_action_test.go: end-to-end tests for the PTY terminal actions.
//
// These tests spawn REAL bash PTYs, so they are Linux-only (creack/pty) and
// skipped when /bin/bash is missing (e.g. minimal containers). They must
// never run on non-Linux platforms — hence the build tag.

import (
	"context"
	"encoding/base64"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mrmhthegreat/gopilot/internal/proto"
)

// fakeTerminalEventSink collects the events pushed via SetEventSender.
type fakeTerminalEventSink struct {
	mu    sync.Mutex
	ch    chan proto.Event
	drain bool
}

func newFakeTerminalEventSink() *fakeTerminalEventSink {
	return &fakeTerminalEventSink{ch: make(chan proto.Event, 256)}
}

func (f *fakeTerminalEventSink) send(evt proto.Event) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.drain {
		return
	}
	select {
	case f.ch <- evt:
	default: // never block the PTY reader goroutine
	}
}

// waitForOutput blocks until an output event whose decoded payload contains
// want, or times out.
func (f *fakeTerminalEventSink) waitForOutput(t *testing.T, sessionID, want string) []byte {
	t.Helper()
	deadline := time.After(15 * time.Second)
	for {
		select {
		case evt := <-f.ch:
			if evt.Type != "terminal.output" {
				continue
			}
			p := evt.Payload.(map[string]any)
			if sessionID != "" && p["session_id"] != sessionID {
				continue
			}
			b64, _ := p["data_b64"].(string)
			data, err := base64.StdEncoding.DecodeString(b64)
			if err != nil {
				t.Fatalf("bad data_b64 in event: %v", err)
			}
			if strings.Contains(string(data), want) {
				return data
			}
		case <-deadline:
			t.Fatalf("timed out waiting for PTY output containing %q", want)
		}
	}
}

// requireBash skips the test when bash is unavailable.
func requireBash(t *testing.T) {
	t.Helper()
	if _, err := os.Stat("/bin/bash"); err != nil {
		t.Skip("/bin/bash not available; skipping PTY test")
	}
}

// TestTerminalLifecycle exercises start -> input -> output -> resize -> kill
// against a real bash PTY.
func TestTerminalLifecycle(t *testing.T) {
	requireBash(t)
	e := testExecutor()
	defer e.KillAllTerminalSessions()
	sink := newFakeTerminalEventSink()
	e.SetEventSender(sink.send)

	ctx := context.Background()

	// 1. terminal.start opens a PTY.
	res, err := e.Execute(ctx, "terminal.start", map[string]any{"rows": 24, "cols": 80})
	if err != nil {
		t.Fatalf("terminal.start: %v", err)
	}
	startMap, ok := res.(map[string]any)
	if !ok {
		t.Fatalf("terminal.start result type = %T, want map", res)
	}
	sessionID, _ := startMap["session_id"].(string)
	if sessionID == "" {
		t.Fatal("terminal.start returned no session_id")
	}
	// The session must be in the bookkeeping map.
	termMu.Lock()
	_, live := termSessions[sessionID]
	termMu.Unlock()
	if !live {
		t.Fatal("session not registered after terminal.start")
	}

	// 2. Wait for bash's prompt output, then write a command and read the
	// echoed result as a terminal.output event.
	sink.waitForOutput(t, sessionID, "") // any first output (bash banner/prompt)
	input := base64.StdEncoding.EncodeToString([]byte("echo hello-from-gopilot\n"))
	if _, err := e.Execute(ctx, "terminal.input", map[string]any{
		"session_id": sessionID, "data_b64": input,
	}); err != nil {
		t.Fatalf("terminal.input: %v", err)
	}
	out := sink.waitForOutput(t, sessionID, "hello-from-gopilot")
	if !strings.Contains(string(out), "hello-from-gopilot") {
		t.Fatalf("output = %q, want it to contain hello-from-gopilot", string(out))
	}

	// 3. terminal.resize does not error.
	if _, err := e.Execute(ctx, "terminal.resize", map[string]any{
		"session_id": sessionID, "cols": 120, "rows": 40,
	}); err != nil {
		t.Fatalf("terminal.resize: %v", err)
	}

	// 4. terminal.kill cleans up.
	if _, err := e.Execute(ctx, "terminal.kill", map[string]any{
		"session_id": sessionID,
	}); err != nil {
		t.Fatalf("terminal.kill: %v", err)
	}
	termMu.Lock()
	_, live = termSessions[sessionID]
	termMu.Unlock()
	if live {
		t.Fatal("session still registered after terminal.kill")
	}
	// Input/resize on the killed session must now fail.
	if _, err := e.Execute(ctx, "terminal.input", map[string]any{
		"session_id": sessionID, "data_b64": input,
	}); err == nil {
		t.Fatal("terminal.input on killed session should fail")
	}

	// 5. When bash itself exits ("exit"), the reader goroutine pushes a
	// terminal.exit event and cleans up the map.
	res2, err := e.Execute(ctx, "terminal.start", map[string]any{"rows": 24, "cols": 80})
	if err != nil {
		t.Fatalf("second terminal.start: %v", err)
	}
	sid2 := res2.(map[string]any)["session_id"].(string)
	if _, err := e.Execute(ctx, "terminal.input", map[string]any{
		"session_id": sid2, "data_b64": base64.StdEncoding.EncodeToString([]byte("exit\n")),
	}); err != nil {
		t.Fatalf("terminal.input exit: %v", err)
	}
	// Wait for the terminal.exit event for sid2.
	deadline := time.After(15 * time.Second)
	for {
		select {
		case evt := <-sink.ch:
			if evt.Type == "terminal.exit" && evt.Payload.(map[string]any)["session_id"] == sid2 {
				goto exited
			}
		case <-deadline:
			t.Fatal("timed out waiting for terminal.exit after bash exited")
		}
	}
exited:
	termMu.Lock()
	_, live = termSessions[sid2]
	termMu.Unlock()
	if live {
		t.Fatal("session still registered after bash exited")
	}
}

// TestTerminalSessionCap verifies the hard cap of 2 concurrent sessions: the
// third terminal.start must fail.
func TestTerminalSessionCap(t *testing.T) {
	requireBash(t)
	e := testExecutor()
	defer e.KillAllTerminalSessions()
	// The lifecycle test may leave nothing behind (it kills its sessions),
	// but be defensive: clear all sessions so the cap math is deterministic.
	e.KillAllTerminalSessions()

	ctx := context.Background()
	ids := make([]string, 0, 2)
	for i := 0; i < maxTerminalSessions; i++ {
		res, err := e.Execute(ctx, "terminal.start", map[string]any{"rows": 24, "cols": 80})
		if err != nil {
			t.Fatalf("start %d: %v", i+1, err)
		}
		ids = append(ids, res.(map[string]any)["session_id"].(string))
	}
	// Third start must fail with the cap error.
	_, err := e.Execute(ctx, "terminal.start", map[string]any{"rows": 24, "cols": 80})
	if err == nil {
		t.Fatal("third terminal.start should fail (cap = 2)")
	}
	if !strings.Contains(err.Error(), "session limit") {
		t.Errorf("cap error = %q, want it to mention the session limit", err.Error())
	}
	// Kill one; a new start must succeed again.
	if _, err := e.Execute(ctx, "terminal.kill", map[string]any{"session_id": ids[0]}); err != nil {
		t.Fatalf("kill: %v", err)
	}
	if _, err := e.Execute(ctx, "terminal.start", map[string]any{"rows": 24, "cols": 80}); err != nil {
		t.Fatalf("start after kill should succeed: %v", err)
	}
}

// TestTerminalValidation verifies parameter validation without needing a PTY.
func TestTerminalValidation(t *testing.T) {
	e := testExecutor()
	defer e.KillAllTerminalSessions()
	ctx := context.Background()

	if _, err := e.Execute(ctx, "terminal.start", map[string]any{"rows": 0, "cols": 0}); err != nil {
		t.Logf("start with 0x0: %v (rows/cols 0 default to 24x80 — acceptable)", err)
	}
	if _, err := e.Execute(ctx, "terminal.start", map[string]any{"rows": 9999, "cols": 80}); err == nil {
		// If it started, kill it so it does not leak into other tests.
		e.KillAllTerminalSessions()
		t.Fatal("rows=9999 should be rejected")
	}
	if _, err := e.Execute(ctx, "terminal.input", map[string]any{"session_id": "nope", "data_b64": "aGk="}); err == nil {
		t.Fatal("input for unknown session should fail")
	}
	if _, err := e.Execute(ctx, "terminal.input", map[string]any{}); err == nil {
		t.Fatal("input without session_id should fail")
	}
	if _, err := e.Execute(ctx, "terminal.resize", map[string]any{"session_id": "nope", "rows": 24, "cols": 80}); err == nil {
		t.Fatal("resize for unknown session should fail")
	}
	if _, err := e.Execute(ctx, "terminal.kill", map[string]any{"session_id": "nope"}); err != nil {
		t.Fatalf("kill of unknown session should succeed idempotently: %v", err)
	}
}
