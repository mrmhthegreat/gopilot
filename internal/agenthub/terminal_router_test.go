package agenthub

// terminal_router_test.go: verifies the Hub routes terminal.* events from
// Agents to the installed TerminalRouter, and log-and-drops them when no
// router is installed (the agent WS must never die because the optional
// terminal feature is missing).

import (
	"errors"
	"testing"

	"github.com/mrmhthegreat/gopilot/internal/proto"
)

// fakeTerminalRouter records the events handed to it.
type fakeTerminalRouter struct {
	gotServerUUID string
	gotEvent      proto.Event
	err           error
	calls         int
}

func (f *fakeTerminalRouter) DeliverTerminalOutput(serverUUID string, evt proto.Event) error {
	f.calls++
	f.gotServerUUID = serverUUID
	f.gotEvent = evt
	return f.err
}

// TestHandleEvent_TerminalOutputRoutesToRouter verifies handleEvent dispatches
// terminal.output (and terminal.exit) events through the Hub's router.
func TestHandleEvent_TerminalOutputRoutesToRouter(t *testing.T) {
	h := testHub(t)
	wsHandler := NewWSHandler(h, h.log)
	fake := &fakeTerminalRouter{}
	h.SetTerminalRouter(fake)

	evt := proto.Event{
		ServerID: "srv-uuid-1",
		Type:     "terminal.output",
		Payload:  map[string]any{"session_id": "s1", "data_b64": "aGVsbG8="},
	}
	wsHandler.handleEvent("srv-uuid-1", evt)
	if fake.calls != 1 {
		t.Fatalf("router calls = %d, want 1", fake.calls)
	}
	if fake.gotServerUUID != "srv-uuid-1" {
		t.Errorf("serverUUID = %q, want srv-uuid-1", fake.gotServerUUID)
	}
	if fake.gotEvent.Type != "terminal.output" {
		t.Errorf("event type = %q, want terminal.output", fake.gotEvent.Type)
	}

	// terminal.exit is routed the same way.
	wsHandler.handleEvent("srv-uuid-1", proto.Event{ServerID: "srv-uuid-1", Type: "terminal.exit"})
	if fake.calls != 2 {
		t.Errorf("router calls after exit event = %d, want 2", fake.calls)
	}
}

// TestDeliverTerminalOutput_NoRouter verifies the log-and-drop behavior when
// no router is installed: DeliverTerminalOutput returns an error (which the
// WS handler only debug-logs) instead of panicking.
func TestDeliverTerminalOutput_NoRouter(t *testing.T) {
	h := testHub(t)
	err := h.DeliverTerminalOutput("srv-uuid-1", proto.Event{Type: "terminal.output"})
	if err == nil {
		t.Fatal("expected an error when no router is installed")
	}
}

// TestDeliverTerminalOutput_RouterErrorPropagates verifies router errors are
// surfaced (logged by the WS handler, never fatal).
func TestDeliverTerminalOutput_RouterErrorPropagates(t *testing.T) {
	h := testHub(t)
	fake := &fakeTerminalRouter{err: errors.New("no live browser session")}
	h.SetTerminalRouter(fake)
	err := h.DeliverTerminalOutput("srv-uuid-1", proto.Event{Type: "terminal.output"})
	if err == nil || err.Error() != "no live browser session" {
		t.Fatalf("err = %v, want the router error", err)
	}
}
