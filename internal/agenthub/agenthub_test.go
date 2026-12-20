package agenthub

import (
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/mrmhthegreat/gopilot/internal/proto"
	_ "modernc.org/sqlite"
)

// testHub creates a Hub with an in-memory DB.
func testHub(t *testing.T) *Hub {
	t.Helper()
	db, err := sql.Open("sqlite", "file::memory:?cache=shared")
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	// Create a minimal servers table for status updates.
	_, err = db.Exec(`CREATE TABLE IF NOT EXISTS servers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                uuid TEXT UNIQUE NOT NULL,
                name TEXT, ip TEXT, status TEXT, status_message TEXT,
                last_seen_at DATETIME, updated_at DATETIME)`)
	if err != nil {
		t.Fatalf("create servers table: %v", err)
	}
	// Insert a test server.
	_, _ = db.Exec(`INSERT INTO servers (uuid, name, ip, status) VALUES ('srv-uuid-1', 'test', '10.0.0.1', 'offline')`)

	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer := NewCommandSigner(priv, "key-1")
	return New(db, log, signer)
}

// TestRegister_Unregister verifies the hub tracks connections.
func TestRegister_Unregister(t *testing.T) {
	h := testHub(t)
	c, err := h.Register("srv-uuid-1")
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if !h.IsOnline("srv-uuid-1") {
		t.Error("should be online after Register")
	}
	// Cancel to simulate disconnect.
	c.cancel()
	h.Unregister("srv-uuid-1")
	if h.IsOnline("srv-uuid-1") {
		t.Error("should be offline after Unregister")
	}
}

// TestSend_NotConnected verifies Send fails when no Agent is connected.
func TestSend_NotConnected(t *testing.T) {
	h := testHub(t)
	cmd := &proto.Command{
		ServerID:  "srv-uuid-1",
		CommandID: proto.NewCommandID(),
		Action:    "nginx.reload",
		Params:    map[string]any{},
	}
	_, err := h.Send("srv-uuid-1", cmd, time.Second)
	if err == nil {
		t.Fatal("Send to disconnected agent should fail")
	}
}

// TestSend_WithResponse verifies Send delivers the command and returns the
// response when the Agent replies.
func TestSend_WithResponse(t *testing.T) {
	h := testHub(t)
	c, _ := h.Register("srv-uuid-1")

	// Simulate the Agent: read the command from Outbound, then deliver a
	// response.
	go func() {
		select {
		case payload := <-c.Outbound():
			// Parse the command to get the CommandID.
			// (In a real Agent this would be the WebSocket read.)
			_ = payload
			// Deliver a success response.
			h.DeliverResponse("srv-uuid-1", proto.Response{
				CommandID: "fake-cmd-id",
				OK:        true,
			})
		case <-time.After(2 * time.Second):
			t.Error("agent did not receive command in time")
		}
	}()

	cmd := &proto.Command{
		ServerID:  "srv-uuid-1",
		CommandID: "fake-cmd-id",
		Action:    "nginx.reload",
		Params:    map[string]any{},
	}
	resp, err := h.Send("srv-uuid-1", cmd, 2*time.Second)
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if !resp.OK {
		t.Error("response should be OK")
	}
}

// TestSend_Timeout verifies Send returns an error when the Agent doesn't
// respond in time.
func TestSend_Timeout(t *testing.T) {
	h := testHub(t)
	c, _ := h.Register("srv-uuid-1")
	// Don't deliver a response. The Agent goroutine just consumes the
	// command but never replies.
	go func() {
		<-c.Outbound()
		// intentionally no response
	}()

	cmd := &proto.Command{
		ServerID:  "srv-uuid-1",
		CommandID: "cmd-2",
		Action:    "nginx.reload",
		Params:    map[string]any{},
	}
	_, err := h.Send("srv-uuid-1", cmd, 200*time.Millisecond)
	if err == nil {
		t.Fatal("Send should timeout")
	}
}

// TestRegister_ReplacesOld verifies that a second Register for the same
// server cancels the first connection.
func TestRegister_ReplacesOld(t *testing.T) {
	h := testHub(t)
	c1, _ := h.Register("srv-uuid-1")
	c2, _ := h.Register("srv-uuid-1")
	// c1 should be cancelled.
	select {
	case <-c1.Context().Done():
		// good
	case <-time.After(100 * time.Millisecond):
		t.Error("old connection should be cancelled when a new one registers")
	}
	_ = c2
}
