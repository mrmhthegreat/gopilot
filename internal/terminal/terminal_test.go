package terminal

import (
	"database/sql"
	"testing"

	_ "modernc.org/sqlite"
)

func testManager(t *testing.T) *Manager {
	db, err := sql.Open("sqlite", "file::memory:?cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	return NewManager(db)
}

// TestDisabledByDefault verifies the terminal is OFF by default.
func TestDisabledByDefault(t *testing.T) {
	m := testManager(t)
	if m.Enabled() {
		t.Error("terminal should be disabled by default")
	}
}

// TestStartSession_Disabled verifies sessions can't start when disabled.
func TestStartSession_Disabled(t *testing.T) {
	m := testManager(t)
	_, err := m.StartSession("s1", 1, "admin", 1)
	if err == nil {
		t.Error("should fail when disabled")
	}
}

// TestStartSession_Enabled verifies sessions work when enabled.
func TestStartSession_Enabled(t *testing.T) {
	m := testManager(t)
	m.SetEnabled(true)
	sess, err := m.StartSession("s1", 1, "admin", 1)
	if err != nil {
		t.Fatalf("StartSession: %v", err)
	}
	if sess.ID != "s1" {
		t.Errorf("ID = %q, want s1", sess.ID)
	}
	if m.ActiveSessions() != 1 {
		t.Error("should have 1 active session")
	}
}

// TestEndSession verifies EndSession removes the session.
func TestEndSession(t *testing.T) {
	m := testManager(t)
	m.SetEnabled(true)
	m.StartSession("s1", 1, "admin", 1)
	m.EndSession("s1", "test")
	if m.ActiveSessions() != 0 {
		t.Error("should have 0 active sessions after EndSession")
	}
}

// TestRecordOutput verifies recording captures output.
func TestRecordOutput(t *testing.T) {
	m := testManager(t)
	m.SetEnabled(true)
	m.StartSession("s1", 1, "admin", 1)
	m.RecordOutput("s1", []byte("hello\n"))
	sess, ok := m.GetSession("s1")
	if !ok {
		t.Fatal("session not found")
	}
	if string(sess.Recording) != "hello\n" {
		t.Errorf("recording = %q, want hello\\n", string(sess.Recording))
	}
}
