package agenthub

import "testing"

// An agent that reconnects before its old socket timed out must stay online
// when the old handler finally exits.
func TestReconnect_OldHandlerDoesNotDropNewConnection(t *testing.T) {
	h := testHub(t)
	old, err := h.Register("srv-uuid-1")
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := h.Register("srv-uuid-1")
	if err != nil {
		t.Fatal(err)
	}
	h.unregisterConn("srv-uuid-1", old)
	if !h.IsOnline("srv-uuid-1") || fresh.Context().Err() != nil {
		t.Fatal("the old connection's cleanup dropped the new connection")
	}
	var status string
	if err := h.db.QueryRow(`SELECT status FROM servers WHERE uuid = 'srv-uuid-1'`).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "online" {
		t.Errorf("status = %q, want online", status)
	}
}

// Revoking a certificate ends the session that is already open.
func TestDisconnect_EndsLiveSession(t *testing.T) {
	h := testHub(t)
	c, err := h.Register("srv-uuid-1")
	if err != nil {
		t.Fatal(err)
	}
	h.Disconnect("srv-uuid-1")
	if c.Context().Err() == nil {
		t.Error("the live connection is still open")
	}
	h.Disconnect("not-connected") // must not panic
}
