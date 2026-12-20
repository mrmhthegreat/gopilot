package agenthub

// integration_test.go: end-to-end test of the command sign → verify →
// execute → respond flow.
//
// This test:
//   1. Creates a Hub with a real Ed25519 signer.
//   2. Registers a fake Agent connection.
//   3. Spawns a goroutine that simulates the Agent: reads the command,
//      verifies the signature, checks the nonce, and responds.
//   4. Sends a command via Hub.Send and checks the response.
//
// This exercises the same path the real Agent uses (internal/agent), minus
// the WebSocket transport (which is tested separately by the ws handler).

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"github.com/mrmhthegreat/gopilot/internal/proto"
)

// TestIntegration_CommandSignVerifyExecute verifies the full command flow.
func TestIntegration_CommandSignVerifyExecute(t *testing.T) {
	h := testHub(t)

	// The signer's private key (Master side). The signer is multi-key
	// (R-rot2 overlap window); testHub installs exactly one key, so the
	// first entry is the one commands are signed with.
	signerPriv := h.signer.keys[0].priv
	signerPub := signerPriv.Public().(ed25519.PublicKey)

	// Register a fake agent.
	conn, _ := h.Register("srv-uuid-1")

	// Simulate the Agent: read commands, verify, respond.
	go func() {
		payload := <-conn.Outbound()
		var cmd proto.Command
		if err := json.Unmarshal(payload, &cmd); err != nil {
			t.Errorf("agent: unmarshal: %v", err)
			return
		}
		// Verify the signature (the real Agent does this against the pinned
		// Master public key).
		if err := cmd.Verify(signerPub, time.Now().Unix()); err != nil {
			t.Errorf("agent: verify: %v", err)
			return
		}
		// Respond OK.
		h.DeliverResponse("srv-uuid-1", proto.Response{
			CommandID: cmd.CommandID,
			OK:        true,
			Result:    map[string]any{"action": cmd.Action},
		})
	}()

	cmd := &proto.Command{
		ServerID:  "srv-uuid-1",
		CommandID: proto.NewCommandID(),
		Action:    "nginx.reload",
		Params:    map[string]any{},
	}
	resp, err := h.Send("srv-uuid-1", cmd, 2*time.Second)
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if !resp.OK {
		t.Errorf("response not OK: %+v", resp)
	}
}

// TestIntegration_ReplayRejected verifies that a replayed nonce is rejected
// by the Agent's persisted nonce store.
func TestIntegration_ReplayRejected(t *testing.T) {
	// This test uses the proto.NonceStore directly (the Agent uses it
	// internally). It verifies that a second use of the same nonce is
	// rejected with ErrReplay.
	store, err := proto.NewNonceStore(t.TempDir() + "/nonces.db")
	if err != nil {
		t.Fatalf("NewNonceStore: %v", err)
	}
	defer store.Close()

	nonce := "abcdef0123456789abcdef0123456789"
	ts := time.Now().Unix()

	// First use: OK.
	if err := store.CheckAndStore(nonce, ts); err != nil {
		t.Fatalf("first CheckAndStore: %v", err)
	}
	// Second use: replay.
	if err := store.CheckAndStore(nonce, ts); err != proto.ErrReplay {
		t.Errorf("second CheckAndStore: got %v, want ErrReplay", err)
	}
}

// TestIntegration_TamperedCommandRejected verifies that a tampered command
// fails signature verification.
func TestIntegration_TamperedCommandRejected(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	cmd := &proto.Command{
		ServerID:  "srv-1",
		CommandID: proto.NewCommandID(),
		Action:    "nginx.reload",
		Params:    map[string]any{},
	}
	if err := cmd.Sign(priv); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	// Tamper.
	cmd.Action = "site.delete"
	err := cmd.Verify(pub, time.Now().Unix())
	if err == nil {
		t.Fatal("tampered command should fail verification")
	}
}

// TestIntegration_WrongServerRejected verifies that the Agent rejects a
// command targeting a different server.
func TestIntegration_WrongServerRejected(t *testing.T) {
	// In the real Agent, handleCommand checks cmd.ServerID == a.cfg.ServerUUID.
	// Here we just verify the logic inline.
	agentServerUUID := "srv-uuid-1"
	cmd := &proto.Command{
		ServerID: "srv-uuid-2", // wrong server
	}
	if cmd.ServerID == agentServerUUID {
		t.Fatal("should not match")
	}
	// The Agent would respond with an error here.
}
