package server

// signing_rotation_test.go: signing-key rotation with an overlap window
// (R-rot2, Task 3).
//
// Covered:
//   - POST /api/admin/signing-keys/rotate: persists the new vault-encrypted
//     key, schedules the old key's retirement in 7 days, flips the signer,
//     updates the public identity, and responds {key_id, pub_b64,
//     overlap_days:7, agents_notified}
//   - the agent-side trusted-key set: a key.rotate command signed by the OLD
//     key is accepted; afterwards commands signed with the NEW key verify;
//     the OLD key still verifies during the overlap window; commands signed
//     by an UNKNOWN key (unknown KeyID) are rejected; the trusted set is
//     persisted to <dataDir>/trusted-master-pubkeys across restarts
//   - Hub.RotateSigningKey end-to-end with a simulated connected agent: the
//     agent receives key.rotate signed by the old key, applies it, acks, and
//     the next Hub.Send command (signed with the new key) verifies

import (
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mrmhthegreat/gopilot/internal/agent"
	"github.com/mrmhthegreat/gopilot/internal/agenthub"
	"github.com/mrmhthegreat/gopilot/internal/auth"
	"github.com/mrmhthegreat/gopilot/internal/proto"
	"github.com/mrmhthegreat/gopilot/internal/signing"
)

// rotationTestHarness wires a hub with one active key (persisted in the
// signing_keys table, mirroring loadOrCreateSigningKeys) onto a full test
// server.
func rotationTestHarness(t *testing.T) (*Server, *agenthub.Hub, *agenthub.CommandSigner, ed25519.PrivateKey, *sql.DB, http.Handler, string, string) {
	t.Helper()
	srv, authSvc, v, db := newFullTestServer(t)

	_, oldPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate old key: %v", err)
	}
	// Seed the signing_keys table exactly like cmd/master does on first start.
	if err := signing.EnsureInitialKey(db, v, oldPriv, nil); err != nil {
		t.Fatalf("seed initial key: %v", err)
	}
	signer := agenthub.NewCommandSigner(oldPriv, signing.InitialKeyID)
	hub := agenthub.New(db, testLogger(), signer)
	srv.SetHub(hub)

	token, _ := authSvc.GenerateSetupToken()
	if _, err := authSvc.Register("admin", "password123", token); err != nil {
		t.Fatalf("register: %v", err)
	}
	r := srv.Router()
	session, csrf := loginSession(t, r, "admin", "password123")
	return srv, hub, signer, oldPriv, db, r, session, csrf
}

// TestSigningRotation_Endpoint verifies the admin rotation endpoint's full
// effect on the DB, the signer, and the public identity.
func TestSigningRotation_Endpoint(t *testing.T) {
	srv, hub, signer, oldPriv, db, r, session, csrf := rotationTestHarness(t)
	_ = srv
	_ = oldPriv

	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/admin/signing-keys/rotate", nil)
	req.AddCookie(&http.Cookie{Name: "gopilot_session", Value: session})
	req.Header.Set("X-CSRF-Token", csrf)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("rotate: status %d body %s", w.Code, w.Body.String())
	}
	var resp struct {
		KeyID          string `json:"key_id"`
		PubB64         string `json:"pub_b64"`
		OverlapDays    int    `json:"overlap_days"`
		AgentsNotified int    `json:"agents_notified"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode rotate response: %v", err)
	}
	if len(resp.KeyID) < 3 || resp.KeyID[:3] != "sk-" {
		t.Errorf("key_id = %q, want sk-<timestamp>", resp.KeyID)
	}
	if resp.OverlapDays != 7 {
		t.Errorf("overlap_days = %d, want 7", resp.OverlapDays)
	}
	if resp.AgentsNotified != 0 {
		t.Errorf("agents_notified = %d, want 0 (no agent connected)", resp.AgentsNotified)
	}
	if _, err := base64.StdEncoding.DecodeString(resp.PubB64); err != nil {
		t.Errorf("pub_b64 is not valid base64: %v", err)
	}

	// DB: two rows; the old one scheduled for retirement in ~7 days, the
	// new one active with no retire_at.
	var (
		oldRetireAt sql.NullInt64
		newActive   int
		newRetireAt sql.NullInt64
		rows        int
	)
	if err := db.QueryRow(`SELECT COUNT(*) FROM signing_keys`).Scan(&rows); err != nil || rows != 2 {
		t.Fatalf("signing_keys rows = %d err %v, want 2", rows, err)
	}
	if err := db.QueryRow(`SELECT retire_at FROM signing_keys WHERE key_id = ?`, signing.InitialKeyID).Scan(&oldRetireAt); err != nil {
		t.Fatalf("old key row: %v", err)
	}
	if !oldRetireAt.Valid {
		t.Fatal("old key retire_at not set")
	}
	want := time.Now().Add(7*24*time.Hour - time.Hour).Unix()
	if oldRetireAt.Int64 < want {
		t.Errorf("old key retire_at = %d, want >= ~%d (7 days)", oldRetireAt.Int64, want)
	}
	if err := db.QueryRow(`SELECT active, retire_at FROM signing_keys WHERE key_id = ?`, resp.KeyID).Scan(&newActive, &newRetireAt); err != nil {
		t.Fatalf("new key row: %v", err)
	}
	if newActive != 1 || newRetireAt.Valid {
		t.Errorf("new key row: active=%d retire_at=%v, want active=1 with NULL retire_at", newActive, newRetireAt)
	}

	// The signer now signs with the NEW key.
	if signer.NewestKeyID() != resp.KeyID {
		t.Errorf("signer newest key = %q, want %q", signer.NewestKeyID(), resp.KeyID)
	}
	cmd := &proto.Command{ServerID: "x", CommandID: proto.NewCommandID(), Action: "nginx.reload", Params: map[string]any{}}
	if err := signer.Sign(cmd); err != nil {
		t.Fatalf("sign after rotate: %v", err)
	}
	if cmd.KeyID != resp.KeyID {
		t.Errorf("post-rotation command KeyID = %q, want %q", cmd.KeyID, resp.KeyID)
	}
	pubRaw, _ := base64.StdEncoding.DecodeString(resp.PubB64)
	if err := cmd.Verify(ed25519.PublicKey(pubRaw), time.Now().Unix()); err != nil {
		t.Errorf("post-rotation command does not verify with the new pubkey: %v", err)
	}

	// The public identity endpoint now serves the NEW pubkey.
	w2 := httptest.NewRecorder()
	req2 := httptest.NewRequest("GET", "/api/master/fingerprint", nil)
	r.ServeHTTP(w2, req2)
	var ident struct {
		SigningPubKey string `json:"signing_pubkey"`
	}
	_ = json.Unmarshal(w2.Body.Bytes(), &ident)
	if ident.SigningPubKey != resp.PubB64 {
		t.Errorf("master fingerprint endpoint serves %q, want the new key %q", ident.SigningPubKey, resp.PubB64)
	}
	_ = hub
}

// TestSigningRotation_AgentTrustSet exercises the agent-side TrustedKeys
// semantics: old key trusted, key.rotate signed by the old key accepted, new
// key trusted afterwards, old key still valid during overlap, unknown keys
// rejected, and persistence across restarts.
func TestSigningRotation_AgentTrustSet(t *testing.T) {
	dataDir := t.TempDir()
	oldPub, oldPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("old key: %v", err)
	}
	newPub, newPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("new key: %v", err)
	}
	evilPub, evilPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("evil key: %v", err)
	}
	_ = evilPub

	tk, err := agent.NewTrustedKeys(dataDir, oldPub, signing.InitialKeyID, testLogger())
	if err != nil {
		t.Fatalf("NewTrustedKeys: %v", err)
	}
	now := time.Now().Unix()

	// A command signed by the old key (with its key id) verifies.
	cmdOld := &proto.Command{ServerID: "s", CommandID: "c1", Action: "nginx.reload", Params: map[string]any{}, KeyID: signing.InitialKeyID}
	if err := cmdOld.Sign(oldPriv); err != nil {
		t.Fatalf("sign cmdOld: %v", err)
	}
	if err := tk.Verify(cmdOld, now); err != nil {
		t.Fatalf("old-key command before rotation: %v", err)
	}

	// The key.rotate announcement, signed by the OLD key, verifies.
	newPubB64 := base64.StdEncoding.EncodeToString(newPub)
	rotate := &proto.Command{
		ServerID: "s", CommandID: "c2", Action: proto.ActionKeyRotate,
		Params: map[string]any{"new_pub_b64": newPubB64, "key_id": "sk-new"},
		KeyID:  signing.InitialKeyID,
	}
	if err := rotate.Sign(oldPriv); err != nil {
		t.Fatalf("sign rotate: %v", err)
	}
	if err := tk.Verify(rotate, now); err != nil {
		t.Fatalf("key.rotate signed by old key rejected: %v", err)
	}
	// Applying it adds the new key.
	if err := tk.ApplyRotation(newPubB64, "sk-new"); err != nil {
		t.Fatalf("ApplyRotation: %v", err)
	}

	// A command signed by the NEW key now verifies.
	cmdNew := &proto.Command{ServerID: "s", CommandID: "c3", Action: "nginx.reload", Params: map[string]any{}, KeyID: "sk-new"}
	if err := cmdNew.Sign(newPriv); err != nil {
		t.Fatalf("sign cmdNew: %v", err)
	}
	if err := tk.Verify(cmdNew, now); err != nil {
		t.Fatalf("new-key command after rotation: %v", err)
	}

	// Overlap: the OLD key still verifies.
	cmdOld2 := &proto.Command{ServerID: "s", CommandID: "c4", Action: "nginx.reload", Params: map[string]any{}, KeyID: signing.InitialKeyID}
	if err := cmdOld2.Sign(oldPriv); err != nil {
		t.Fatalf("sign cmdOld2: %v", err)
	}
	if err := tk.Verify(cmdOld2, now); err != nil {
		t.Fatalf("old-key command during overlap: %v", err)
	}

	// A command from an UNKNOWN key (unknown KeyID) is rejected.
	cmdEvil := &proto.Command{ServerID: "s", CommandID: "c5", Action: "nginx.reload", Params: map[string]any{}, KeyID: "sk-evil"}
	if err := cmdEvil.Sign(evilPriv); err != nil {
		t.Fatalf("sign cmdEvil: %v", err)
	}
	if err := tk.Verify(cmdEvil, now); err == nil {
		t.Fatal("unknown-key command accepted; want rejection")
	}

	// The trusted set is persisted: a fresh store over the same dataDir
	// (agent restart, same pinned env key) still trusts the rotated key.
	tk2, err := agent.NewTrustedKeys(dataDir, oldPub, signing.InitialKeyID, testLogger())
	if err != nil {
		t.Fatalf("NewTrustedKeys after restart: %v", err)
	}
	if err := tk2.Verify(cmdNew, now); err != nil {
		t.Fatalf("new-key command after agent restart: %v", err)
	}
	// Legacy pinned key path: a command from a pre-key-id master (KeyID "")
	// signed by the pinned key still verifies.
	cmdLegacy := &proto.Command{ServerID: "s", CommandID: "c6", Action: "nginx.reload", Params: map[string]any{}, KeyID: ""}
	if err := cmdLegacy.Sign(oldPriv); err != nil {
		t.Fatalf("sign legacy: %v", err)
	}
	if err := tk2.Verify(cmdLegacy, now); err != nil {
		t.Fatalf("legacy empty-KeyID command: %v", err)
	}
}

// TestSigningRotation_HubPushToConnectedAgent: a registered (simulated) agent
// receives the key.rotate command signed by the OLD key, applies it, acks, and
// subsequent Hub.Send commands — signed with the NEW key — verify on the
// agent's trust set.
func TestSigningRotation_HubPushToConnectedAgent(t *testing.T) {
	_, hub, signer, oldPriv, db, _, _, _ := rotationTestHarness(t)

	// The agent's trusted set (pinned old key + its ID).
	oldPub := oldPriv.Public().(ed25519.PublicKey)
	tk, err := agent.NewTrustedKeys(t.TempDir(), oldPub, signing.InitialKeyID, testLogger())
	if err != nil {
		t.Fatalf("NewTrustedKeys: %v", err)
	}

	// Simulated connected agent: reads commands from Outbound, verifies with
	// the trust set, applies key.rotate, and acks.
	conn, err := hub.Register("uuid-acl-0")
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	verifiedNewKey := make(chan string, 4)
	go func() {
		for i := 0; i < 2; i++ {
			var payload []byte
			select {
			case payload = <-conn.Outbound():
			case <-conn.Context().Done():
				return
			case <-time.After(5 * time.Second):
				return
			}
			var cmd proto.Command
			if err := json.Unmarshal(payload, &cmd); err != nil {
				continue
			}
			if err := tk.Verify(&cmd, time.Now().Unix()); err != nil {
				hub.DeliverResponse("uuid-acl-0", proto.Response{CommandID: cmd.CommandID, OK: false, Error: "invalid signature"})
				continue
			}
			if cmd.Action == proto.ActionKeyRotate {
				pubB64, _ := cmd.Params["new_pub_b64"].(string)
				keyID, _ := cmd.Params["key_id"].(string)
				if err := tk.ApplyRotation(pubB64, keyID); err != nil {
					hub.DeliverResponse("uuid-acl-0", proto.Response{CommandID: cmd.CommandID, OK: false, Error: err.Error()})
					continue
				}
				verifiedNewKey <- keyID
			}
			hub.DeliverResponse("uuid-acl-0", proto.Response{CommandID: cmd.CommandID, OK: true})
		}
	}()

	// Rotate.
	_, newPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("new key: %v", err)
	}
	notified := hub.RotateSigningKey(newPriv, "sk-flow")
	if notified != 1 {
		t.Fatalf("agents_notified = %d, want 1", notified)
	}
	select {
	case keyID := <-verifiedNewKey:
		if keyID != "sk-flow" {
			t.Errorf("agent applied key %q, want sk-flow", keyID)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("agent never received/applied the rotation")
	}

	// The signer now uses the new key, and the agent verifies it.
	if signer.NewestKeyID() != "sk-flow" {
		t.Errorf("signer newest = %q, want sk-flow", signer.NewestKeyID())
	}
	cmd := &proto.Command{ServerID: "uuid-acl-0", CommandID: proto.NewCommandID(), Action: "nginx.reload", Params: map[string]any{}}
	resp, err := hub.Send("uuid-acl-0", cmd, 3*time.Second)
	if err != nil {
		t.Fatalf("Send after rotation: %v", err)
	}
	if !resp.OK {
		t.Fatalf("agent rejected post-rotation command: %s", resp.Error)
	}
	if cmd.KeyID != "sk-flow" {
		t.Errorf("post-rotation command signed with KeyID %q, want sk-flow", cmd.KeyID)
	}
	hub.Unregister("uuid-acl-0")
	_ = db
}

// TestSigningRotation_NonAdminRejected: the rotation endpoint is admin-only.
func TestSigningRotation_NonAdminRejected(t *testing.T) {
	srv, authSvc, _, _ := newFullTestServer(t)
	// No hub wired: the role check fires before the hub check.
	r := srv.Router()
	token, _ := authSvc.GenerateSetupToken()
	if _, err := authSvc.Register("admin", "password123", token); err != nil {
		t.Fatalf("register: %v", err)
	}
	createUserWithPassword(t, authSvc, "mallory", "mallorypass1", auth.RoleDeveloper)
	session, csrf := loginSession(t, r, "mallory", "mallorypass1")

	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/admin/signing-keys/rotate", nil)
	req.AddCookie(&http.Cookie{Name: "gopilot_session", Value: session})
	req.Header.Set("X-CSRF-Token", csrf)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Errorf("developer rotate: status %d, want 403; body %s", w.Code, w.Body.String())
	}
}
