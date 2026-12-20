package server

// security_integration_test.go: end-to-end tests of the security claims the
// Master makes, exercising the REAL components (real CA, real mTLS listener,
// real AgentHub + WS handler, real SQLite, real auth service + vault) against
// each other instead of unit-testing them in isolation.
//
// Covered attacks (each test closes one):
//
//   1. Full agent lifecycle (enroll -> mTLS WebSocket -> signed command ->
//      response): proves only a token-enrolled, CA-signed agent can receive
//      and execute a master-signed command, and that the response is routed
//      back by CommandID through the hub.
//   2. Nonce replay: a command nonce can never be accepted twice (the
//      persisted nonce store the agent consults), so a captured command
//      cannot be replayed over the wire.
//   3. Certificate revocation at connect: a revoked agent cert (the exact
//      rows handleServersAgentRevoke writes) is refused with 401 on the NEXT
//      WebSocket upgrade, and un-revoking lets the agent back in.
//   4. 2FA attempt limit: a stolen password alone cannot brute-force the
//      6-digit TOTP within the challenge-token window — 5 wrong codes burn
//      the challenge, and the correct code AFTER the limit is still refused.
//   5. Refresh rotation atomicity: two concurrent Refresh() calls with the
//      SAME token yield exactly one winner; the loser gets ErrReplayDetected
//      and the ENTIRE chain (including the winner's fresh token) is revoked.
//      This is the race that defeated the old SELECT-then-UPDATE
//      implementation (CONC-1).

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/mrmhthegreat/gopilot/internal/agent"
	"github.com/mrmhthegreat/gopilot/internal/agenthub"
	"github.com/mrmhthegreat/gopilot/internal/auth"
	"github.com/mrmhthegreat/gopilot/internal/ca"
	"github.com/mrmhthegreat/gopilot/internal/proto"
	"github.com/mrmhthegreat/gopilot/internal/vault"
	_ "modernc.org/sqlite"
)

// --- shared harness (reuses the mTLS helpers from agent_enroll_test.go) ---

// securitySigner is one Ed25519 command-signing keypair (the Master side).
type securitySigner struct {
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
	id   string
}

func newSecuritySigner(t *testing.T) *securitySigner {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate signer key: %v", err)
	}
	return &securitySigner{priv: priv, pub: pub, id: "sign-key-test-1"}
}

// startSecurityAgentListener starts the REAL :8444 listener (enroll + renew +
// WS handlers) on httptest TLS, with a REAL hub wired in (the WS handler
// needs it to register connections) and the production DB-backed revocation
// checker installed — the exact wiring cmd/master/main.go performs.
func startSecurityAgentListener(t *testing.T, db *sql.DB, caInst *ca.CA, hub *agenthub.Hub) *httptest.Server {
	t.Helper()
	certPEM, key, err := caInst.SignMasterTLS([]string{"localhost"}, []string{"127.0.0.1"})
	if err != nil {
		t.Fatalf("sign master tls: %v", err)
	}
	serverCert, err := tls.X509KeyPair(certPEM, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: mustPKCS8(t, key)}))
	if err != nil {
		t.Fatalf("server keypair: %v", err)
	}
	listener := NewAgentListener(caInst, hub, testLogger(), db, serverCert)
	srv := httptest.NewUnstartedServer(listener.HTTPHandler())
	srv.TLS = listener.TLSConfig()
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// newSecurityHub builds a real AgentHub over the test DB with a real signer.
func newSecurityHub(t *testing.T, db *sql.DB, s *securitySigner) *agenthub.Hub {
	t.Helper()
	hub := agenthub.New(db, testLogger(), agenthub.NewCommandSigner(s.priv, s.id))
	// Same production wiring as cmd/master/main.go (C-11).
	hub.SetRevocationChecker(NewDBRevocationChecker(db))
	return hub
}

// securityEnroll performs the REAL enrollment flow over the live mTLS
// listener: a brand-new agent (ed25519 keypair, CSR with CN = server UUID)
// exchanges its single-use enrollment token for a CA-signed client cert.
// Returns the cert PEM and the agent's private key PEM.
func securityEnroll(t *testing.T, srv *httptest.Server, caInst *ca.CA, db *sql.DB, serverID int64, serverUUID string) (certPEM, keyPEM []byte) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate agent key: %v", err)
	}
	token := "enroll-" + serverUUID
	insertEnrollment(t, db, serverID, token, "datetime('now', '+15 minutes')")

	body, _ := json.Marshal(map[string]any{
		"server_uuid":      serverUUID,
		"enrollment_token": token,
		"csr":              renewTestCSR(t, serverUUID, priv),
	})
	// A fresh agent has NO client cert yet: the TLS layer is
	// VerifyClientCertIfGiven, and /agent/enroll authenticates via the
	// single-use token (the bootstrap trust anchor).
	resp, err := caOnlyClient(t, caInst).Post(srv.URL+"/agent/enroll", "application/json", strings.NewReader(string(body)))
	if err != nil {
		t.Fatalf("enroll POST: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enroll status = %d, want 200", resp.StatusCode)
	}
	var out struct {
		CertPEM []byte `json:"cert_pem"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode enroll response: %v", err)
	}
	if len(out.CertPEM) == 0 {
		t.Fatal("enroll returned an empty cert")
	}
	return out.CertPEM, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: mustPKCS8(t, priv)})
}

// caOnlyClient trusts the CA but presents no client certificate (used for
// the pre-enrollment POST).
func caOnlyClient(t *testing.T, caInst *ca.CA) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(parseCACert(caInst.CertPEM()))
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool},
	}}
}

// dialAgentWS connects an agent-side WebSocket to /agent on the live mTLS
// listener, presenting the enrolled client cert (what gopilot-agent does).
func dialAgentWS(t *testing.T, srv *httptest.Server, caInst *ca.CA, certPEM, keyPEM []byte) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("agent keypair: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parseCACert(caInst.CertPEM()))
	dialer := &websocket.Dialer{
		HandshakeTimeout: 10 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			RootCAs:      pool,
			Certificates: []tls.Certificate{pair},
		},
	}
	return dialer.Dial("wss"+strings.TrimPrefix(srv.URL, "https")+"/agent", nil)
}

// waitAgentOnline polls the hub until the WS handler has registered the
// agent (the upgrade response returns before Register runs).
func waitAgentOnline(t *testing.T, hub *agenthub.Hub, serverUUID string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if hub.IsOnline(serverUUID) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("agent %s never registered with the hub", serverUUID)
}

// serveAgentSide mimics internal/agent's command loop on the agent side of
// the WebSocket, in the EXACT order the real agent enforces (agent.go
// handleCommand): signature verify -> persisted nonce store -> server-ID
// check -> typed action through the REAL Executor. It runs until the
// connection closes; nothing here touches the test state, so it is safe in a
// goroutine.
func serveAgentSide(ws *websocket.Conn, signerPub ed25519.PublicKey, serverUUID string, nonces *proto.NonceStore, exec *agent.Executor) {
	for {
		_, msg, err := ws.ReadMessage()
		if err != nil {
			return
		}
		var cmd proto.Command
		if err := json.Unmarshal(msg, &cmd); err != nil {
			continue
		}
		resp := proto.Response{CommandID: cmd.CommandID}
		switch {
		case cmd.Verify(signerPub, time.Now().Unix()) != nil:
			resp.OK, resp.Error = false, "invalid signature"
		case nonces.CheckAndStore(cmd.Nonce, cmd.Timestamp) != nil:
			resp.OK, resp.Error = false, "replay detected"
		case cmd.ServerID != serverUUID:
			resp.OK, resp.Error = false, "wrong server"
		default:
			result, err := exec.Execute(context.Background(), cmd.Action, cmd.Params)
			if err != nil {
				resp.OK, resp.Error = false, err.Error()
			} else {
				resp.OK, resp.Result = true, result
			}
		}
		payload, _ := json.Marshal(resp)
		if err := ws.WriteMessage(websocket.TextMessage, payload); err != nil {
			return
		}
	}
}

// startFakeAgent enrolls, dials /agent with the resulting client cert, and
// runs the agent-side loop. Returns the WS (owned by the caller; closing it
// disconnects the fake agent).
func startFakeAgent(t *testing.T, srv *httptest.Server, caInst *ca.CA, db *sql.DB, hub *agenthub.Hub, s *securitySigner, serverID int64, serverUUID string) *websocket.Conn {
	t.Helper()
	certPEM, keyPEM := securityEnroll(t, srv, caInst, db, serverID, serverUUID)
	ws, resp, err := dialAgentWS(t, srv, caInst, certPEM, keyPEM)
	if err != nil {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		t.Fatalf("agent WS dial: %v (status %d)", err, status)
	}
	waitAgentOnline(t, hub, serverUUID)
	nonces, err := proto.NewNonceStore(filepath.Join(t.TempDir(), "nonces.db"))
	if err != nil {
		t.Fatalf("nonce store: %v", err)
	}
	t.Cleanup(func() { _ = nonces.Close() })
	go serveAgentSide(ws, s.pub, serverUUID, nonces, agent.NewExecutor(testLogger()))
	t.Cleanup(func() { ws.Close() })
	return ws
}

// --- 1. Full agent lifecycle ---

// TestSecurityIntegration_AgentLifecycle_EnrollToSignedCommand proves the
// whole master flow against a live mTLS listener: only a token-enrolled,
// CA-signed agent can connect, the hub signs a command (Ed25519 over the
// canonical wire format, fresh nonce + timestamp + key_id), the agent-side
// loop verifies it and runs the REAL typed-action executor, and the hub
// routes the response back by CommandID.
func TestSecurityIntegration_AgentLifecycle_EnrollToSignedCommand(t *testing.T) {
	db := enrollTestDB(t)
	caInst, err := ca.New()
	if err != nil {
		t.Fatalf("ca.New: %v", err)
	}
	signer := newSecuritySigner(t)
	hub := newSecurityHub(t, db, signer)
	srv := startSecurityAgentListener(t, db, caInst, hub)

	const serverUUID = "uuid-lifecycle-server"
	serverID := insertEnrollTestServer(t, db, serverUUID)
	_ = startFakeAgent(t, srv, caInst, db, hub, signer, serverID, serverUUID)

	cmd := &proto.Command{
		ServerID:  serverUUID,
		CommandID: proto.NewCommandID(),
		Action:    "ping",
		Params:    map[string]any{},
	}
	resp, err := hub.Send(serverUUID, cmd, 5*time.Second)
	if err != nil {
		t.Fatalf("hub.Send: %v", err)
	}
	if !resp.OK {
		t.Fatalf("command failed: %+v", resp)
	}
	if resp.CommandID != cmd.CommandID {
		t.Errorf("response CommandID = %q, want %q (routing key)", resp.CommandID, cmd.CommandID)
	}
	result, _ := resp.Result.(map[string]any)
	if result["pong"] != true {
		t.Errorf("executor result = %v, want the real executor's ping => {pong:true}", resp.Result)
	}
	// The signer filled the wire format: fresh 128-bit nonce, timestamp
	// within the replay window, and the signing key id attached.
	if len(cmd.Nonce) != 32 {
		t.Errorf("command nonce = %q (%d chars), want 32 hex chars (128 bits)", cmd.Nonce, len(cmd.Nonce))
	}
	if d := time.Since(time.Unix(cmd.Timestamp, 0)); d > time.Minute {
		t.Errorf("command timestamp is %v old, want fresh", d)
	}
	if cmd.KeyID != signer.id {
		t.Errorf("command key_id = %q, want %q", cmd.KeyID, signer.id)
	}
	if len(cmd.Signature) != ed25519.SignatureSize {
		t.Errorf("signature length = %d, want %d", len(cmd.Signature), ed25519.SignatureSize)
	}

	// The enrollment was single-use and left a revocation-trackable cert row.
	var used int
	if err := db.QueryRow(`SELECT used FROM agent_enrollments WHERE token_hash = ?`, hashHex("enroll-"+serverUUID)).Scan(&used); err != nil || used != 1 {
		t.Errorf("enrollment token used = %d err=%v, want 1 (single-use)", used, err)
	}
	var certRows int
	if err := db.QueryRow(`SELECT COUNT(*) FROM agent_certificates WHERE server_id = ? AND revoked = 0`, serverID).Scan(&certRows); err != nil || certRows != 1 {
		t.Errorf("agent_certificates rows = %d err=%v, want exactly 1 unrevoked row", certRows, err)
	}
}

// --- 2. Nonce replay ---

// TestSecurityIntegration_NonceReplayRejected proves a captured command
// cannot be replayed: the agent-side nonce check (the layer that owns the
// replay defense) accepts a nonce once and refuses the exact same nonce on a
// second, differently-signed command — end-to-end over the WS, plus the
// persisted store the defense is built on (so an agent restart does not
// reopen the window).
func TestSecurityIntegration_NonceReplayRejected(t *testing.T) {
	db := enrollTestDB(t)
	caInst, err := ca.New()
	if err != nil {
		t.Fatalf("ca.New: %v", err)
	}
	signer := newSecuritySigner(t)
	hub := newSecurityHub(t, db, signer)
	srv := startSecurityAgentListener(t, db, caInst, hub)

	const serverUUID = "uuid-nonce-replay-server"
	serverID := insertEnrollTestServer(t, db, serverUUID)
	_ = startFakeAgent(t, srv, caInst, db, hub, signer, serverID, serverUUID)

	// First send: fresh nonce, accepted and executed.
	cmd1 := &proto.Command{
		ServerID:  serverUUID,
		CommandID: proto.NewCommandID(),
		Action:    "ping",
		Params:    map[string]any{},
	}
	resp1, err := hub.Send(serverUUID, cmd1, 5*time.Second)
	if err != nil {
		t.Fatalf("first Send: %v", err)
	}
	if !resp1.OK {
		t.Fatalf("first command must succeed: %+v", resp1)
	}

	// Second send: a NEW command (new CommandID, newly signed by the hub)
	// carrying the SAME nonce. proto.Command.Sign only generates a nonce
	// when the field is empty, so the replayed nonce survives signing.
	cmd2 := &proto.Command{
		ServerID:  serverUUID,
		CommandID: proto.NewCommandID(),
		Action:    "ping",
		Params:    map[string]any{},
		Nonce:     cmd1.Nonce,
	}
	resp2, err := hub.Send(serverUUID, cmd2, 5*time.Second)
	if err != nil {
		t.Fatalf("replay Send: %v", err)
	}
	if resp2.OK {
		t.Fatal("a replayed nonce must never be accepted")
	}
	if !strings.Contains(resp2.Error, "replay") {
		t.Errorf("replay response error = %q, want it to name the replay", resp2.Error)
	}

	// Pin the store semantics the defense relies on: single use, persisted.
	store, err := proto.NewNonceStore(filepath.Join(t.TempDir(), "nonces-direct.db"))
	if err != nil {
		t.Fatalf("NewNonceStore: %v", err)
	}
	defer store.Close()
	nonce := "0123456789abcdef0123456789abcdef"
	ts := time.Now().Unix()
	if err := store.CheckAndStore(nonce, ts); err != nil {
		t.Fatalf("first CheckAndStore: %v", err)
	}
	if err := store.CheckAndStore(nonce, ts); err != proto.ErrReplay {
		t.Errorf("second CheckAndStore = %v, want proto.ErrReplay", err)
	}
}

// --- 3. Certificate revocation at connect ---

// TestSecurityIntegration_RevokedCertRefusedAtConnect proves revocation
// bites at the NEXT connection (C-11): after the admin revokes a server's
// agent cert (the exact SQL handleServersAgentRevoke runs), a WebSocket
// upgrade with that cert is refused with 401 — even though the cert is still
// perfectly CA-signed and unexpired. Un-revoking lets the same cert back in,
// proving the refusal is the revocation check, not cert expiry.
func TestSecurityIntegration_RevokedCertRefusedAtConnect(t *testing.T) {
	db := enrollTestDB(t)
	caInst, err := ca.New()
	if err != nil {
		t.Fatalf("ca.New: %v", err)
	}
	signer := newSecuritySigner(t)
	hub := newSecurityHub(t, db, signer)
	srv := startSecurityAgentListener(t, db, caInst, hub)

	const serverUUID = "uuid-revoke-server"
	serverID := insertEnrollTestServer(t, db, serverUUID)
	certPEM, keyPEM := securityEnroll(t, srv, caInst, db, serverID, serverUUID)

	// Connect once: a valid, unrevoked cert is admitted.
	ws1, resp, err := dialAgentWS(t, srv, caInst, certPEM, keyPEM)
	if err != nil {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		t.Fatalf("first dial must succeed: %v (status %d)", err, status)
	}
	waitAgentOnline(t, hub, serverUUID)
	ws1.Close()

	// The hub hands the checker the leaf serial as lowercase HEX while
	// agent_certificates stores the CA's DECIMAL encoding — the production
	// checker must bridge the two (and return false before revocation).
	block, _ := pem.Decode(certPEM)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse agent cert: %v", err)
	}
	serialHex := leaf.SerialNumber.Text(16)
	checker := NewDBRevocationChecker(db)
	if checker(serialHex) {
		t.Error("checker must report the fresh cert as NOT revoked")
	}

	// Revoke — the exact write handleServersAgentRevoke performs.
	if _, err := db.Exec(
		`UPDATE agent_certificates SET revoked = 1, revoked_at = CURRENT_TIMESTAMP WHERE server_id = ?`,
		serverID,
	); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if !checker(serialHex) {
		t.Error("checker must report the revoked cert as revoked (hex<->decimal bridge)")
	}

	// A new connection with the same (still-valid) cert: refused with 401.
	ws2, resp2, err := dialAgentWS(t, srv, caInst, certPEM, keyPEM)
	if err == nil {
		ws2.Close()
		t.Fatal("a revoked certificate must be refused at connect")
	}
	if resp2 == nil || resp2.StatusCode != http.StatusUnauthorized {
		status := -1
		if resp2 != nil {
			status = resp2.StatusCode
		}
		t.Errorf("refused dial status = %d, want 401", status)
	}

	// Un-revoke: the SAME cert connects again (the refusal was the
	// revocation flag, nothing else).
	if _, err := db.Exec(
		`UPDATE agent_certificates SET revoked = 0, revoked_at = NULL WHERE server_id = ?`,
		serverID,
	); err != nil {
		t.Fatalf("un-revoke: %v", err)
	}
	if checker(serialHex) {
		t.Error("checker must report the un-revoked cert as NOT revoked")
	}
	ws3, resp3, err := dialAgentWS(t, srv, caInst, certPEM, keyPEM)
	if err != nil {
		status := 0
		if resp3 != nil {
			status = resp3.StatusCode
		}
		t.Fatalf("dial after un-revoke must succeed: %v (status %d)", err, status)
	}
	waitAgentOnline(t, hub, serverUUID)
	ws3.Close()
}

// --- 4. 2FA attempt limit ---

// testVaultTotpEncryptor adapts the real vault to the auth service's TOTP
// encryptor interface (mirrors cmd/master's vaultTOTPEncryptor) so the 2FA
// test runs against genuinely vault-encrypted TOTP secrets.
type testVaultTotpEncryptor struct{ v *vault.Vault }

func (e testVaultTotpEncryptor) Encrypt(plaintext []byte) (ct, nonce, wrapped []byte, err error) {
	es, err := e.v.Encrypt(plaintext)
	if err != nil {
		return nil, nil, nil, err
	}
	return es.EncryptedValue, es.Nonce, es.WrappedDataKey, nil
}

func (e testVaultTotpEncryptor) Decrypt(ct, nonce, wrapped []byte) ([]byte, error) {
	return e.v.Decrypt(&vault.EncryptedSecret{WrappedDataKey: wrapped, EncryptedValue: ct, Nonce: nonce})
}

// TestSecurityIntegration_2FAAttemptLimit proves an attacker holding a valid
// password cannot brute-force the 6-digit TOTP inside the 10-minute
// challenge-token window (ERR-8): 4 wrong codes fail individually, the 5th
// burns the challenge, and even the CORRECT code afterwards is refused. A
// fresh challenge still works with the correct code (vault-encrypted secret
// round-trip included).
func TestSecurityIntegration_2FAAttemptLimit(t *testing.T) {
	db, err := sql.Open("sqlite", "file:gopilot_2fa_integration?mode=memory&cache=shared")
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	applyMigrationsToDB(t, db)

	v := vault.New()
	if _, err := v.Init("test-passphrase"); err != nil {
		t.Fatalf("vault init: %v", err)
	}
	authSvc := auth.New(db, auth.NewJWTService(newEd25519Key(t)), nil)
	authSvc.SetTOTPEncryptor(testVaultTotpEncryptor{v: v})

	const password = "correct horse battery staple"
	hash, err := auth.HashPassword(password, nil)
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	user, err := authSvc.CreateUser("alice", hash, auth.RoleAdmin)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	secretB32, _, err := auth.GenerateTOTPSecret("alice")
	if err != nil {
		t.Fatalf("generate totp secret: %v", err)
	}
	if err := authSvc.EnableTOTP(user.ID, secretB32); err != nil {
		t.Fatalf("enable totp: %v", err)
	}
	// The secret must be vault-encrypted at rest, not stored in the clear.
	var stored []byte
	if err := db.QueryRow(`SELECT totp_secret FROM users WHERE id = ?`, user.ID).Scan(&stored); err != nil {
		t.Fatalf("load stored secret: %v", err)
	}
	if bytes.Contains(stored, []byte(secretB32)) {
		t.Error("TOTP secret is stored in plaintext — vault encryption missing")
	}

	// Login without a code: the service must demand 2FA via a challenge token.
	login, err := authSvc.Login("alice", password, "", "10.0.0.9")
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if !login.Need2FA || login.ChallengeToken == "" {
		t.Fatalf("login without TOTP must yield a challenge token, got %+v", login)
	}

	// Four wrong codes: each is rejected as an invalid code.
	for i := 1; i <= 4; i++ {
		_, err := authSvc.Complete2FA(login.ChallengeToken, fmt.Sprintf("%06d", i))
		if !errors.Is(err, auth.Err2FAInvalid) {
			t.Fatalf("wrong code #%d: got %v, want Err2FAInvalid", i, err)
		}
	}
	// The 5th wrong code exceeds the cap (max2FAAttempts = 5): the challenge
	// is burned and the user must re-login.
	_, err = authSvc.Complete2FA(login.ChallengeToken, "000000")
	if !errors.Is(err, auth.Err2FAAttemptsExceeded) {
		t.Fatalf("5th wrong code: got %v, want Err2FAAttemptsExceeded", err)
	}
	// Even the CORRECT code is now refused for the burned challenge.
	rightCode, err := auth.ComputeTOTP(secretB32, time.Now())
	if err != nil {
		t.Fatalf("compute totp: %v", err)
	}
	_, err = authSvc.Complete2FA(login.ChallengeToken, rightCode)
	if !errors.Is(err, auth.Err2FAAttemptsExceeded) {
		t.Fatalf("correct code after the limit: got %v, want Err2FAAttemptsExceeded", err)
	}

	// Positive control: a fresh challenge with the correct code succeeds and
	// issues real tokens (and proves the vault round-trip for the secret).
	login2, err := authSvc.Login("alice", password, "", "10.0.0.9")
	if err != nil || !login2.Need2FA {
		t.Fatalf("second login: err=%v need2fa=%v", err, login2.Need2FA)
	}
	done, err := authSvc.Complete2FA(login2.ChallengeToken, rightCode)
	if err != nil {
		t.Fatalf("Complete2FA with the correct code: %v", err)
	}
	if done.AccessToken == "" || done.RefreshToken == "" {
		t.Error("successful 2FA must issue access + refresh tokens")
	}
}

// --- 5. Refresh rotation atomicity ---

// refreshOutcome captures one concurrent Refresh() result.
type refreshOutcome struct {
	res *auth.RefreshResult
	err error
}

// TestConcurrentRefreshRotationAtomicity is the race that defeated the old
// implementation (CONC-1): two concurrent Refresh() calls presenting the
// SAME valid token must produce EXACTLY ONE winner. The loser detects the
// race (ErrReplayDetected — theft semantics) and revokes the ENTIRE chain,
// so even the winner's freshly rotated token is dead afterwards. Run with
// -race: any interleaving must preserve those invariants.
func TestConcurrentRefreshRotationAtomicity(t *testing.T) {
	// A FILE-backed DB with BEGIN IMMEDIATE transactions and a busy timeout:
	// the two goroutines use two real connections, exactly like production
	// load hitting the same refresh token (e.g. two tabs refreshing at once,
	// or the owner racing a thief).
	dsn := "file:" + filepath.Join(t.TempDir(), "refresh.db") +
		"?_txlock=immediate&_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	applyMigrationsToDB(t, db)

	authSvc := auth.New(db, auth.NewJWTService(newEd25519Key(t)), nil)
	hash, err := auth.HashPassword("password123", nil)
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	user, err := authSvc.CreateUser("racer", hash, auth.RoleAdmin)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	// First token through the real Login path.
	login, err := authSvc.Login("racer", "password123", "", "10.0.0.9")
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if login.RefreshToken == "" {
		t.Fatal("login did not issue a refresh token")
	}

	const rounds = 10
	for round := 0; round < rounds; round++ {
		var token string
		if round == 0 {
			token = login.RefreshToken
		} else {
			// Fresh chain per round (IssueRefreshToken is the same call Login
			// makes internally) so every iteration races a pristine token.
			token, err = authSvc.IssueRefreshToken(user.ID)
			if err != nil {
				t.Fatalf("round %d: issue refresh token: %v", round, err)
			}
		}

		// Two concurrent Refresh() calls racing on the same token.
		start := make(chan struct{})
		outcomes := make([]refreshOutcome, 2)
		var wg sync.WaitGroup
		for i := range outcomes {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				res, err := authSvc.Refresh(token)
				outcomes[i] = refreshOutcome{res: res, err: err}
			}(i)
		}
		close(start)
		wg.Wait()

		wins, losses := 0, 0
		var winner *auth.RefreshResult
		for _, o := range outcomes {
			switch {
			case o.err == nil:
				wins++
				winner = o.res
			case errors.Is(o.err, auth.ErrReplayDetected):
				losses++
			default:
				t.Fatalf("round %d: concurrent refresh failed with a non-replay error: %v", round, o.err)
			}
		}
		if wins != 1 || losses != 1 {
			t.Fatalf("round %d: wins=%d losses=%d, want exactly 1 win + 1 ErrReplayDetected", round, wins, losses)
		}
		if winner == nil || winner.RefreshToken == "" || winner.AccessToken == "" {
			t.Fatalf("round %d: winner got no tokens: %+v", round, winner)
		}

		// The whole chain is revoked: the winner's NEW token is dead too
		// (reuse detection treats the race as theft — the session must be
		// re-authenticated, never salvaged).
		if _, err := authSvc.Refresh(winner.RefreshToken); !errors.Is(err, auth.ErrReplayDetected) {
			t.Errorf("round %d: refreshing the winner's new token = %v, want ErrReplayDetected (chain revoked)", round, err)
		}
		if _, err := authSvc.Refresh(token); !errors.Is(err, auth.ErrReplayDetected) {
			t.Errorf("round %d: refreshing the original token = %v, want ErrReplayDetected", round, err)
		}
	}

	// After all rounds every token row for this user is revoked: nothing
	// from any raced chain survives.
	var alive int
	if err := db.QueryRow(`SELECT COUNT(*) FROM refresh_tokens WHERE user_id = ? AND revoked = 0`, user.ID).Scan(&alive); err != nil {
		t.Fatalf("count live tokens: %v", err)
	}
	if alive != 0 {
		t.Errorf("%d refresh-token rows are still unrevoked after the races, want 0", alive)
	}
}
