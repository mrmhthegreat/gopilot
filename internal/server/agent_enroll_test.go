package server

// agent_enroll_test.go: verifies the enrollment-token consume path against a
// real (in-memory) SQLite database:
//
//   - the INSERT format used by hosts.AddExisting must be readable by
//     consumeEnrollmentToken (token_hash = SHA-256 hex, SQLite datetime()
//     expiry compatible with `expires_at > datetime('now')`);
//   - the server binding: agent_enrollments.server_id is an INTEGER row id,
//     so consumeEnrollmentToken must resolve servers.uuid and compare it to
//     the enroll request's ServerUUID (the old integer-vs-string comparison
//     always failed);
//   - single-use semantics via the transaction + RowsAffected check.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mrmhthegreat/gopilot/internal/ca"
	_ "modernc.org/sqlite"
)

// enrollTestDB opens an isolated in-memory SQLite DB with migrations
// 000001 + 000002 applied (agent_enrollments and servers).
// sanitizeDSNName makes a test name safe for a SQLite file DSN
// (test names may contain "/" for subtests).
func sanitizeDSNName(name string) string {
	return strings.ReplaceAll(name, "/", "_")
}

func enrollTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+sanitizeDSNName(t.Name())+"?mode=memory&cache=shared")
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	applyMigrationsToDB(t, db) // settings, agent_enrollments, ...
	b, err := readFile("../../../internal/db/migrations/000002_servers.up.sql")
	if err != nil {
		b, err = readFile("../db/migrations/000002_servers.up.sql")
		if err != nil {
			t.Fatalf("read migration 000002: %v", err)
		}
	}
	if _, err := db.Exec(string(b)); err != nil {
		t.Fatalf("apply migration 000002: %v", err)
	}
	return db
}

func insertEnrollTestServer(t *testing.T, db *sql.DB, uuid string) int64 {
	t.Helper()
	res, err := db.Exec(
		`INSERT INTO servers (uuid, name, ip, ssh_port, ssh_user, status, created_at, updated_at)
                 VALUES (?, ?, '10.0.0.1', 22, 'root', 'enrolling', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`,
		uuid, "srv-"+uuid,
	)
	if err != nil {
		t.Fatalf("insert server %s: %v", uuid, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("last insert id: %v", err)
	}
	return id
}

// insertEnrollment mirrors the INSERT hosts.AddExisting performs after a
// successful SSH bootstrap. expiryExpr is a SQLite datetime expression and is
// embedded inline (exactly like hosts.go does), NOT bound as a parameter —
// bound parameters would be stored as literal strings.
func insertEnrollment(t *testing.T, db *sql.DB, serverID int64, token, expiryExpr string) {
	t.Helper()
	_, err := db.Exec(
		`INSERT INTO agent_enrollments (server_id, token_hash, expires_at, used, created_at)
                 VALUES (?, ?, `+expiryExpr+`, 0, datetime('now'))`,
		serverID, hashHex(token),
	)
	if err != nil {
		t.Fatalf("insert enrollment: %v", err)
	}
}

func TestConsumeEnrollmentToken(t *testing.T) {
	db := enrollTestDB(t)
	a := &AgentListener{db: db, log: testLogger()}

	id1 := insertEnrollTestServer(t, db, "uuid-server-1")
	id2 := insertEnrollTestServer(t, db, "uuid-server-2")
	if id1 == id2 {
		t.Fatalf("server ids must be distinct rows: %d", id1)
	}

	token := "enroll-token-for-server-1"
	insertEnrollment(t, db, id1, token, "datetime('now', '+15 minutes')")

	// Wrong server UUID: rejected, and the token is NOT consumed
	// (the transaction rolls back before the UPDATE).
	if err := a.consumeEnrollmentToken(token, "uuid-server-2"); err == nil {
		t.Fatal("token bound to server 1 must not validate for server 2")
	}

	// Correct server UUID (via INTEGER id -> servers.uuid lookup): ok.
	if err := a.consumeEnrollmentToken(token, "uuid-server-1"); err != nil {
		t.Fatalf("consume with matching server UUID: %v", err)
	}

	// Single use: a second consume with the right UUID fails.
	if err := a.consumeEnrollmentToken(token, "uuid-server-1"); err == nil {
		t.Fatal("token must be single-use")
	}
	var used int
	if err := db.QueryRow(`SELECT used FROM agent_enrollments WHERE token_hash = ?`, hashHex(token)).Scan(&used); err != nil {
		t.Fatalf("check used flag: %v", err)
	}
	if used != 1 {
		t.Errorf("used = %d, want 1 after a successful consume", used)
	}

	// Enrollment row referencing a missing server row: hard error.
	insertEnrollment(t, db, 99999, "orphan-token", "datetime('now', '+15 minutes')")
	if err := a.consumeEnrollmentToken("orphan-token", "uuid-server-1"); err == nil {
		t.Fatal("token referencing a deleted server row must fail")
	}

	// Expired token: rejected by the datetime('now') comparison — this
	// also proves the datetime() insert format is compatible with the
	// consume query.
	insertEnrollment(t, db, id2, "expired-token", "datetime('now', '-1 minutes')")
	if err := a.consumeEnrollmentToken("expired-token", "uuid-server-2"); err == nil {
		t.Fatal("expired token must be rejected")
	}

	// Unknown token: rejected.
	if err := a.consumeEnrollmentToken("no-such-token", "uuid-server-1"); err == nil {
		t.Fatal("unknown token must be rejected")
	}
	if err := a.consumeEnrollmentToken("", "uuid-server-1"); err == nil {
		t.Fatal("empty token must be rejected")
	}
}

// --- R-rot: /agent/renew over the real mTLS listener ---

// renewTestCSR builds a PEM-encoded CSR with the given CN signed by priv.
func renewTestCSR(t *testing.T, cn string, priv ed25519.PrivateKey) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: cn},
		DNSNames: []string{cn},
	}, priv)
	if err != nil {
		t.Fatalf("create CSR: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

// startRenewMTTLSServer starts the REAL AgentListener (enroll + renew + ws
// handlers) over TLS with the listener's own RequireAndVerifyClientCert
// config (client certs must chain to the CA), and returns both the server
// and the listener (the enroll handler is additionally invoked directly for
// the fresh-agent phase, since a brand-new agent has no client cert yet).
func startRenewMTTLSServer(t *testing.T, db *sql.DB, caInst *ca.CA) (*httptest.Server, *AgentListener) {
	t.Helper()
	certPEM, key, err := caInst.SignMasterTLS([]string{"localhost"}, []string{"127.0.0.1"})
	if err != nil {
		t.Fatalf("sign master tls: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	serverCert, err := tls.X509KeyPair(certPEM, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	if err != nil {
		t.Fatalf("server keypair: %v", err)
	}
	listener := NewAgentListener(caInst, nil, testLogger(), db, serverCert)
	srv := httptest.NewUnstartedServer(listener.HTTPHandler())
	srv.TLS = listener.TLSConfig()
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, listener
}

// mTLSCAClient returns an http.Client whose TLS config trusts the CA and
// presents the given client cert (like a real agent does on :8444).
func mTLSCAClient(t *testing.T, caInst *ca.CA, clientPEM, keyPEM []byte) *http.Client {
	t.Helper()
	pair, err := tls.X509KeyPair(clientPEM, keyPEM)
	if err != nil {
		t.Fatalf("client keypair: %v", err)
	}
	caBlock, _ := pem.Decode(caInst.CertPEM())
	caLeaf, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		t.Fatalf("parse ca cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caLeaf)
	return &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			RootCAs:      pool,
			Certificates: []tls.Certificate{pair},
		},
	}}
}

// TestAgentRenew_mTLS covers the R-rot renewal endpoint on the real mTLS
// listener: enroll first (one-time token + CSR), then renew with a matching
// CSR CN (200 + new cert, new agent_certificates row, old one NOT revoked),
// and reject a CSR whose CN does not match the presented client cert (403).
func TestAgentRenew_mTLS(t *testing.T) {
	db := enrollTestDB(t)
	const serverUUID = "uuid-renew-server"
	serverID := insertEnrollTestServer(t, db, serverUUID)

	caInst, err := ca.New()
	if err != nil {
		t.Fatalf("ca.New: %v", err)
	}
	srv, listener := startRenewMTTLSServer(t, db, caInst)

	// 1) Enroll with a single-use token (the pre-renewal state an agent
	// reaches on first contact). Invoked on the REAL enroll handler; the
	// mTLS listener would refuse a cert-less TLS handshake, and enrollment
	// is exactly the one flow that cannot present a client cert yet.
	_, enrollKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	enrollCSR := renewTestCSR(t, serverUUID, enrollKey)
	token := "renew-flow-enroll-token"
	insertEnrollment(t, db, serverID, token, "datetime('now', '+15 minutes')")
	enrollBody, _ := json.Marshal(map[string]any{
		"server_uuid":      serverUUID,
		"enrollment_token": token,
		"csr":              enrollCSR,
	})
	enrollReq := httptest.NewRequest("POST", "/agent/enroll", bytes.NewReader(enrollBody))
	enrollReq.Header.Set("Content-Type", "application/json")
	enrollW := httptest.NewRecorder()
	listener.handleEnroll(enrollW, enrollReq)
	if enrollW.Code != http.StatusOK {
		t.Fatalf("enroll status = %d body %s, want 200", enrollW.Code, enrollW.Body.String())
	}
	var enrolled struct {
		CertPEM []byte `json:"cert_pem"`
	}
	if err := json.Unmarshal(enrollW.Body.Bytes(), &enrolled); err != nil {
		t.Fatalf("decode enroll response: %v", err)
	}
	if len(enrolled.CertPEM) == 0 {
		t.Fatal("enroll returned an empty cert")
	}
	enrollKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: mustPKCS8(t, enrollKey)})

	// 2) Renew with a CSR whose CN matches the presented client cert: 200 +
	// a new 90-day cert, and a second agent_certificates row (old NOT revoked).
	renewClient := mTLSCAClient(t, caInst, enrolled.CertPEM, enrollKeyPEM)
	_, renewKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	renewCSR := renewTestCSR(t, serverUUID, renewKey)
	renewBody, _ := json.Marshal(map[string]any{"csr": renewCSR})
	resp2, err := renewClient.Post(srv.URL+"/agent/renew", "application/json", bytes.NewReader(renewBody))
	if err != nil {
		t.Fatalf("renew POST: %v", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("renew status = %d, want 200", resp2.StatusCode)
	}
	var renewed struct {
		CertPEM []byte `json:"cert_pem"`
	}
	if err := json.NewDecoder(resp2.Body).Decode(&renewed); err != nil {
		t.Fatalf("decode renew response: %v", err)
	}
	if len(renewed.CertPEM) == 0 {
		t.Fatal("renew returned an empty cert")
	}
	block, _ := pem.Decode(renewed.CertPEM)
	newLeaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse renewed cert: %v", err)
	}
	if newLeaf.Subject.CommonName != serverUUID {
		t.Errorf("renewed cert CN = %q, want %q", newLeaf.Subject.CommonName, serverUUID)
	}
	ttl := time.Until(newLeaf.NotAfter)
	if ttl < 89*24*time.Hour || ttl > 91*24*time.Hour {
		t.Errorf("renewed cert TTL = %v, want ~90 days", ttl)
	}
	// The renewed pair must actually work for mTLS (signed by the CA, key match).
	if _, err := tls.X509KeyPair(renewed.CertPEM, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: mustPKCS8(t, renewKey)})); err != nil {
		t.Errorf("renewed pair does not parse: %v", err)
	}
	// Two cert rows (enroll + renew), none revoked: the grace window keeps
	// the old cert valid while the agent cuts over.
	var rows, revoked int
	if err := db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(revoked), 0) FROM agent_certificates WHERE server_id = ?`, serverID).Scan(&rows, &revoked); err != nil {
		t.Fatalf("count certs: %v", err)
	}
	if rows != 2 || revoked != 0 {
		t.Errorf("agent_certificates rows = %d revoked = %d, want 2 rows / 0 revoked", rows, revoked)
	}

	// 3) Renew with a CSR whose CN does NOT match the presented cert: 403
	// (a valid cert for server X cannot mint certs for server Y).
	_, otherKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherCSR := renewTestCSR(t, "uuid-someone-else", otherKey)
	otherBody, _ := json.Marshal(map[string]any{"csr": otherCSR})
	resp3, err := renewClient.Post(srv.URL+"/agent/renew", "application/json", bytes.NewReader(otherBody))
	if err != nil {
		t.Fatalf("renew POST (mismatched CN): %v", err)
	}
	defer resp3.Body.Close()
	if resp3.StatusCode != http.StatusForbidden {
		t.Errorf("renew with mismatched CN status = %d, want 403", resp3.StatusCode)
	}

	// 4) A garbage CSR is a client error, not a server one.
	badBody, _ := json.Marshal(map[string]any{"csr": []byte("not a pem")})
	resp4, err := renewClient.Post(srv.URL+"/agent/renew", "application/json", bytes.NewReader(badBody))
	if err != nil {
		t.Fatalf("renew POST (bad CSR): %v", err)
	}
	defer resp4.Body.Close()
	if resp4.StatusCode != http.StatusBadRequest {
		t.Errorf("renew with invalid CSR status = %d, want 400", resp4.StatusCode)
	}

	// 5) Without a client cert, the RENEW handler itself refuses the request.
	// The :8444 listener uses VerifyClientCertIfGiven (so a brand-new agent
	// can reach /agent/enroll), which means cert-less connections reach the
	// handler — every path except enroll must (and does) reject them here.
	caBlock, _ := pem.Decode(caInst.CertPEM())
	caLeaf, _ := x509.ParseCertificate(caBlock.Bytes)
	pool := x509.NewCertPool()
	pool.AddCert(caLeaf)
	noCertClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool}}}
	resp5, err := noCertClient.Post(srv.URL+"/agent/renew", "application/json", bytes.NewReader(renewBody))
	if err != nil {
		t.Fatalf("renew POST without cert: %v", err)
	}
	resp5.Body.Close()
	if resp5.StatusCode != http.StatusUnauthorized {
		t.Errorf("renew without a client cert: status = %d, want 401 (in-handler rejection)", resp5.StatusCode)
	}
	// 6) Same for the WebSocket endpoint: cert-less upgrade must be refused.
	wsReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/agent", nil)
	wsReq.Header.Set("Upgrade", "websocket")
	wsReq.Header.Set("Connection", "Upgrade")
	wsReq.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	wsReq.Header.Set("Sec-WebSocket-Version", "13")
	wsResp, err := noCertClient.Do(wsReq)
	if err != nil {
		t.Fatalf("agent WS request without cert: %v", err)
	}
	wsResp.Body.Close()
	if wsResp.StatusCode != http.StatusUnauthorized {
		t.Errorf("agent WS without a client cert: status = %d, want 401", wsResp.StatusCode)
	}
}

// mustPKCS8 marshals an Ed25519 private key to PKCS#8 DER.
func mustPKCS8(t *testing.T, priv any) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal pkcs8: %v", err)
	}
	return der
}
