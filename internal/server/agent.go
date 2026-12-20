package server

// agent.go: Agent enrollment endpoint and the :8444 mTLS listener wiring.
//
// The Master runs TWO listeners:
//   - :8443 (web/API) — the Gin server.
//   - :8444 (Agent mTLS) — a separate http.Server with VerifyClientCertIfGiven,
//     serving /agent/enroll (CSR signing, token-authenticated),
//     /agent/renew (re-authenticated by the existing client cert), and
//     /agent (WebSocket, client-cert required in-handler).
//
// See docs/ARCHITECTURE.md section 5.2.

import (
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/mhmhthegreat/gopilot/internal/agenthub"
	"github.com/mhmhthegreat/gopilot/internal/ca"
)

// AgentListener holds the :8444 listener and its dependencies.
type AgentListener struct {
	ca      *ca.CA
	hub     *agenthub.Hub
	log     *slog.Logger
	db      *sql.DB
	tlsCert tls.Certificate
}

// NewAgentListener creates the :8444 listener.
func NewAgentListener(caInst *ca.CA, hub *agenthub.Hub, log *slog.Logger, db *sql.DB, tlsCert tls.Certificate) *AgentListener {
	return &AgentListener{
		ca: caInst, hub: hub, log: log, db: db, tlsCert: tlsCert,
	}
}

// HTTPHandler returns the http.Handler for :8444.
func (a *AgentListener) HTTPHandler() http.Handler {
	mux := http.NewServeMux()
	// Enrollment (CSR) endpoint. A brand-new agent has NO client cert yet,
	// so this path must be reachable without one — it authenticates via the
	// single-use, 15-min enrollment token instead. The TLS layer uses
	// VerifyClientCertIfGiven (see TLSConfig): certs are still fully
	// verified when presented, they are just not REQUIRED at the TLS layer.
	mux.HandleFunc("/agent/enroll", a.handleEnroll)
	// Cert renewal (R-rot fix): an Agent whose client cert is within the
	// renewal window POSTs a fresh CSR here. Authenticated by the EXISTING
	// client cert — handleRenew REJECTS cert-less requests in-handler (401),
	// so the weaker TLS-level ClientAuth mode is not exploitable here.
	mux.HandleFunc("/agent/renew", a.handleRenew)
	// Agent WebSocket endpoint. handleAgentWS (agenthub/ws.go) also rejects
	// cert-less connections in-handler, plus checks the revocation list.
	wsHandler := agenthub.NewWSHandler(a.hub, a.log)
	mux.Handle("/agent", wsHandler)
	return mux
}

// TLSConfig returns the TLS config for :8444.
//
// ClientAuth is VerifyClientCertIfGiven rather than RequireAndVerifyClientCert:
// a brand-new agent has no client cert yet and could never complete the TLS
// handshake to reach /agent/enroll. Security is preserved because every path
// OTHER than /agent/enroll enforces the client cert in-handler:
//   - /agent (WS) and /agent/renew both reject cert-less requests with 401,
//     and any cert that IS presented is still fully chain-verified against the
//     internal CA here at the TLS layer.
//   - /agent/enroll authenticates with the single-use, 15-min, server-bound
//     enrollment token (consumeEnrollmentToken), which is the bootstrap trust
//     anchor for first contact.
func (a *AgentListener) TLSConfig() *tls.Config {
	pool := x509.NewCertPool()
	pool.AddCert(parseCACert(a.ca.CertPEM()))
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		Certificates:       []tls.Certificate{a.tlsCert},
		ClientCAs:          pool,
		ClientAuth:         tls.VerifyClientCertIfGiven,
		InsecureSkipVerify: false,
	}
}

// enrollRequest is the JSON body for /agent/enroll.
type enrollRequest struct {
	ServerUUID      string `json:"server_uuid"`
	EnrollmentToken string `json:"enrollment_token"`
	CSR             []byte `json:"csr"` // PEM-encoded
}

// handleEnroll verifies the enrollment token and signs the CSR.
func (a *AgentListener) handleEnroll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// LEAK-3: cap the request body at 1 MB to prevent unbounded memory use.
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req enrollRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	// Verify the enrollment token (single-use, 15-min).
	if err := a.consumeEnrollmentToken(req.EnrollmentToken, req.ServerUUID); err != nil {
		a.log.Error("enroll: bad token", "server", req.ServerUUID, "err", err)
		http.Error(w, "invalid enrollment token", http.StatusForbidden)
		return
	}
	// Sign the CSR.
	certPEM, serial, err := a.ca.SignAgentCSR(req.CSR, req.ServerUUID)
	if err != nil {
		a.log.Error("enroll: sign CSR", "server", req.ServerUUID, "err", err)
		http.Error(w, "csr signing failed", http.StatusInternalServerError)
		return
	}
	// Store the cert in the DB (for revocation tracking).
	a.storeAgentCert(req.ServerUUID, serial, certPEM)
	a.log.Info("agent enrolled", "server", req.ServerUUID, "serial", serial)
	// ERR-1: surface a write failure instead of silently dropping it.
	if err := json.NewEncoder(w).Encode(map[string]any{"cert_pem": certPEM}); err != nil {
		a.log.Error("enroll: write response", "server", req.ServerUUID, "err", err)
	}
}

// renewRequest is the JSON body for /agent/renew. The CSR is the
// base64-encoded PEM of a fresh certificate request (encoding/json encodes
// []byte as base64 — the same wire format enrollRequest uses).
type renewRequest struct {
	CSR []byte `json:"csr"` // PEM-encoded
}

// handleRenew signs a renewal CSR for an ALREADY-ENROLLED agent (R-rot fix).
//
// Authentication: the :8444 listener enforces RequireAndVerifyClientCert, so
// this handler runs only after the peer presented a client cert chained to
// the internal CA. The identity is the client cert's CommonName (the server
// UUID); the request itself carries no token. A valid client cert for server
// X may only obtain a new cert FOR server X: the CSR's CN must match the
// presented cert's CN, otherwise 403.
//
// The old certificate is NOT revoked on renewal — the agent keeps using it
// until it writes the new pair, and an in-flight reconnect with the old cert
// must keep working during that window (grace).
func (a *AgentListener) handleRenew(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		http.Error(w, "client certificate required", http.StatusUnauthorized)
		return
	}
	serverUUID, err := serverUUIDFromClientCert(r.TLS)
	if err != nil {
		a.log.Error("renew: no identity in client cert", "err", err)
		http.Error(w, "client certificate required", http.StatusUnauthorized)
		return
	}
	// LEAK-3: cap the request body at 1 MB (same as enroll).
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req renewRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if len(req.CSR) == 0 {
		http.Error(w, "csr required", http.StatusBadRequest)
		return
	}
	// The CSR's CN must match the presented client cert's CN. This is the
	// only thing stopping a valid cert for server X from minting certs for
	// any other server UUID.
	csrCN, err := csrCommonName(req.CSR)
	if err != nil {
		a.log.Error("renew: parse CSR", "server", serverUUID, "err", err)
		http.Error(w, "invalid CSR", http.StatusBadRequest)
		return
	}
	if csrCN != serverUUID {
		a.log.Warn("renew: CSR CN does not match client cert", "server", serverUUID, "csr_cn", csrCN)
		http.Error(w, "csr CN does not match the presented certificate", http.StatusForbidden)
		return
	}
	// Sign the CSR with the CA (same path as enrollment: the CSR carries
	// the agent's NEW public key; the private key never leaves the agent).
	certPEM, serial, err := a.ca.SignAgentCSR(req.CSR, serverUUID)
	if err != nil {
		a.log.Error("renew: sign CSR", "server", serverUUID, "err", err)
		http.Error(w, "csr signing failed", http.StatusInternalServerError)
		return
	}
	// Track the new cert (new serial, 90-day expiry). The OLD cert row is
	// deliberately left un-revoked (grace window for the cutover).
	a.storeAgentCert(serverUUID, serial, certPEM)
	a.log.Info("agent cert renewed", "server", serverUUID, "serial", serial)
	if err := json.NewEncoder(w).Encode(map[string]any{"cert_pem": certPEM}); err != nil {
		a.log.Error("renew: write response", "server", serverUUID, "err", err)
	}
}

// serverUUIDFromClientCert extracts the CommonName (the server UUID) from
// the peer's client certificate. Local copy of agenthub.serverUUIDFromCert
// (which is unexported) so this package does not depend on agenthub internals
// beyond the hub wiring.
func serverUUIDFromClientCert(tlsState *tls.ConnectionState) (string, error) {
	if len(tlsState.PeerCertificates) == 0 {
		return "", errors.New("no client certificate")
	}
	cn := tlsState.PeerCertificates[0].Subject.CommonName
	if cn == "" {
		return "", errors.New("client cert has no CommonName")
	}
	if len(cn) > 128 {
		return "", errors.New("client cert CommonName too long")
	}
	return cn, nil
}

// csrCommonName parses a PEM-encoded CSR and returns its CommonName.
func csrCommonName(csrPEM []byte) (string, error) {
	block, _ := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return "", errors.New("invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return "", fmt.Errorf("parse CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return "", fmt.Errorf("csr signature: %w", err)
	}
	return csr.Subject.CommonName, nil
}

// consumeEnrollmentToken checks the token hash, expiry, single-use flag, and
// that the token was issued for the requesting server. The consume is wrapped
// in a transaction with a RowsAffected check so that two concurrent enrollment
// attempts cannot both succeed on the same token.
func (a *AgentListener) consumeEnrollmentToken(token, serverUUID string) error {
	if token == "" {
		return errors.New("empty token")
	}
	// SHA-256 hash the token and look it up.
	hash := hashHex(token)

	// CONC-3 + ERR-2: perform the read + consume inside a transaction so that a
	// concurrent request cannot both pass the validity check.
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() // no-op after Commit

	// C-02: the SELECT rejects already-used or expired tokens at the DB layer.
	// agent_enrollments.server_id is an INTEGER referencing servers.id, so
	// scan it as int64 and resolve the server's UUID for the LOG-5 bind
	// check below (comparing the raw integer against the request's UUID
	// string would always fail).
	var dbServerID int64
	err = tx.QueryRow(
		`SELECT server_id FROM agent_enrollments
                 WHERE token_hash = ? AND used = 0 AND expires_at > datetime('now')`,
		hash,
	).Scan(&dbServerID)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("token not found, already used, or expired")
	}
	if err != nil {
		return err
	}

	// LOG-5: the token is bound to a specific server; reject mismatches.
	// dbServerID is the INTEGER row id — look up the server's UUID and
	// compare it to the UUID the Agent presented in the enroll request.
	var dbServerUUID string
	err = tx.QueryRow(`SELECT uuid FROM servers WHERE id = ?`, dbServerID).Scan(&dbServerUUID)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("enrollment token references unknown server id %d", dbServerID)
	}
	if err != nil {
		return err
	}
	if dbServerUUID != serverUUID {
		return errors.New("token is not valid for this server")
	}

	// C-02 + CONC-3: the UPDATE re-checks used/expiry so a concurrent consumer
	// is rejected by the RowsAffected count.
	res, err := tx.Exec(
		`UPDATE agent_enrollments SET used = 1, used_at = CURRENT_TIMESTAMP
                 WHERE token_hash = ? AND used = 0 AND expires_at > datetime('now')`,
		hash,
	)
	if err != nil {
		return err
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		// ERR-2: the token was consumed by a concurrent request between our
		// SELECT and UPDATE.
		return errors.New("token already consumed by a concurrent request")
	}

	return tx.Commit()
}

// storeAgentCert inserts a row into agent_certificates.
func (a *AgentListener) storeAgentCert(serverUUID, serial string, certPEM []byte) {
	var serverID int64
	// LOG-6: check the lookup error. If the server row does not exist, there is
	// nothing to insert against, so log and bail out instead of inserting a
	// garbage row with serverID = 0.
	err := a.db.QueryRow(`SELECT id FROM servers WHERE uuid = ?`, serverUUID).Scan(&serverID)
	if errors.Is(err, sql.ErrNoRows) {
		a.log.Error("storeAgentCert: server not found", "server", serverUUID, "serial", serial)
		return
	}
	if err != nil {
		a.log.Error("storeAgentCert: lookup server", "server", serverUUID, "err", err)
		return
	}
	// LOG-6: check the INSERT error. expires_at is set 90 days out so the cert
	// is trackable for revocation through its rotation lifetime.
	if _, err := a.db.Exec(
		`INSERT INTO agent_certificates (server_id, serial, public_key, cert_pem, issued_at, expires_at)
                 VALUES (?, ?, '', ?, CURRENT_TIMESTAMP, datetime(CURRENT_TIMESTAMP, '+90 days'))`,
		serverID, serial, certPEM,
	); err != nil {
		a.log.Error("storeAgentCert: insert", "server", serverUUID, "serial", serial, "err", err)
	}
}

// parseCACert parses the CA cert PEM into an x509.Certificate.
func parseCACert(pem []byte) *x509.Certificate {
	// Use the ca package's parsing. We re-parse here to avoid a circular import.
	block, _ := pemDecode(pem)
	if block == nil {
		return nil
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	return cert
}

// NewDBRevocationChecker returns the production C-11 revocation check used by
// the Agent WebSocket handler: given a client-certificate serial, report
// whether it has been revoked. It is installed on the hub via
// agenthub.Hub.SetRevocationChecker (cmd/master/main.go) and consulted on
// EVERY /agent upgrade, so revoking a cert (POST /api/servers/:id/agent/revoke
// writes agent_certificates.revoked = 1) takes effect on the next connect.
//
// Serial encodings: the WS handler extracts the leaf serial as lowercase HEX
// (agenthub.certSerialFromTLS uses SerialNumber.Text(16)), while
// ca.SignAgentCSR persists agent_certificates.serial in DECIMAL
// (serial.String()). The checker therefore compares both spellings, plus the
// ca_revoked_certs CRL table (defense in depth). A closed DB or a lookup
// error must FAIL CLOSED: the caller treats any uncertainty as "revoked" so a
// broken DB never lets a revoked agent back in.
func NewDBRevocationChecker(db *sql.DB) func(serial string) bool {
	return func(serial string) bool {
		if db == nil || serial == "" {
			// No DB (or no peer serial) — nothing is known to be
			// revoked; the mTLS chain check still applies.
			return false
		}
		candidates := []string{serial}
		if n, ok := new(big.Int).SetString(serial, 16); ok {
			if dec := n.String(); dec != serial {
				candidates = append(candidates, dec)
			}
		}
		for _, s := range candidates {
			var n int
			err := db.QueryRow(
				`SELECT COUNT(*) FROM agent_certificates WHERE revoked = 1 AND serial = ?`,
				s,
			).Scan(&n)
			if err != nil {
				// Fail closed on DB errors: an agent whose
				// revocation status cannot be determined must
				// not be admitted.
				return true
			}
			if n > 0 {
				return true
			}
			var crl int
			if err := db.QueryRow(
				`SELECT COUNT(*) FROM ca_revoked_certs WHERE serial = ?`,
				s,
			).Scan(&crl); err != nil {
				return true
			}
			if crl > 0 {
				return true
			}
		}
		return false
	}
}

// RegisterAgentRoutes adds the agent enrollment route to the Gin router
// (on :8443, for the CLI/API path). The WebSocket /agent lives on :8444.
func (s *Server) RegisterAgentRoutes(r *gin.Engine, agentL *AgentListener) {
	// (No Gin routes needed; the :8444 listener handles /agent/*.)
}
