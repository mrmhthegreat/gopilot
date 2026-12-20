// Package agent implements the GoPilot Agent.
//
// Design (see docs/ARCHITECTURE.md):
//   - The Agent runs on each managed server.
//   - It connects OUTBOUND to the Master's :8444 listener over WSS with
//     mTLS (its own client cert).
//   - On first run, it generates its own Ed25519 keypair and sends a CSR
//     to the Master (authenticated by a one-time enrollment token). The
//     private key NEVER leaves the server.
//   - It maintains a persistent WSS connection, sends heartbeats, and
//     executes typed actions (no shell strings, ever).
//   - It verifies every command's Ed25519 signature against the pinned
//     Master public key, checks the timestamp, and rejects replayed nonces
//     (persisted to a local SQLite store).
//
// The Agent is split (in the design) into a privileged core and a sandboxed
// build worker. For  the core is implemented; the build-worker sandbox
// arrives (deployments).
package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/mrmhthegreat/gopilot/internal/proto"
)

// Config holds the Agent's configuration.
type Config struct {
	MasterURL       string            // e.g. "https://master.example.com:8444"
	ServerUUID      string            // assigned by the Master during enrollment
	EnrollmentToken string            // single-use, for the initial CSR
	DataDir         string            // /var/lib/gopilot
	CertPath        string            // /etc/gopilot/agent.crt
	KeyPath         string            // /etc/gopilot/agent.key
	MasterPubKey    ed25519.PublicKey // pinned Master signing key

	// MasterKeyID is the key_id of the pinned MasterPubKey (from
	// GOPILOT_MASTER_KEY_ID in /etc/gopilot/agent.env, written by the SSH
	// bootstrapper). When empty the pinned key is imported as the legacy
	// "" entry and still verifies commands regardless of their key_id
	// (see keys.go for the fallback semantics).
	MasterKeyID string

	// MasterFingerprint is the pre-shared SHA-256 (hex) of the master's
	// TLS leaf cert, supplied out-of-band via GOPILOT_MASTER_FINGERPRINT
	// (the SSH bootstrapper writes it to /etc/gopilot/agent.env, which the
	// systemd unit loads). When set it takes priority over the TOFU
	// fingerprint file, closing the first-use gap: the very first
	// connection already knows what to expect.
	MasterFingerprint string

	HeartbeatPeriod time.Duration
}

// RenewBeforeExpiry (R-rot fix) is how long before its client certificate
// expires the Agent proactively renews it via POST /agent/renew. Seven days
// leaves plenty of retry opportunities — the agent attempts the rotation on
// every Run() / reconnect while inside the window.
const RenewBeforeExpiry = 7 * 24 * time.Hour

// Agent is the running Agent process.
type Agent struct {
	cfg     Config
	log     *slog.Logger
	mu      sync.Mutex
	ws      *websocket.Conn
	nonces  *proto.NonceStore
	exec    *Executor
	trusted *TrustedKeys // trusted master signing keys (rotation-aware)
}

// New creates an Agent.
//
// C-04/ERR-6: The pinned Master public key is mandatory. If it is missing or
// not exactly 32 bytes (the Ed25519 public key size), New returns an error
// and the caller (cmd/agent/main.go) logs it and exits.
func New(cfg Config, log *slog.Logger) (*Agent, error) {
	if cfg.DataDir == "" {
		cfg.DataDir = "/var/lib/gopilot"
	}
	if cfg.CertPath == "" {
		cfg.CertPath = "/etc/gopilot/agent.crt"
	}
	if cfg.KeyPath == "" {
		cfg.KeyPath = "/etc/gopilot/agent.key"
	}
	if cfg.HeartbeatPeriod == 0 {
		cfg.HeartbeatPeriod = 30 * time.Second
	}
	// C-04: refuse to start without a valid pinned Master public key. Without
	// it, no command signature could be verified, so the agent would be a
	// open backdoor. Ed25519 public keys are exactly 32 bytes.
	if cfg.MasterPubKey == nil {
		return nil, errors.New("agent: MasterPubKey is required (got nil); refusing to start without a pinned master signing key")
	}
	if len(cfg.MasterPubKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("agent: MasterPubKey must be exactly %d bytes (Ed25519), got %d; refusing to start", ed25519.PublicKeySize, len(cfg.MasterPubKey))
	}
	// Open the persisted nonce store.
	noncePath := filepath.Join(cfg.DataDir, "nonces.db")
	if err := os.MkdirAll(cfg.DataDir, 0700); err != nil {
		return nil, fmt.Errorf("agent: mkdir data dir: %w", err)
	}
	store, err := proto.NewNonceStore(noncePath)
	if err != nil {
		return nil, fmt.Errorf("agent: nonce store: %w", err)
	}
	// Trusted master signing keys: the pinned env/flag key (imported
	// under its key_id when known) plus any persisted key.rotate keys.
	trusted, err := NewTrustedKeys(cfg.DataDir, cfg.MasterPubKey, cfg.MasterKeyID, log)
	if err != nil {
		return nil, fmt.Errorf("agent: %w", err)
	}
	return &Agent{
		cfg:     cfg,
		log:     log,
		nonces:  store,
		exec:    NewExecutor(log),
		trusted: trusted,
	}, nil
}

// Close cleans up resources.
func (a *Agent) Close() error {
	if a.nonces != nil {
		return a.nonces.Close()
	}
	return nil
}

// EnsureEnrolled checks whether the Agent has a client cert + key. If not,
// it runs the enrollment flow (generate keypair, send CSR, store cert).
// The private key is generated locally and never transmitted.
func (a *Agent) EnsureEnrolled(ctx context.Context) error {
	if a.hasCertAndKey() {
		return nil
	}
	if a.cfg.EnrollmentToken == "" {
		return errors.New("agent: not enrolled and no enrollment token provided")
	}
	a.log.Info("enrolling with master", "master", a.cfg.MasterURL)
	if err := a.enroll(ctx); err != nil {
		return fmt.Errorf("agent: enroll: %w", err)
	}
	a.log.Info("enrollment complete")
	return nil
}

// hasCertAndKey returns true if both the cert and key files exist.
func (a *Agent) hasCertAndKey() bool {
	_, err1 := os.Stat(a.cfg.CertPath)
	_, err2 := os.Stat(a.cfg.KeyPath)
	return err1 == nil && err2 == nil
}

// enroll performs the CSR-based enrollment.
func (a *Agent) enroll(ctx context.Context) error {
	// 1. Generate the Agent's Ed25519 keypair locally.
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate keypair: %w", err)
	}
	// 2. Create a CSR with the server UUID as CommonName.
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: a.cfg.ServerUUID},
		DNSNames: []string{a.cfg.ServerUUID},
	}, priv)
	if err != nil {
		return fmt.Errorf("create CSR: %w", err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})

	// 3. POST the CSR + enrollment token to the Master.
	body := struct {
		ServerUUID      string `json:"server_uuid"`
		EnrollmentToken string `json:"enrollment_token"`
		CSR             []byte `json:"csr"`
	}{
		ServerUUID:      a.cfg.ServerUUID,
		EnrollmentToken: a.cfg.EnrollmentToken,
		CSR:             csrPEM,
	}
	bodyBytes, _ := json.Marshal(body)

	// C-03: TOFU pinning. On first run we have no pinned fingerprint, so the
	// VerifyPeerCertificate callback accepts the presented leaf cert and
	// persists its SHA-256 to disk. On subsequent runs the presented cert's
	// SHA-256 must match the pinned value or the handshake fails hard.
	tlsCfg, err := a.makeTOFUTLSConfig(tls.Certificate{})
	if err != nil {
		return fmt.Errorf("tofu tls config: %w", err)
	}
	httpClient := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg,
		},
	}
	req, err := http.NewRequestWithContext(ctx, "POST", a.cfg.MasterURL+"/agent/enroll", bytesReader(bodyBytes))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("enroll HTTP: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("enroll: HTTP %d", resp.StatusCode)
	}
	var result struct {
		CertPEM []byte `json:"cert_pem"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return fmt.Errorf("decode enroll response: %w", err)
	}
	if len(result.CertPEM) == 0 {
		return errors.New("enroll: empty cert in response")
	}
	// 4. Write the cert and key to disk (key mode 0600).
	if err := os.WriteFile(a.cfg.CertPath, result.CertPEM, 0644); err != nil {
		return fmt.Errorf("write cert: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return fmt.Errorf("marshal key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(a.cfg.KeyPath, keyPEM, 0600); err != nil {
		return fmt.Errorf("write key: %w", err)
	}
	return nil
}

// Run connects to the Master and runs the command loop until ctx is cancelled.
func (a *Agent) Run(ctx context.Context) error {
	// Load the client cert + key for mTLS.
	cert, err := tls.LoadX509KeyPair(a.cfg.CertPath, a.cfg.KeyPath)
	if err != nil {
		return fmt.Errorf("load cert/key: %w", err)
	}
	// R-rot fix: if the client cert is within the renewal window (or
	// already expired), rotate it BEFORE dialing. Rotation is
	// best-effort — a failure is logged and we continue with the old
	// pair (it may still be accepted for a few more days).
	cert = a.maybeRenewCert(ctx, cert)
	// C-03: TOFU pinning on the WSS dialer too. The same fingerprint file is
	// shared with the enrollment HTTP client, so the master pinned during
	// enrollment is the master verified on every WSS reconnect.
	tlsCfg, err := a.makeTOFUTLSConfig(cert)
	if err != nil {
		return fmt.Errorf("tofu tls config: %w", err)
	}
	dialer := websocket.Dialer{
		TLSClientConfig: tlsCfg,
	}
	// FIX: the configured master URL uses the https:// form (that is
	// what enrollment, renewal, and the bootstrapper's agent.env all
	// use), but gorilla/websocket requires the ws:// / wss:// scheme.
	// Without this conversion the agent rejected its own master URL
	// with "malformed ws or wss URL" on every reconnect — a latent
	// production bug the e2e harness surfaced.
	wsURL := a.cfg.MasterURL + "/agent"
	if strings.HasPrefix(wsURL, "https://") {
		wsURL = "wss://" + strings.TrimPrefix(wsURL, "https://")
	} else if strings.HasPrefix(wsURL, "http://") {
		wsURL = "ws://" + strings.TrimPrefix(wsURL, "http://")
	}
	a.log.Info("connecting to master", "url", wsURL)
	ws, _, err := dialer.DialContext(ctx, wsURL, nil)
	if err != nil {
		return fmt.Errorf("dial master: %w", err)
	}
	defer ws.Close()

	// Wire the terminal-event pusher so terminal.* actions can stream
	// PTY output to the Master over this connection (see
	// actions_terminal.go). All sessions are killed when the WS closes
	// (Run returns), so a dropped connection never leaks a root shell.
	a.exec.SetEventSender(a.sendEvent)
	defer a.exec.KillAllTerminalSessions()

	// LEAK-2: set an initial read deadline and refresh it on every message
	// and on every pong. A dead connection (no reads, no pongs within the
	// deadline) forces ReadMessage to return an error so Run() reconnects
	// instead of leaking a goroutine blocked on read forever.
	const readDeadline = 90 * time.Second
	_ = ws.SetReadDeadline(time.Now().Add(readDeadline))
	ws.SetPongHandler(func(string) error {
		_ = ws.SetReadDeadline(time.Now().Add(readDeadline))
		return nil
	})

	a.mu.Lock()
	a.ws = ws
	a.mu.Unlock()

	// Heartbeat goroutine.
	connCtx, cancelConn := context.WithCancel(ctx)
	defer cancelConn() // stop both loops when this connection ends
	go a.heartbeatLoop(connCtx)
	// LEAK-2: ping ticker so the server's pong keeps our read deadline fresh.
	go a.pingLoop(connCtx)
	// Read loop (this blocks until the connection closes or ctx is cancelled).
	return a.readLoop(ctx, readDeadline)
}

// heartbeatLoop sends periodic heartbeat events.
func (a *Agent) heartbeatLoop(ctx context.Context) {
	ticker := time.NewTicker(a.cfg.HeartbeatPeriod)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			evt := proto.Event{ServerID: a.cfg.ServerUUID, Type: "heartbeat"}
			payload, _ := json.Marshal(evt)
			a.mu.Lock()
			if a.ws != nil {
				if err := a.ws.WriteMessage(websocket.TextMessage, payload); err != nil {
					a.log.Error("heartbeat write", "err", err)
				}
			}
			a.mu.Unlock()
		}
	}
}

// pingLoop sends WebSocket Ping frames every 30s. The server's Pong response
// triggers our PongHandler which refreshes the read deadline, so a half-open
// TCP connection (e.g. after a NAT timeout or a killed master) is detected
// within readDeadline instead of blocking ReadMessage forever (LEAK-2).
func (a *Agent) pingLoop(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.mu.Lock()
			ws := a.ws
			a.mu.Unlock()
			if ws == nil {
				return
			}
			// WriteControl does not honor the read deadline and is safe to call
			// concurrently with ReadMessage, but we still serialize against other
			// writers via a.mu to avoid interleaved control frames.
			a.mu.Lock()
			err := ws.WriteControl(websocket.PingMessage, nil, time.Now().Add(10*time.Second))
			a.mu.Unlock()
			if err != nil {
				a.log.Warn("ping write", "err", err)
				return
			}
		}
	}
}

// readLoop reads messages from the Master and dispatches commands.
//
// LEAK-2: the read deadline is refreshed after each successful ReadMessage so
// that an idle-but-alive connection stays open, while a silently-dead one
// surfaces an error within readDeadline.
func (a *Agent) readLoop(ctx context.Context, readDeadline time.Duration) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		a.mu.Lock()
		ws := a.ws
		a.mu.Unlock()
		if ws == nil {
			return errors.New("connection lost")
		}
		_, msg, err := ws.ReadMessage()
		if err != nil {
			return fmt.Errorf("read: %w", err)
		}
		// Refresh the read deadline on every message so a quiet-but-alive
		// connection is not killed by the deadline.
		_ = ws.SetReadDeadline(time.Now().Add(readDeadline))
		var cmd proto.Command
		if err := json.Unmarshal(msg, &cmd); err != nil {
			a.log.Error("unmarshal command", "err", err)
			continue
		}
		// Handle the command in a goroutine so we don't block the read loop.
		go a.handleCommand(ctx, cmd)
	}
}

// handleCommand verifies the command signature and executes the action.
func (a *Agent) handleCommand(ctx context.Context, cmd proto.Command) {
	// 1. Verify the Ed25519 signature against the trusted master key that
	//    matches cmd.KeyID (rotation-aware; see keys.go).
	if err := a.trusted.Verify(&cmd, time.Now().Unix()); err != nil {
		a.log.Error("command signature invalid", "command_id", cmd.CommandID, "key_id", cmd.KeyID, "err", err)
		a.sendResponse(proto.Response{CommandID: cmd.CommandID, OK: false, Error: "invalid signature"})
		return
	}
	// 2. Check the nonce against the persisted store (replay protection).
	if err := a.nonces.CheckAndStore(cmd.Nonce, cmd.Timestamp); err != nil {
		a.log.Error("replay detected", "command_id", cmd.CommandID, "err", err)
		a.sendResponse(proto.Response{CommandID: cmd.CommandID, OK: false, Error: "replay detected"})
		return
	}
	// 3. Verify the command is for THIS server.
	if cmd.ServerID != a.cfg.ServerUUID {
		a.log.Error("command targets wrong server", "command_id", cmd.CommandID, "target", cmd.ServerID, "this", a.cfg.ServerUUID)
		a.sendResponse(proto.Response{CommandID: cmd.CommandID, OK: false, Error: "wrong server"})
		return
	}
	// 4. Signing-key rotation is handled in the command loop, NOT the
	// executor's action allowlist: it mutates the agent's own trust store
	// and must not be reachable through the generic action dispatch.
	if cmd.Action == proto.ActionKeyRotate {
		if err := a.applyKeyRotation(cmd.Params); err != nil {
			a.log.Error("key rotation rejected", "command_id", cmd.CommandID, "err", err)
			a.sendResponse(proto.Response{CommandID: cmd.CommandID, OK: false, Error: err.Error()})
			return
		}
		a.log.Info("signing key rotated", "command_id", cmd.CommandID)
		a.sendResponse(proto.Response{CommandID: cmd.CommandID, OK: true, Result: map[string]any{"ok": true}})
		return
	}

	// 5. Execute the typed action.
	result, err := a.exec.Execute(ctx, cmd.Action, cmd.Params)
	if err != nil {
		a.log.Error("action failed", "action", cmd.Action, "err", err)
		a.sendResponse(proto.Response{CommandID: cmd.CommandID, OK: false, Error: err.Error()})
		return
	}
	a.log.Info("action ok", "action", cmd.Action, "command_id", cmd.CommandID)
	a.sendResponse(proto.Response{CommandID: cmd.CommandID, OK: true, Result: result})
}

// applyKeyRotation handles a verified key.rotate command: params
// {new_pub_b64, key_id}. The command's signature has already been verified
// against a trusted key (the OLD key), so adding the new key here is safe.
func (a *Agent) applyKeyRotation(params map[string]any) error {
	if params == nil {
		return errors.New("key.rotate: missing params")
	}
	newPubB64, _ := params["new_pub_b64"].(string)
	keyID, _ := params["key_id"].(string)
	if newPubB64 == "" || keyID == "" {
		return errors.New("key.rotate: params require new_pub_b64 and key_id")
	}
	return a.trusted.ApplyRotation(newPubB64, keyID)
}

// sendResponse sends a Response to the Master.
func (a *Agent) sendResponse(resp proto.Response) {
	payload, _ := json.Marshal(resp)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ws != nil {
		if err := a.ws.WriteMessage(websocket.TextMessage, payload); err != nil {
			a.log.Error("send response", "err", err)
		}
	}
}

// sendEvent pushes an asynchronous Event (terminal.output, terminal.exit,
// ...) to the Master over the agent WS. The write is serialized against
// sendResponse and the heartbeat loop by the same mutex (a.mu), satisfying
// gorilla/websocket's one-concurrent-writer rule. The ServerID is filled in
// from the agent config when the caller (e.g. the Executor) doesn't know it.
func (a *Agent) sendEvent(evt proto.Event) {
	if evt.ServerID == "" {
		evt.ServerID = a.cfg.ServerUUID
	}
	payload, err := json.Marshal(evt)
	if err != nil {
		a.log.Error("marshal event", "type", evt.Type, "err", err)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ws != nil {
		if err := a.ws.WriteMessage(websocket.TextMessage, payload); err != nil {
			a.log.Error("send event", "type", evt.Type, "err", err)
		}
	}
}

// --- R-rot: client certificate auto-rotation (POST /agent/renew) ---

// maybeRenewCert checks the loaded client certificate's expiry and renews it
// via POST /agent/renew when fewer than RenewBeforeExpiry remain (or it is
// already expired). Any rotation failure is NON-FATAL: we log a warning and
// keep the existing pair — the master's 90-day TTL means the old cert is
// likely still acceptable, and the next Run() retry attempts the rotation
// again. Never returns an error.
func (a *Agent) maybeRenewCert(ctx context.Context, cert tls.Certificate) tls.Certificate {
	if len(cert.Certificate) == 0 {
		return cert
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		a.log.Warn("renew: cannot parse current client cert", "err", err)
		return cert
	}
	if time.Until(leaf.NotAfter) >= RenewBeforeExpiry {
		return cert
	}
	a.log.Info("client cert within renewal window",
		"not_after", leaf.NotAfter.UTC().Format(time.RFC3339),
		"renew_before", RenewBeforeExpiry.String())
	newCert, err := a.renewCert(ctx, cert)
	if err != nil {
		a.log.Warn("client cert renewal failed; continuing with the existing cert", "err", err)
		return cert
	}
	if newLeaf, perr := x509.ParseCertificate(newCert.Certificate[0]); perr == nil {
		a.log.Info("client cert renewed", "not_after", newLeaf.NotAfter.UTC().Format(time.RFC3339))
	} else {
		a.log.Info("client cert renewed")
	}
	return newCert
}

// renewCert performs one full rotation: fresh keypair + CSR, POST to the
// master's /agent/renew authenticated by the EXISTING client cert, atomic
// replacement of the cert+key files, and a reload of the new pair.
func (a *Agent) renewCert(ctx context.Context, oldCert tls.Certificate) (tls.Certificate, error) {
	csrPEM, keyPEM, err := buildRenewalRequest(a.cfg.ServerUUID)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("build renewal request: %w", err)
	}
	certPEM, err := a.postRenewal(ctx, csrPEM, oldCert)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("post renewal: %w", err)
	}
	if err := atomicWriteCertAndKey(a.cfg.CertPath, a.cfg.KeyPath, certPEM, keyPEM); err != nil {
		return tls.Certificate{}, fmt.Errorf("persist renewed pair: %w", err)
	}
	newCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("reload renewed pair: %w", err)
	}
	return newCert, nil
}

// renewRequestBody is the JSON body for POST /agent/renew. CSR is the
// base64-encoded PEM of the fresh certificate request (encoding/json encodes
// []byte as base64, matching the master's renewRequest/enrollRequest wire
// format).
type renewRequestBody struct {
	CSR []byte `json:"csr"`
}

// buildRenewalRequest generates a fresh Ed25519 keypair and builds the
// renewal CSR with the same subject shape the enrollment flow uses
// (CN = server UUID + DNS SAN), plus the PKCS#8 PEM of the new private key.
// The private key never leaves the agent; only the CSR is transmitted.
// Split out as a pure function so tests can exercise the request-building
// without a live master.
func buildRenewalRequest(serverUUID string) (csrPEM, keyPEM []byte, err error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate keypair: %w", err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: serverUUID},
		DNSNames: []string{serverUUID},
	}, priv)
	if err != nil {
		return nil, nil, fmt.Errorf("create CSR: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), nil
}

// postRenewal POSTs the CSR to <master>/agent/renew over a TLS config built
// around the EXISTING client cert (mTLS: the master authenticates the renewal
// by verifying that cert at the TLS layer, then requires the CSR's CN to
// match the cert's CN). Returns the freshly signed certificate PEM.
func (a *Agent) postRenewal(ctx context.Context, csrPEM []byte, clientCert tls.Certificate) ([]byte, error) {
	body, err := json.Marshal(renewRequestBody{CSR: csrPEM})
	if err != nil {
		return nil, fmt.Errorf("marshal body: %w", err)
	}
	tlsCfg, err := a.makeTOFUTLSConfig(clientCert)
	if err != nil {
		return nil, fmt.Errorf("tofu tls config: %w", err)
	}
	httpClient := &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tlsCfg},
	}
	req, err := http.NewRequestWithContext(ctx, "POST", a.cfg.MasterURL+"/agent/renew", bytesReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("renew HTTP: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("renew: HTTP %d", resp.StatusCode)
	}
	var result struct {
		CertPEM []byte `json:"cert_pem"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("decode renew response: %w", err)
	}
	if len(result.CertPEM) == 0 {
		return nil, errors.New("renew: empty cert in response")
	}
	return result.CertPEM, nil
}

// atomicWriteCertAndKey replaces the cert and key files atomically: each is
// written to a temp file in the same directory (same filesystem => rename is
// atomic) and then renamed over the real path, so a reader never observes a
// partially-written file and a crash can leave at most the old pair intact.
func atomicWriteCertAndKey(certPath, keyPath string, certPEM, keyPEM []byte) error {
	if err := atomicReplaceFile(certPath, certPEM, 0644); err != nil {
		return fmt.Errorf("write cert: %w", err)
	}
	if err := atomicReplaceFile(keyPath, keyPEM, 0600); err != nil {
		return fmt.Errorf("write key: %w", err)
	}
	return nil
}

// atomicReplaceFile writes data to a temp file next to path and renames it
// over path.
func atomicReplaceFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".gopilot-rotate-*")
	if err != nil {
		return fmt.Errorf("temp file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op once renamed
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("write: %w", err)
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return fmt.Errorf("chmod: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close: %w", err)
	}
	return os.Rename(tmpName, path)
}

// --- C-03: TOFU (trust-on-first-use) master certificate pinning ---

// masterFingerprintPath returns the path to the persisted master certificate
// fingerprint file (<dataDir>/master-fingerprint). The file is mode 0644 so it
// is readable across agent restarts but only writable by the agent's user.
func (a *Agent) masterFingerprintPath() string {
	return filepath.Join(a.cfg.DataDir, "master-fingerprint")
}

// loadMasterFingerprint returns the pinned master cert fingerprint (hex
// SHA-256 of the leaf cert's DER bytes) or "" when no fingerprint has been
// pinned yet (first run).
func (a *Agent) loadMasterFingerprint() (string, error) {
	b, err := os.ReadFile(a.masterFingerprintPath())
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", fmt.Errorf("read master fingerprint: %w", err)
	}
	return strings.TrimSpace(string(b)), nil
}

// saveMasterFingerprint persists the given fingerprint (hex SHA-256) to disk
// with mode 0644.
func (a *Agent) saveMasterFingerprint(fp string) error {
	return os.WriteFile(a.masterFingerprintPath(), []byte(fp+"\n"), 0644)
}

// makeTOFUTLSConfig returns a *tls.Config that implements trust-on-first-use
// pinning against the master's CERTIFICATE AUTHORITY (not the leaf cert),
// extended with pre-shared pinning.
//
// Why the CA: agents used to pin the master's exact LEAF fingerprint, so
// every master TLS cert renewal silently broke every agent until each was
// re-enrolled. The master now serves leaf+CA in its chain; the agent pins
// the SHA-256 of the CA certificate and additionally verifies that the
// presented leaf really chains to that CA. Master leaf renewals (same CA)
// no longer affect agents at all.
//
//   - Chain (leaf + CA): pin = SHA-256(CA cert), and the leaf must verify
//     against a pool containing exactly that CA (KeyUsages: ServerAuth).
//   - Single-cert chain (legacy master that serves only its leaf): fall
//     back to pinning that cert's fingerprint — same behavior as before.
//   - Pre-shared pin: if Config.MasterFingerprint is set (GOPILOT_MASTER_
//     FINGERPRINT from /etc/gopilot/agent.env), it is authoritative and takes
//     priority over the fingerprint file. This closes the TOFU first-use gap:
//     a MITM on the very first connection cannot pin its own CA because the
//     expected value is already known.
//   - If BOTH the pre-shared fingerprint and the fingerprint file exist and
//     DISAGREE, fail closed with an error naming both values — this is either
//     a master CA rotation the operator has not propagated to the agent, or
//     an attack; either way the agent must not choose silently.
//   - Otherwise (no pre-shared value), plain TOFU: on first run (no
//     fingerprint file), the presented CA cert's SHA-256 is persisted to
//     <dataDir>/master-fingerprint and the handshake succeeds; on subsequent
//     runs the presented CA cert's SHA-256 MUST equal the pinned value or
//     the handshake fails hard.
//
// Migration note: an agent pinned to a legacy LEAF fingerprint will fail
// closed against a master that now serves the full chain. The error message
// names both values; the fix is to re-enroll the agent (or write the CA
// fingerprint into <dataDir>/master-fingerprint by hand after verifying it
// against the master's published value).
func (a *Agent) makeTOFUTLSConfig(clientCert tls.Certificate) (*tls.Config, error) {
	pinnedFile, err := a.loadMasterFingerprint()
	if err != nil {
		return nil, err
	}
	pinned := strings.ToLower(pinnedFile)
	pinSource := "file"
	if preshared := strings.ToLower(strings.TrimSpace(a.cfg.MasterFingerprint)); preshared != "" {
		if pinned != "" && pinned != preshared {
			return nil, fmt.Errorf("agent: master fingerprint mismatch: GOPILOT_MASTER_FINGERPRINT=%s but the pinned file %s contains %s; refusing to connect (either the master CA rotated and the pinned value is stale, or this is an attack)",
				preshared, a.masterFingerprintPath(), pinned)
		}
		pinned = preshared
		pinSource = "env (GOPILOT_MASTER_FINGERPRINT)"
	}
	a.log.Info("TOFU: master CA fingerprint pin loaded", "pinned", pinned != "", "source", pinSource, "path", a.masterFingerprintPath())
	// Capture whether the authoritative pin came from the env var; the
	// mismatch error wording distinguishes the two cases.
	presharedPin := strings.ToLower(strings.TrimSpace(a.cfg.MasterFingerprint))
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		// Session resumption is DISABLED: a resumed TLS session can skip
		// VerifyPeerCertificate (G123), which would bypass the fingerprint
		// pin check entirely. No session cache = no resumption = the pin
		// check runs on every connection.
		ClientSessionCache: nil,
		// InsecureSkipVerify bypasses the standard hostname+system-roots
		// validation; the pin+chain check below is the actual trust decision.
		InsecureSkipVerify: true, // #nosec G402 -- TOFU: hostname validation is replaced by the CA-fingerprint pin check in VerifyPeerCertificate below
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error { // #nosec G123 -- ClientSessionCache is nil (resumption impossible), so this check runs on every connection
			if len(rawCerts) == 0 {
				return errors.New("TOFU: master presented no certificate")
			}
			presented, verifyErr := masterChainPin(rawCerts)
			if verifyErr != nil {
				return verifyErr
			}
			if pinned == "" {
				// First run with no pre-shared pin: accept and persist. The
				// file is written atomically enough for the single-process
				// agent; concurrent first-run connections are not a concern
				// (enrollment happens once).
				if perr := a.saveMasterFingerprint(presented); perr != nil {
					return fmt.Errorf("TOFU: persist fingerprint: %w", perr)
				}
				a.log.Info("TOFU: pinned master CA fingerprint on first run", "fingerprint", presented)
				return nil
			}
			if presented != pinned {
				if presharedPin != "" {
					return fmt.Errorf("TOFU: master fingerprint mismatch: GOPILOT_MASTER_FINGERPRINT=%s but the master presented %s; refusing to connect (either the master CA rotated and the pinned value is stale, or this is an attack)",
						presharedPin, presented)
				}
				return fmt.Errorf("TOFU: master fingerprint mismatch (pinned %s, presented %s); refusing to connect — if the master CA was rotated, re-enroll this agent or update %s after verifying the master's published fingerprint",
					pinned, presented, a.masterFingerprintPath())
			}
			return nil
		},
	}
	if len(clientCert.Certificate) > 0 {
		cfg.Certificates = []tls.Certificate{clientCert}
	}
	return cfg, nil
}

// masterChainPin computes the pin for the presented chain and verifies the
// leaf is really signed by the pinned CA. With a full chain (leaf + CA) the
// pin is the CA certificate's SHA-256; with a single legacy cert the pin is
// that cert's SHA-256 (old behavior).
func masterChainPin(rawCerts [][]byte) (string, error) {
	// Single-cert chain: legacy mode.
	if len(rawCerts) == 1 {
		sum := sha256.Sum256(rawCerts[0])
		return hex.EncodeToString(sum[:]), nil
	}
	// Full chain: rawCerts[0] = leaf, rawCerts[len-1] = the CA the master
	// chains to. Parse both and verify the signature chain.
	leaf, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return "", fmt.Errorf("TOFU: parse master leaf cert: %w", err)
	}
	ca, err := x509.ParseCertificate(rawCerts[len(rawCerts)-1])
	if err != nil {
		return "", fmt.Errorf("TOFU: parse master CA cert: %w", err)
	}
	if !ca.IsCA {
		return "", errors.New("TOFU: last certificate in the master chain is not a CA")
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:     pool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		// No DNSName check: the master may be reached by IP or internal
		// name; the trust anchor is the pinned CA, not the hostname.
	}); err != nil {
		return "", fmt.Errorf("TOFU: master leaf cert does not chain to the presented CA: %w", err)
	}
	sum := sha256.Sum256(ca.Raw)
	return hex.EncodeToString(sum[:]), nil
}
