package agent

// tofu_integration_test.go: end-to-end tests of the TOFU (trust-on-first-use)
// master-certificate pinning (C-03 / R-rot pre-shared pin) over REAL TLS
// handshakes against REAL servers.
//
// A mistake in this logic breaks the whole mTLS trust model: if the agent
// silently re-pins on a certificate change, an attacker who can intercept the
// agent's first (or any) connection becomes the master and owns the server.
// The tests therefore prove, at the transport level:
//
//   1. First dial pins the presented cert's SHA-256 to
//      <dataDir>/master-fingerprint; subsequent dials with the SAME cert
//      still succeed (no false positives).
//   2. A server presenting a DIFFERENT key (a swapped/attacker cert) is
//      refused, the error names BOTH fingerprints, and the stored pin is NOT
//      silently overwritten (the real master still connects afterwards).
//   3. A pre-shared pin (GOPILOT_MASTER_FINGERPRINT) closes the first-use
//      gap: the very first dial already enforces it, a matching server
//      connects, a non-matching one does not — and the env pin is never
//      persisted to the TOFU file.
//   4. A pre-shared pin that DISAGREES with the on-disk pin fails closed
//      before any connection is attempted (either a stale rotation or an
//      attack — never a silent choice).

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// tofuUpgrader upgrades /agent on the test servers (the TOFU test server does
// not require client certs: the subject under test is the agent's PIN of the
// SERVER cert, and the mTLS client-cert side is covered by
// internal/server/security_integration_test.go).
var tofuUpgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool { return true },
}

// newTOFUServerCert mints a fresh SELF-SIGNED Ed25519 leaf (unique key per
// call), the way a master presents its cert to agents.
func newTOFUServerCert(t *testing.T) tls.Certificate {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatalf("serial: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{Organization: []string{"GoPilot Test"}, CommonName: "gopilot-master-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("self-sign server cert: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: nil}
}

// startTOFUWSServer serves a WebSocket endpoint (/agent) over TLS with the
// given certificate — a stand-in master.
func startTOFUWSServer(t *testing.T, cert tls.Certificate) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := tofuUpgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		for { // park until the agent closes the connection
			if _, _, err := ws.ReadMessage(); err != nil {
				return
			}
		}
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// tofuDial performs one agent-side dial of the WS endpoint, using the
// agent's REAL TOFU TLS config (the same function agent.Run and
// agent.enroll use). Returns the connection on success; on failure returns
// the error (which for a pin mismatch must name both fingerprints).
func tofuDial(t *testing.T, a *Agent, srv *httptest.Server) (*websocket.Conn, error) {
	t.Helper()
	cfg, err := a.makeTOFUTLSConfig(tls.Certificate{})
	if err != nil {
		return nil, err
	}
	dialer := &websocket.Dialer{
		HandshakeTimeout: 10 * time.Second,
		TLSClientConfig:  cfg,
	}
	ws, _, err := dialer.Dial("wss"+strings.TrimPrefix(srv.URL, "https")+"/agent", nil)
	return ws, err
}

// mustTOFUDial asserts the dial succeeds and closes the connection.
func mustTOFUDial(t *testing.T, a *Agent, srv *httptest.Server) {
	t.Helper()
	ws, err := tofuDial(t, a, srv)
	if err != nil {
		t.Fatalf("TOFU dial to %s must succeed: %v", srv.URL, err)
	}
	ws.Close()
}

// tofuPinnedFingerprint returns the agent's persisted pin ("" when absent).
func tofuPinnedFingerprint(t *testing.T, a *Agent) string {
	t.Helper()
	b, err := os.ReadFile(a.masterFingerprintPath())
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		t.Fatalf("read fingerprint file: %v", err)
	}
	return strings.TrimSpace(string(b))
}

// newTOFUAgent builds an agent with a fresh DataDir and an optional
// pre-shared master fingerprint (GOPILOT_MASTER_FINGERPRINT), leaving the
// cert/key paths inside the (fresh) temp dir.
func newTOFUAgent(t *testing.T, serverUUID, presharedFP string) *Agent {
	t.Helper()
	dir := t.TempDir()
	return newRotationTestAgent(t, "https://master.invalid:8444", serverUUID, dir,
		filepath.Join(dir, "agent.crt"), filepath.Join(dir, "agent.key"), presharedFP)
}

// --- 1. First use pins; the same cert keeps working ---

// TestTOFUIntegration_FirstUsePinsAndSubsequentDialsMatch proves the happy
// TOFU path: a first-ever dial pins the presented cert's SHA-256, and the
// second dial against the same cert succeeds (a correct pin must not lock
// out the legitimate master).
func TestTOFUIntegration_FirstUsePinsAndSubsequentDialsMatch(t *testing.T) {
	certA := newTOFUServerCert(t)
	fpA := testCertFingerprint(certA)
	srvA := startTOFUWSServer(t, certA)
	a := newTOFUAgent(t, "uuid-tofu-int-a", "")

	if got := tofuPinnedFingerprint(t, a); got != "" {
		t.Fatalf("fresh agent already has a pin %q, want none", got)
	}

	// First dial: TOFU accepts and persists cert A's SHA-256.
	mustTOFUDial(t, a, srvA)
	if got := tofuPinnedFingerprint(t, a); got != fpA {
		t.Fatalf("fingerprint file = %q, want the presented cert's SHA-256 %q", got, fpA)
	}

	// Second dial with the SAME cert: the pin matches, connect succeeds.
	mustTOFUDial(t, a, srvA)
}

// --- 2. Swapped certificate rejected ---

// TestTOFUIntegration_SwappedCertRejectedNamesBothFingerprints proves the
// core MITM defense: after cert A is pinned, a server presenting cert B
// (different key) is REFUSED at the TLS handshake, the error names both the
// pinned and the presented fingerprints, the on-disk pin is NOT silently
// overwritten, and the genuine master (cert A) still connects afterwards.
func TestTOFUIntegration_SwappedCertRejectedNamesBothFingerprints(t *testing.T) {
	certA := newTOFUServerCert(t)
	certB := newTOFUServerCert(t)
	fpA, fpB := testCertFingerprint(certA), testCertFingerprint(certB)
	if fpA == fpB {
		t.Fatal("two independently generated certs must have different fingerprints")
	}
	srvA := startTOFUWSServer(t, certA)
	srvB := startTOFUWSServer(t, certB)
	a := newTOFUAgent(t, "uuid-tofu-int-b", "")

	// Pin A via a real first-use dial.
	mustTOFUDial(t, a, srvA)
	if tofuPinnedFingerprint(t, a) != fpA {
		t.Fatalf("pin after first dial = %q, want %q", tofuPinnedFingerprint(t, a), fpA)
	}

	// The swap: server B. Must fail at the handshake with both fingerprints.
	ws, err := tofuDial(t, a, srvB)
	if err == nil {
		ws.Close()
		t.Fatal("dial against a swapped (different-key) master cert must FAIL")
	}
	if !strings.Contains(err.Error(), fpA) || !strings.Contains(err.Error(), fpB) {
		t.Errorf("mismatch error must name the pinned (%s) AND the presented (%s) fingerprint, got: %v", fpA, fpB, err)
	}

	// No silent re-pinning: the stored pin still names the genuine master…
	if got := tofuPinnedFingerprint(t, a); got != fpA {
		t.Errorf("pin was silently rewritten to %q after a failed handshake, want %q (an attacker must not overwrite the pin)", got, fpA)
	}
	// …and the genuine master still connects.
	mustTOFUDial(t, a, srvA)
}

// --- 3. Pre-shared pin (GOPILOT_MASTER_FINGERPRINT) ---

// TestTOFUIntegration_PresharedPinClosesFirstUseGap proves the pre-shared
// pin beats TOFU on the very first dial (the first-use MITM gap): set BEFORE
// any connection, it only accepts the pinned cert — a different one is
// refused — and it is never written into the TOFU file (env stays
// authoritative).
func TestTOFUIntegration_PresharedPinClosesFirstUseGap(t *testing.T) {
	certB := newTOFUServerCert(t)
	certC := newTOFUServerCert(t)
	fpB, fpC := testCertFingerprint(certB), testCertFingerprint(certC)
	if fpB == fpC {
		t.Fatal("two independently generated certs must have different fingerprints")
	}
	srvB := startTOFUWSServer(t, certB)
	srvC := startTOFUWSServer(t, certC)

	// Pin cert B out-of-band BEFORE the agent has ever connected.
	a := newTOFUAgent(t, "uuid-tofu-int-c", fpB)
	if got := tofuPinnedFingerprint(t, a); got != "" {
		t.Fatalf("fresh agent must have no TOFU file, got %q", got)
	}

	// First dial against the pinned master: success (no TOFU write happens).
	mustTOFUDial(t, a, srvB)
	if got := tofuPinnedFingerprint(t, a); got != "" {
		t.Errorf("pre-shared pin must not be persisted to the TOFU file (env is authoritative), found %q", got)
	}

	// First-use attacker with a different cert: refused BEFORE anything is
	// pinned, and the error names the mismatch.
	ws, err := tofuDial(t, a, srvC)
	if err == nil {
		ws.Close()
		t.Fatal("a server whose cert differs from the pre-shared pin must be refused on the very first dial")
	}
	if !strings.Contains(err.Error(), fpB) || !strings.Contains(err.Error(), fpC) {
		t.Errorf("mismatch error must name the pinned (%s) AND the presented (%s) fingerprint, got: %v", fpB, fpC, err)
	}
	if got := tofuPinnedFingerprint(t, a); got != "" {
		t.Errorf("a rejected fingerprint must never be pinned, found %q", got)
	}
}

// --- 4. Conflicting pins fail closed ---

// TestTOFUIntegration_ConflictingPinsFailClosed proves the fail-closed rule
// when the out-of-band pin (env) and the on-disk TOFU pin DISAGREE: the agent
// refuses to build a TLS config at all — before any network I/O — and the
// error names both values. Neither a stale rotation nor an attack may be
// resolved silently, and the on-disk pin is left untouched for the operator.
func TestTOFUIntegration_ConflictingPinsFailClosed(t *testing.T) {
	certA := newTOFUServerCert(t)
	certB := newTOFUServerCert(t)
	fpA, fpB := testCertFingerprint(certA), testCertFingerprint(certB)

	// TOFU previously pinned cert A.
	a := newTOFUAgent(t, "uuid-tofu-int-d", "")
	if err := a.saveMasterFingerprint(fpA); err != nil {
		t.Fatalf("seed TOFU pin: %v", err)
	}
	// …but the operator's env pin now says cert B.
	a.cfg.MasterFingerprint = fpB

	// Building the TLS config must fail closed, naming BOTH real values…
	cfg, err := a.makeTOFUTLSConfig(tls.Certificate{})
	if err == nil {
		t.Fatal("disagreeing env pin and TOFU pin must fail closed (no TLS config)")
	}
	if cfg != nil {
		t.Error("a TLS config must not be returned on a pin conflict")
	}
	if !strings.Contains(err.Error(), "GOPILOT_MASTER_FINGERPRINT") {
		t.Errorf("conflict error must name the env variable, got: %v", err)
	}
	if !strings.Contains(err.Error(), fpA) || !strings.Contains(err.Error(), fpB) {
		t.Errorf("conflict error must name both the file pin (%s) and the env pin (%s), got: %v", fpA, fpB, err)
	}
	// …and the conflict must not rewrite the stored pin.
	if got := tofuPinnedFingerprint(t, a); got != fpA {
		t.Errorf("stored pin after conflict = %q, want it left as %q", got, fpA)
	}
}
