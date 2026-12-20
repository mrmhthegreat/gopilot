package agent

// cert_rotation_test.go: verifies the R-rot client-certificate auto-rotation
// path. A local TLS test server mimics the master's /agent/renew handler
// (mTLS: RequireAndVerifyClientCert + CSR CN must match the presented
// client cert's CN, then the CSR is signed via the real ca.SignAgentCSR with
// a 90-day TTL). The tests exercise:
//
//   - buildRenewalRequest (the extracted, testable request builder);
//   - maybeRenewCert: a cert expiring in 1 day is renewed, files are
//     atomically replaced, the new cert has the same CN and a 90-day TTL;
//   - a fresh cert (60+ days left) is NOT renewed;
//   - a failed renewal (master 500) keeps the old pair (fail-open, warn);
//   - the GOPILOT_MASTER_FINGERPRINT pre-shared pin: env pin wins, and a
//     disagreement between the env pin and the TOFU fingerprint file fails
//     closed with an error naming both.

import (
	"bytes"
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
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mrmhthegreat/gopilot/internal/ca"
)

// signTestClientCert signs a client cert for pub with the given CN and TTL,
// mirroring ca.SignAgentCSR but with a caller-chosen lifetime (used to mint
// the "expiring tomorrow" cert the renewal path must react to).
func signTestClientCert(t *testing.T, caInst *ca.CA, pub any, cn string, ttl time.Duration) []byte {
	t.Helper()
	caBlock, _ := pem.Decode(caInst.CertPEM())
	if caBlock == nil {
		t.Fatal("cannot decode CA cert PEM")
	}
	caLeaf, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject: pkix.Name{
			Organization: []string{"GoPilot"},
			CommonName:   cn,
		},
		NotBefore:   time.Now().Add(-time.Hour),
		NotAfter:    time.Now().Add(ttl),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caLeaf, pub, caInst.PrivateKey())
	if err != nil {
		t.Fatalf("sign test client cert: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// marshalTestKey PEM-encodes an Ed25519 private key (PKCS#8).
func marshalTestKey(t *testing.T, priv any) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// testCertFingerprint returns the SHA-256 hex of the first cert in the pair.
func testCertFingerprint(cert tls.Certificate) string {
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(leaf.Raw)
	return hex.EncodeToString(sum[:])
}

// startRenewTestServer starts a TLS server that mimics the master's
// /agent/renew handler: mTLS required, CSR CN must match the presented
// client cert's CN, signing delegated to the real ca.SignAgentCSR. If
// forceStatus != 0 every renewal is answered with that status (used to
// exercise the agent's fail-open path).
func startRenewTestServer(t *testing.T, caInst *ca.CA, forceStatus int) (*httptest.Server, tls.Certificate) {
	t.Helper()
	certPEM, key, err := caInst.SignMasterTLS([]string{"localhost"}, nil)
	if err != nil {
		t.Fatalf("sign master tls: %v", err)
	}
	serverCert, err := tls.X509KeyPair(certPEM, marshalTestKey(t, key))
	if err != nil {
		t.Fatalf("server keypair: %v", err)
	}
	caBlock, _ := pem.Decode(caInst.CertPEM())
	caLeaf, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		t.Fatalf("parse ca leaf: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caLeaf)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/agent/renew" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "client certificate required", http.StatusUnauthorized)
			return
		}
		cn := r.TLS.PeerCertificates[0].Subject.CommonName
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		var req struct {
			CSR []byte `json:"csr"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		block, _ := pem.Decode(req.CSR)
		if block == nil || block.Type != "CERTIFICATE REQUEST" {
			http.Error(w, "invalid CSR", http.StatusBadRequest)
			return
		}
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil || csr.CheckSignature() != nil {
			http.Error(w, "invalid CSR", http.StatusBadRequest)
			return
		}
		if csr.Subject.CommonName != cn {
			http.Error(w, "csr CN does not match the presented certificate", http.StatusForbidden)
			return
		}
		if forceStatus != 0 {
			http.Error(w, "renew unavailable", forceStatus)
			return
		}
		newCertPEM, _, err := caInst.SignAgentCSR(req.CSR, cn)
		if err != nil {
			http.Error(w, "csr signing failed", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"cert_pem": newCertPEM})
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCert},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, serverCert
}

// newRotationTestAgent builds an Agent wired to the given master URL with
// cert/key files under dir. The pre-shared master fingerprint pins the test
// server's TLS cert so the first-use TOFU gap stays closed in tests too.
func newRotationTestAgent(t *testing.T, masterURL, serverUUID, dir, certPath, keyPath, masterFP string) *Agent {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	cfg := Config{
		MasterURL:         masterURL,
		ServerUUID:        serverUUID,
		DataDir:           dir,
		CertPath:          certPath,
		KeyPath:           keyPath,
		MasterPubKey:      pub,
		MasterFingerprint: masterFP,
		HeartbeatPeriod:   time.Minute,
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	a, err := New(cfg, log)
	if err != nil {
		t.Fatalf("agent.New: %v", err)
	}
	t.Cleanup(func() { _ = a.Close() })
	return a
}

// TestBuildRenewalRequest builds a renewal request and verifies the CSR's CN
// and signature, and that the returned key PEM parses.
func TestBuildRenewalRequest(t *testing.T) {
	const uuid = "uuid-build-renewal-1"
	csrPEM, keyPEM, err := buildRenewalRequest(uuid)
	if err != nil {
		t.Fatalf("buildRenewalRequest: %v", err)
	}
	block, _ := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		t.Fatalf("bad CSR PEM block: %v", block)
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatalf("parse CSR: %v", err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Fatalf("CSR signature invalid: %v", err)
	}
	if csr.Subject.CommonName != uuid {
		t.Errorf("CSR CN = %q, want %q", csr.Subject.CommonName, uuid)
	}
	if len(csr.DNSNames) != 1 || csr.DNSNames[0] != uuid {
		t.Errorf("CSR DNS SAN = %v, want [%s]", csr.DNSNames, uuid)
	}
	// The key PEM must parse and MATCH the CSR's public key (same fresh pair).
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		t.Fatal("bad key PEM")
	}
	keyAny, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		t.Fatalf("parse renewed key: %v", err)
	}
	priv, ok := keyAny.(ed25519.PrivateKey)
	if !ok {
		t.Fatalf("renewed key is %T, want ed25519.PrivateKey", keyAny)
	}
	if !priv.Public().(ed25519.PublicKey).Equal(csr.PublicKey) {
		t.Error("renewed private key does not match the CSR public key")
	}
	// Two calls must produce DIFFERENT keypairs (fresh key per renewal).
	csrPEM2, keyPEM2, err := buildRenewalRequest(uuid)
	if err != nil {
		t.Fatalf("buildRenewalRequest (2nd): %v", err)
	}
	if bytes.Equal(keyPEM, keyPEM2) || bytes.Equal(csrPEM, csrPEM2) {
		t.Error("two renewals must not reuse the same keypair")
	}
}

// TestCertRotation_RenewsExpiringCert is the end-to-end rotation: a client
// cert expiring in 1 day is renewed via the local master, the files are
// atomically replaced, and the new cert has the same CN and a 90-day TTL.
func TestCertRotation_RenewsExpiringCert(t *testing.T) {
	caInst, err := ca.New()
	if err != nil {
		t.Fatalf("ca.New: %v", err)
	}
	srv, serverCert := startRenewTestServer(t, caInst, 0)
	const uuid = "uuid-rotation-server-1"

	dir := t.TempDir()
	certPath := filepath.Join(dir, "agent.crt")
	keyPath := filepath.Join(dir, "agent.key")

	// Old pair: expires in 1 day (inside the 7-day RenewBeforeExpiry window).
	_, oldPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate old key: %v", err)
	}
	oldCertPEM := signTestClientCert(t, caInst, oldPriv.Public(), uuid, 24*time.Hour)
	oldKeyPEM := marshalTestKey(t, oldPriv)
	if err := os.WriteFile(certPath, oldCertPEM, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, oldKeyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	oldCert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("load old pair: %v", err)
	}

	a := newRotationTestAgent(t, srv.URL, uuid, dir, certPath, keyPath, testCertFingerprint(serverCert))
	newCert := a.maybeRenewCert(context.Background(), oldCert)

	// New cert parses, keeps the same CN, and has ~90 days of validity.
	if len(newCert.Certificate) == 0 {
		t.Fatal("no certificate in the renewed pair")
	}
	newLeaf, err := x509.ParseCertificate(newCert.Certificate[0])
	if err != nil {
		t.Fatalf("parse renewed cert: %v", err)
	}
	if newLeaf.Subject.CommonName != uuid {
		t.Errorf("renewed cert CN = %q, want %q", newLeaf.Subject.CommonName, uuid)
	}
	ttl := time.Until(newLeaf.NotAfter)
	if ttl < 89*24*time.Hour || ttl > 91*24*time.Hour {
		t.Errorf("renewed cert TTL = %v, want ~90 days", ttl)
	}

	// Files were atomically replaced: old bytes gone, new pair parses.
	newCertBytes, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(newCertBytes, oldCertPEM) {
		t.Error("cert file still holds the old (expiring) cert")
	}
	if !bytes.Equal(newCertBytes, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: newLeaf.Raw})) {
		t.Error("cert file does not hold the renewed cert DER")
	}
	reloaded, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("reloaded pair does not parse: %v", err)
	}
	reloadedLeaf, _ := x509.ParseCertificate(reloaded.Certificate[0])
	if reloadedLeaf.SerialNumber.Cmp(newLeaf.SerialNumber) != 0 {
		t.Error("on-disk cert differs from the returned renewal")
	}
	// No leftover temp files from the atomic replace.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".gopilot-rotate-") {
			t.Errorf("leftover temp file: %s", e.Name())
		}
	}
}

// TestCertRotation_SkipsFreshCert verifies a cert with plenty of validity
// left is NOT renewed (no unnecessary key rotation).
func TestCertRotation_SkipsFreshCert(t *testing.T) {
	caInst, err := ca.New()
	if err != nil {
		t.Fatalf("ca.New: %v", err)
	}
	srv, serverCert := startRenewTestServer(t, caInst, 0)
	const uuid = "uuid-rotation-fresh"
	dir := t.TempDir()
	certPath := filepath.Join(dir, "agent.crt")
	keyPath := filepath.Join(dir, "agent.key")

	// Fresh pair via the real CA path (90 days out — well beyond the window).
	csrPEM, keyPEM, err := buildRenewalRequest(uuid)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, _, err := caInst.SignAgentCSR(csrPEM, uuid)
	if err != nil {
		t.Fatalf("sign fresh cert: %v", err)
	}
	if err := os.WriteFile(certPath, certPEM, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}

	a := newRotationTestAgent(t, srv.URL, uuid, dir, certPath, keyPath, testCertFingerprint(serverCert))
	returned := a.maybeRenewCert(context.Background(), cert)
	// Same cert: untouched.
	if len(returned.Certificate) == 0 || !bytes.Equal(returned.Certificate[0], cert.Certificate[0]) {
		t.Error("a fresh cert must be returned unchanged (no renewal)")
	}
	got, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, certPEM) {
		t.Error("cert file was rewritten although the cert was fresh")
	}
}

// TestCertRotation_FailureContinuesWithOldCert verifies a failed renewal
// (master returns 500) is non-fatal: the old pair is kept on disk and
// returned, so the agent keeps connecting (it may still be valid for days).
func TestCertRotation_FailureContinuesWithOldCert(t *testing.T) {
	caInst, err := ca.New()
	if err != nil {
		t.Fatalf("ca.New: %v", err)
	}
	// Server that rejects every renewal with 503.
	srv, serverCert := startRenewTestServer(t, caInst, http.StatusServiceUnavailable)
	const uuid = "uuid-rotation-fail"
	dir := t.TempDir()
	certPath := filepath.Join(dir, "agent.crt")
	keyPath := filepath.Join(dir, "agent.key")

	_, oldPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	oldCertPEM := signTestClientCert(t, caInst, oldPriv.Public(), uuid, 24*time.Hour)
	if err := os.WriteFile(certPath, oldCertPEM, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, marshalTestKey(t, oldPriv), 0600); err != nil {
		t.Fatal(err)
	}
	oldCert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}

	a := newRotationTestAgent(t, srv.URL, uuid, dir, certPath, keyPath, testCertFingerprint(serverCert))
	returned := a.maybeRenewCert(context.Background(), oldCert)
	if !bytes.Equal(returned.Certificate[0], oldCert.Certificate[0]) {
		t.Error("on failed renewal the OLD cert must be kept")
	}
	got, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, oldCertPEM) {
		t.Error("cert file must be untouched when renewal fails")
	}
}

// TestTOFU_PresharedFingerprintMismatch verifies the fail-closed behavior
// when GOPILOT_MASTER_FINGERPRINT (pre-shared pin) and the TOFU fingerprint
// file DISAGREE: makeTOFUTLSConfig must refuse to build a config and name
// both values.
func TestTOFU_PresharedFingerprintMismatch(t *testing.T) {
	dir := t.TempDir()
	a := newRotationTestAgent(t, "https://master.example:8444", "uuid-tofu-1", dir,
		filepath.Join(dir, "agent.crt"), filepath.Join(dir, "agent.key"), "")
	fpFile := "1111111111111111111111111111111111111111111111111111111111111111"
	fpEnv := "2222222222222222222222222222222222222222222222222222222222222222"
	if err := a.saveMasterFingerprint(fpFile); err != nil {
		t.Fatal(err)
	}
	a.cfg.MasterFingerprint = fpEnv
	_, cfgErr := a.makeTOFUTLSConfig(tls.Certificate{})
	if cfgErr == nil {
		t.Fatal("disagreeing pre-shared pin and TOFU file must fail closed")
	}
	if !strings.Contains(cfgErr.Error(), "GOPILOT_MASTER_FINGERPRINT") || !strings.Contains(cfgErr.Error(), fpFile) {
		t.Errorf("error must name both fingerprints, got: %v", cfgErr)
	}
}

// TestTOFU_PresharedFingerprintWins verifies that the pre-shared pin (env)
// is authoritative even with no fingerprint file on disk: the very first
// connection is already pinned (first-use gap closed), a full renewal
// succeeds against it, and nothing is written to the TOFU file.
func TestTOFU_PresharedFingerprintWins(t *testing.T) {
	caInst, err := ca.New()
	if err != nil {
		t.Fatalf("ca.New: %v", err)
	}
	srv, serverCert := startRenewTestServer(t, caInst, 0)
	const uuid = "uuid-tofu-2"
	dir := t.TempDir()
	certPath := filepath.Join(dir, "agent.crt")
	keyPath := filepath.Join(dir, "agent.key")

	// Old pair expiring tomorrow, pinned via the pre-shared fingerprint only.
	_, oldPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, signTestClientCert(t, caInst, oldPriv.Public(), uuid, 24*time.Hour), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, marshalTestKey(t, oldPriv), 0600); err != nil {
		t.Fatal(err)
	}
	oldCert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}

	a := newRotationTestAgent(t, srv.URL, uuid, dir, certPath, keyPath, testCertFingerprint(serverCert))
	if _, err := os.Stat(a.masterFingerprintPath()); !os.IsNotExist(err) {
		t.Fatalf("expected no fingerprint file, got err=%v", err)
	}

	newCert := a.maybeRenewCert(context.Background(), oldCert)
	newLeaf, err := x509.ParseCertificate(newCert.Certificate[0])
	if err != nil {
		t.Fatalf("parse renewed cert: %v", err)
	}
	if newLeaf.Subject.CommonName != uuid {
		t.Errorf("renewed cert CN = %q, want %q", newLeaf.Subject.CommonName, uuid)
	}
	// The pre-shared pin must NOT be persisted to the TOFU file (env is
	// authoritative; the file stays absent).
	if _, err := os.Stat(a.masterFingerprintPath()); !os.IsNotExist(err) {
		t.Error("pre-shared pin must not be persisted to the TOFU fingerprint file")
	}
}

// TestTOFU_WrongPresharedFingerprintRejected verifies a server presenting a
// DIFFERENT cert than the pre-shared pin is rejected (no silent repinning).
func TestTOFU_WrongPresharedFingerprintRejected(t *testing.T) {
	caInst, err := ca.New()
	if err != nil {
		t.Fatalf("ca.New: %v", err)
	}
	srv, _ := startRenewTestServer(t, caInst, 0)
	const uuid = "uuid-tofu-3"
	dir := t.TempDir()
	certPath := filepath.Join(dir, "agent.crt")
	keyPath := filepath.Join(dir, "agent.key")
	// Give the agent a real (valid) client pair so the ONLY failure is the pin.
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, signTestClientCert(t, caInst, priv.Public(), uuid, 24*time.Hour), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, marshalTestKey(t, priv), 0600); err != nil {
		t.Fatal(err)
	}
	clientCert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	wrongPin := "3333333333333333333333333333333333333333333333333333333333333333"
	a := newRotationTestAgent(t, srv.URL, uuid, dir, certPath, keyPath, wrongPin)
	cfg, err := a.makeTOFUTLSConfig(clientCert)
	if err != nil {
		t.Fatalf("makeTOFUTLSConfig: %v", err)
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}, Timeout: 10 * time.Second}
	resp, err := client.Post(srv.URL+"/agent/renew", "application/json", strings.NewReader(`{"csr":""}`))
	if err == nil {
		resp.Body.Close()
		t.Fatal("connection with a non-matching pre-shared pin must fail")
	}
	if !strings.Contains(err.Error(), "fingerprint mismatch") {
		t.Errorf("error should name the fingerprint mismatch, got: %v", err)
	}
	if _, statErr := os.Stat(a.masterFingerprintPath()); !os.IsNotExist(statErr) {
		t.Error("a rejected fingerprint must not be pinned to the TOFU file")
	}
}
