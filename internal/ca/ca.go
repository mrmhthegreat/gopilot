// Package ca implements GoPilot's internal certificate authority.
//
// Design (see docs/ARCHITECTURE.md section 3.3 and 5.4):
//   - The CA uses ECDSA P-256. It used to use Ed25519, which mainstream
//     BROWSERS (Chrome, Edge, Brave, Safari) do not accept for TLS server
//     certificates — the web UI failed to load in Chromium with
//     ERR_SSL_VERSION_OR_CIPHER_MISMATCH (surfaced by the tests/e2e
//     Playwright harness). Agent-side mTLS is Go-only, but the same CA
//     also signs the master's browser-facing cert, so the CA itself must
//     use a browser-accepted signature algorithm.
//   - The CA signs two kinds of certs:
//     1. The Master's own TLS cert (for :8443 and :8444).
//     2. Agent client certs (via CSR — the Agent generates its own
//     keypair and sends a CSR; the CA signs it and returns the cert.
//     The Agent's private key NEVER leaves the server. R-csr fix.)
//   - The CA maintains a CRL (revocation list) checked on every Agent
//     connection.
//
// The CA private key is stored encrypted in the vault (wrapped with the
// master key). It is loaded into memory only when the vault is unsealed.
package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"sync"
	"time"
)

// CA is the internal certificate authority.
type CA struct {
	mu      sync.RWMutex
	priv    *ecdsa.PrivateKey
	pub     ecdsa.PublicKey
	cert    *x509.Certificate // the CA's self-signed cert
	certPEM []byte
	revoked map[string]time.Time // serial -> revoked-at
}

// New generates a fresh CA keypair and self-signed cert (ECDSA P-256 — see
// the package comment for why Ed25519 was replaced).
func New() (*CA, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("ca: generate key: %w", err)
	}
	serial, err := randSerial()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"GoPilot"},
			CommonName:   "GoPilot Internal CA",
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(20, 0, 0), // 20 years
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, fmt.Errorf("ca: self-sign: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("ca: parse: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	return &CA{
		priv:    priv,
		pub:     priv.PublicKey,
		cert:    cert,
		certPEM: certPEM,
		revoked: map[string]time.Time{},
	}, nil
}

// CertPEM returns the CA's self-signed certificate in PEM form.
func (c *CA) CertPEM() []byte {
	return c.certPEM
}

// PrivateKey returns the CA's private key (for storage in the vault).
// The caller is responsible for keeping this secret.
func (c *CA) PrivateKey() *ecdsa.PrivateKey {
	return c.priv
}

// NewFromPEM reconstructs a CA from persisted PEM-encoded material: the CA
// private key (PKCS#8 PEM) and the self-signed CA certificate (PEM). Used by
// the master binary to load the CA from the vault on restart instead of
// regenerating it (CRYPTO-1 / C-01 fix — keys now persist across restarts).
//
// The returned CA has an empty in-memory revocation map; persisted CRL
// entries (if any) are loaded separately by the caller.
func NewFromPEM(privPEM []byte, certPEM []byte) (*CA, error) {
	if len(privPEM) == 0 || len(certPEM) == 0 {
		return nil, errors.New("ca: empty PEM material")
	}
	keyBlock, _ := pem.Decode(privPEM)
	if keyBlock == nil {
		return nil, errors.New("ca: invalid private key PEM")
	}
	privAny, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("ca: parse private key: %w", err)
	}
	priv, ok := privAny.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("ca: private key is not ECDSA P-256 (got %T); the CA switched from Ed25519 to ECDSA for browser compatibility — regenerate the master keys", privAny)
	}
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil {
		return nil, errors.New("ca: invalid cert PEM")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("ca: parse cert: %w", err)
	}
	// Re-encode the cert PEM canonically so CertPEM() matches what New()
	// would have produced.
	canonicalCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certBlock.Bytes})
	return &CA{
		priv:    priv,
		pub:     priv.PublicKey,
		cert:    cert,
		certPEM: canonicalCertPEM,
		revoked: map[string]time.Time{},
	}, nil
}

// SignMasterTLS creates a TLS certificate for the Master's listeners.
// hostNames/IPs go into the SAN (DNS names and IP addresses respectively).
//
// The leaf key is ECDSA P-256: this is the certificate BROWSERS negotiate
// against on :8443, and Chromium rejects Ed25519 server certs (see the
// package comment).
func (c *CA) SignMasterTLS(hostNames []string, ips []string) ([]byte, *ecdsa.PrivateKey, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("ca: master tls key: %w", err)
	}
	serial, err := randSerial()
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"GoPilot"},
			CommonName:   "GoPilot Master",
		},
		NotBefore:   time.Now().Add(-time.Hour),
		NotAfter:    time.Now().AddDate(2, 0, 0),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:    hostNames,
	}
	// R-rot fix: honor the ips param (it used to be silently ignored, which
	// left the cert without IP SANs and broke standard chain+hostname
	// validation for clients dialing the master by address).
	for _, s := range ips {
		if ip := net.ParseIP(s); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &priv.PublicKey, c.priv)
	if err != nil {
		return nil, nil, fmt.Errorf("ca: sign master tls: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return certPEM, priv, nil
}

// SignAgentCSR signs an Agent's CSR. The Agent generates its own keypair and
// sends only the CSR (containing its public key). The CA signs it and
// returns the certificate. The Agent's private key never leaves the server.
//
// serverUUID becomes the cert's CommonName (used by the Master to identify
// which server a connection is from).
func (c *CA) SignAgentCSR(csrPEM []byte, serverUUID string) ([]byte, string, error) {
	block, _ := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, "", errors.New("ca: invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, "", fmt.Errorf("ca: parse CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, "", fmt.Errorf("ca: csr signature: %w", err)
	}

	serial, err := randSerial()
	if err != nil {
		return nil, "", err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"GoPilot"},
			CommonName:   serverUUID,
		},
		NotBefore: time.Now().Add(-time.Hour),
		// 90-day TTL (R-rot fix): short enough to bound the blast
		// radius of a leaked agent key, long enough that the agent's
		// 7-day RenewBeforeExpiry window (see internal/agent/agent.go)
		// can rotate automatically before expiry.
		NotAfter:    time.Now().AddDate(0, 0, 90),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, csr.PublicKey, c.priv)
	if err != nil {
		return nil, "", fmt.Errorf("ca: sign agent: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return certPEM, serial.String(), nil
}

// Revoke adds a serial to the CRL.
func (c *CA) Revoke(serial string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.revoked[serial] = time.Now()
}

// IsRevoked checks whether a serial is on the CRL.
func (c *CA) IsRevoked(serial string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	_, ok := c.revoked[serial]
	return ok
}

// CRLSerials returns all revoked serials (for persistence/inspection).
func (c *CA) CRLSerials() map[string]time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make(map[string]time.Time, len(c.revoked))
	for k, v := range c.revoked {
		out[k] = v
	}
	return out
}

// randSerial returns a random positive big.Int for a certificate serial.
func randSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128) // 128-bit serial
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("ca: serial: %w", err)
	}
	return n, nil
}
