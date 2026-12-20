package ca

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"testing"
	"time"
)

// TestNew_CA verifies the CA generates a valid self-signed cert.
func TestNew_CA(t *testing.T) {
	c, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if c.CertPEM() == nil {
		t.Fatal("CertPEM is nil")
	}
	// Parse it back to verify.
	block, _ := pem.Decode(c.CertPEM())
	if block == nil {
		t.Fatal("cannot decode CA cert PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	if !cert.IsCA {
		t.Error("CA cert should have IsCA=true")
	}
}

// TestSignMasterTLS verifies the Master TLS cert is signed by the CA.
func TestSignMasterTLS(t *testing.T) {
	c, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	certPEM, key, err := c.SignMasterTLS([]string{"master.local"}, nil)
	if err != nil {
		t.Fatalf("SignMasterTLS: %v", err)
	}
	if certPEM == nil || key == nil {
		t.Fatal("cert or key is nil")
	}
	// Parse the cert and verify it chains to the CA.
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("cannot decode cert PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	caBlock, _ := pem.Decode(c.CertPEM())
	caCert, _ := x509.ParseCertificate(caBlock.Bytes)
	if err := cert.CheckSignatureFrom(caCert); err != nil {
		t.Errorf("cert not signed by CA: %v", err)
	}
	if len(cert.DNSNames) != 1 || cert.DNSNames[0] != "master.local" {
		t.Errorf("DNSNames = %v, want [master.local]", cert.DNSNames)
	}
}

// TestSignAgentCSR verifies the CSR flow: the Agent generates a keypair,
// creates a CSR, and the CA signs it. The CA never sees the private key.
func TestSignAgentCSR(t *testing.T) {
	c, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// --- Agent side (simulated) ---
	agentPub, agentPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("agent keygen: %v", err)
	}
	csrTmpl := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "server-uuid-123"},
		DNSNames: []string{"server-uuid-123"},
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, csrTmpl, agentPriv)
	if err != nil {
		t.Fatalf("create CSR: %v", err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})

	// --- CA side ---
	certPEM, serial, err := c.SignAgentCSR(csrPEM, "server-uuid-123")
	if err != nil {
		t.Fatalf("SignAgentCSR: %v", err)
	}
	if certPEM == nil || serial == "" {
		t.Fatal("cert or serial is empty")
	}

	// Verify the cert chains to the CA and has the right CN.
	block, _ := pem.Decode(certPEM)
	cert, _ := x509.ParseCertificate(block.Bytes)
	if cert.Subject.CommonName != "server-uuid-123" {
		t.Errorf("CN = %q, want server-uuid-123", cert.Subject.CommonName)
	}
	caBlock, _ := pem.Decode(c.CertPEM())
	caCert, _ := x509.ParseCertificate(caBlock.Bytes)
	if err := cert.CheckSignatureFrom(caCert); err != nil {
		t.Errorf("agent cert not signed by CA: %v", err)
	}

	// Verify the cert's public key matches the Agent's (i.e., the CA didn't
	// inject its own key).
	agentCertPub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		t.Fatal("cert public key is not ed25519")
	}
	if !equalKeys(agentCertPub, agentPub) {
		t.Error("cert public key does not match the Agent's keypair — CSR flow broken")
	}

	// Verify the cert lifetime matches the 90-day TTL (R-rot fix in
	// ca.go): short enough to bound the blast radius of a leaked agent
	// key, long enough for the 7-day auto-renewal window.
	lifetime := cert.NotAfter.Sub(cert.NotBefore)
	if lifetime < 89*24*time.Hour || lifetime > 91*24*time.Hour {
		t.Errorf("agent cert lifetime %v, want ~90 days", lifetime)
	}
}

// TestRevoke verifies the CRL.
func TestRevoke(t *testing.T) {
	c, _ := New()
	serial := "123"
	if c.IsRevoked(serial) {
		t.Error("serial should not be revoked yet")
	}
	c.Revoke(serial)
	if !c.IsRevoked(serial) {
		t.Error("serial should be revoked after Revoke")
	}
	crl := c.CRLSerials()
	if _, ok := crl[serial]; !ok {
		t.Error("serial missing from CRLSerials")
	}
}

// TestSignAgentCSR_RejectsBadCSR verifies that a malformed CSR is rejected.
func TestSignAgentCSR_RejectsBadCSR(t *testing.T) {
	c, _ := New()
	_, _, err := c.SignAgentCSR([]byte("not a pem"), "x")
	if err == nil {
		t.Fatal("expected error for bad CSR")
	}
}

// equalKeys compares two Ed25519 public keys.
func equalKeys(a, b ed25519.PublicKey) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
