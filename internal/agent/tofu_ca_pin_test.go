package agent

// tofu_ca_pin_test.go: tests for the CA (not leaf) pinning behavior.
//
// The agent used to pin the master's exact LEAF certificate fingerprint, so
// ANY master TLS cert renewal broke every agent until each was re-enrolled.
// The new contract: the master serves leaf+CA; the agent pins the CA and
// verifies the leaf chains to it. Proven here over real TLS handshakes:
//
//   1. A leaf+CA chain is pinned by the CA cert's SHA-256 (not the leaf's).
//   2. Renewing the master leaf (new key, SAME CA) still connects — the
//      scenario that used to break every agent.
//   3. A DIFFERENT CA is rejected even if its leaf is otherwise valid.
//   4. A leaf that does not chain to the presented CA is rejected.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/mrmhthegreat/gopilot/internal/ca"
)

// fingerprintOfDER returns the hex SHA-256 of a DER cert.
func fingerprintOfDER(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// pemFirstDER extracts the DER bytes of the first PEM block.
func pemFirstDER(pemBytes []byte) []byte {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil
	}
	return block.Bytes
}

// chainFromCA signs a FRESH leaf with the given CA and returns the
// leaf+CA chain as a tls.Certificate (the new master wire format).
func chainFromCA(t *testing.T, caInst *ca.CA) tls.Certificate {
	t.Helper()
	leafPEM, leafKey, err := caInst.SignMasterTLS([]string{"localhost"}, []string{"127.0.0.1"})
	if err != nil {
		t.Fatalf("sign master leaf: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{pemFirstDER(leafPEM), pemFirstDER(caInst.CertPEM())},
		PrivateKey:  leafKey,
	}
}

// TestCAPin_LeafRenewalDoesNotBreakAgent proves the headline fix: once an
// agent has pinned a master chain, the master can renew its LEAF cert
// (new key, same CA) and the agent connects right away — no re-enrollment.
func TestCAPin_LeafRenewalDoesNotBreakAgent(t *testing.T) {
	caInst, err := ca.New()
	if err != nil {
		t.Fatalf("ca.New: %v", err)
	}
	chainV1 := chainFromCA(t, caInst)
	caFP := fingerprintOfDER(chainV1.Certificate[1])
	srvV1 := startTOFUWSServer(t, chainV1)
	a := newTOFUAgent(t, "uuid-ca-pin-1", "")

	// First use: pin the chain. The pin must be the CA's fingerprint.
	mustTOFUDial(t, a, srvV1)
	if got := tofuPinnedFingerprint(t, a); got != caFP {
		t.Fatalf("pin = %q, want the CA cert SHA-256 %q (leaf pinning would break on renewals)", got, caFP)
	}

	// Master renews its leaf: NEW key, SAME CA.
	chainV2 := chainFromCA(t, caInst)
	if fingerprintOfDER(chainV2.Certificate[0]) == fingerprintOfDER(chainV1.Certificate[0]) {
		t.Fatal("the renewed leaf must be a different cert")
	}
	srvV2 := startTOFUWSServer(t, chainV2)
	mustTOFUDial(t, a, srvV2)

	// The pin must NOT have been rewritten (still the CA).
	if got := tofuPinnedFingerprint(t, a); got != caFP {
		t.Fatalf("pin after leaf renewal = %q, want unchanged CA pin %q", got, caFP)
	}
}

// TestCAPin_DifferentCARejected proves a master under a DIFFERENT CA (e.g.
// an attacker's or a re-initialized master) is refused even though its
// leaf is perfectly valid under that other CA, and the pin is not rewritten.
func TestCAPin_DifferentCARejected(t *testing.T) {
	caA, err := ca.New()
	if err != nil {
		t.Fatal(err)
	}
	caB, err := ca.New()
	if err != nil {
		t.Fatal(err)
	}
	chainA := chainFromCA(t, caA)
	chainB := chainFromCA(t, caB)
	caFPA := fingerprintOfDER(chainA.Certificate[1])
	srvA := startTOFUWSServer(t, chainA)
	srvB := startTOFUWSServer(t, chainB)
	a := newTOFUAgent(t, "uuid-ca-pin-2", "")

	mustTOFUDial(t, a, srvA)
	ws, err := tofuDial(t, a, srvB)
	if err == nil {
		ws.Close()
		t.Fatal("a master under a different CA must be refused")
	}
	if !strings.Contains(err.Error(), caFPA) {
		t.Errorf("mismatch error must name the pinned CA %s, got: %v", caFPA, err)
	}
	if got := tofuPinnedFingerprint(t, a); got != caFPA {
		t.Fatalf("pin must stay %q after a rejected CA, got %q", caFPA, got)
	}
}

// TestCAPin_LeafNotChainingToPresentedCARejected proves the agent verifies
// the leaf actually CHAINS to the pinned CA: a server presenting some
// other CA's leaf with the pinned CA's cert appended must be rejected by
// the x509 verification, not just by fingerprint equality.
func TestCAPin_LeafNotChainingToPresentedCARejected(t *testing.T) {
	caGood, err := ca.New()
	if err != nil {
		t.Fatal(err)
	}
	caEvil, err := ca.New()
	if err != nil {
		t.Fatal(err)
	}
	chainGood := chainFromCA(t, caGood)
	fpGood := fingerprintOfDER(chainGood.Certificate[1])
	srvGood := startTOFUWSServer(t, chainGood)
	a := newTOFUAgent(t, "uuid-ca-pin-3", "")

	mustTOFUDial(t, a, srvGood)
	if got := tofuPinnedFingerprint(t, a); got != fpGood {
		t.Fatalf("pin = %q, want %q", got, fpGood)
	}

	// Forge a chain: evil leaf (signed by caEvil) + the GOOD CA appended.
	evilLeafPEM, evilKey, err := caEvil.SignMasterTLS([]string{"localhost"}, []string{"127.0.0.1"})
	if err != nil {
		t.Fatalf("evil leaf: %v", err)
	}
	forged := tls.Certificate{
		Certificate: [][]byte{pemFirstDER(evilLeafPEM), pemFirstDER(caGood.CertPEM())},
		PrivateKey:  evilKey,
	}
	srvEvil := startTOFUWSServer(t, forged)
	ws, err := tofuDial(t, a, srvEvil)
	if err == nil {
		ws.Close()
		t.Fatal("a leaf that does not chain to the pinned CA must be refused")
	}
	if got := tofuPinnedFingerprint(t, a); got != fpGood {
		t.Fatalf("pin must stay %q, got %q", fpGood, got)
	}
}

// Compile-time guard that unused-looking imports stay referenced.
var _ = ed25519.PublicKey(nil)
var _ = x509.Certificate{}
