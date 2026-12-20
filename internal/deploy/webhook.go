package deploy

// webhook.go: GitHub webhook auto-deploy with HMAC-SHA256 signature
// verification.
//
// Design (see docs/ARCHITECTURE.md and docs/THREAT_MODEL.md R6):
//   - Each project has a per-project webhook secret (stored as a SHA-256
//     hash in the DB; the plaintext is shown once at setup).
//   - The webhook verifies the X-Hub-Signature-256 header (HMAC-SHA256 of
//     the raw body with the secret).
//   - Optional IP allowlisting (R6.a) — future.
//   - The webhook only triggers a deploy of an EXISTING project; it cannot
//     create new projects or change settings (R6.b).
//   - The deploy goes through the same typed-action path as manual deploys
//     (R6.c).
//   - Webhook deploys are marked in the audit as "triggered by webhook from
//     IP X" (R6.d).

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
)

// VerifyWebhookSignature checks the X-Hub-Signature-256 header against the
// body using the given secret. Returns nil if valid.
//
// The signature header is of the form "sha256=<hex>".
func VerifyWebhookSignature(r *http.Request, secret string) error {
	sig := r.Header.Get("X-Hub-Signature-256")
	if sig == "" {
		return errors.New("missing X-Hub-Signature-256 header")
	}
	if len(sig) < 8 || sig[:7] != "sha256=" {
		return errors.New("invalid signature format")
	}
	providedHex := sig[7:]
	provided, err := hex.DecodeString(providedHex)
	if err != nil {
		return errors.New("invalid signature hex")
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		return err
	}
	// Restore the body for downstream handlers.
	r.Body = io.NopCloser(bytesReader(body))

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	expected := mac.Sum(nil)

	if !hmac.Equal(provided, expected) {
		return errors.New("signature mismatch")
	}
	return nil
}

// IsPushEvent returns true if the webhook is a push event.
func IsPushEvent(r *http.Request) bool {
	return r.Header.Get("X-GitHub-Event") == "push"
}

// hmacEqual is a constant-time comparison. (hmac.Equal already is, this is
// a thin wrapper for clarity.)
func hmacEqual(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}

// bytesReader returns a reader for the bytes (avoids importing bytes in the
// signature of this file).
func bytesReader(b []byte) io.Reader {
	return &byteReader{b: b}
}

type byteReader struct {
	b   []byte
	off int
}

func (r *byteReader) Read(p []byte) (int, error) {
	if r.off >= len(r.b) {
		return 0, io.EOF
	}
	n := copy(p, r.b[r.off:])
	r.off += n
	return n, nil
}
