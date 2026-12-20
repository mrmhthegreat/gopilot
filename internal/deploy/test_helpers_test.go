package deploy

// test_helpers_test.go: helpers for the deploy tests.

import (
	"archive/zip"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

// createZipWithSlip creates a zip file containing an entry with a path
// traversal (../../evil.txt) to test zip-slip protection.
func createZipWithSlip(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := zip.NewWriter(f)
	defer w.Close()
	// Malicious entry that tries to escape.
	fw, err := w.Create("../../evil.txt")
	if err != nil {
		t.Fatal(err)
	}
	fw.Write([]byte("evil"))
	return path
}

// computeHMAC returns the hex-encoded HMAC-SHA256 of body with secret.
func computeHMAC(t *testing.T, body, secret string) string {
	t.Helper()
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(body))
	return hex.EncodeToString(mac.Sum(nil))
}

// newRequestWithBody creates an http.Request with the given body.
func newRequestWithBody(body string) *http.Request {
	r := httptest.NewRequest("POST", "/webhook", bytes.NewReader([]byte(body)))
	return r
}

// keep io referenced (used in webhook.go via io.ReadAll).
var _ = io.EOF
var _ = http.StatusOK
