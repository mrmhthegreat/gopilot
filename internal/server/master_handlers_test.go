package server

// master_handlers_test.go: verifies the public master-identity endpoint.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestMasterFingerprintEndpoint(t *testing.T) {
	srv, _, _ := testServer(t)
	srv.SetMasterInfo("aabbccddeeff0011", "c2lnbmluZy1wdWJsaWMta2V5")

	r := srv.Router()
	// No Authorization header: the endpoint must be reachable
	// unauthenticated (operators curl it while setting up agents).
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/master/fingerprint", nil)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (public, no auth)", w.Code)
	}
	var body struct {
		SHA256        string `json:"sha256"`
		SigningPubKey string `json:"signing_pubkey"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode body %q: %v", w.Body.String(), err)
	}
	if body.SHA256 != "aabbccddeeff0011" {
		t.Errorf("sha256 = %q, want the master TLS cert fingerprint", body.SHA256)
	}
	if body.SigningPubKey != "c2lnbmluZy1wdWJsaWMta2V5" {
		t.Errorf("signing_pubkey = %q, want the base64 signing public key", body.SigningPubKey)
	}
}

func TestMasterFingerprintEndpoint_EmptyWithoutInfo(t *testing.T) {
	srv, _, _ := testServer(t)
	r := srv.Router()

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/master/fingerprint", nil)
	r.ServeHTTP(w, req)

	// Still 200 with empty fields — the endpoint never fails closed, it
	// just reports what the master wired in.
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode body %q: %v", w.Body.String(), err)
	}
	if body["sha256"] != "" {
		t.Errorf("sha256 = %v, want empty when SetMasterInfo was never called", body["sha256"])
	}
}
