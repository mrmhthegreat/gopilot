package server

// token_scope_test.go: gp_tok_ API-token scope enforcement (Task 2).
//
// Covered:
//   - creating a token with explicit scopes via POST /api/tokens
//   - a token with ["servers:read"] + read_only=true: GET /api/servers works;
//     any POST fails (read_only / write-scope); GET /api/servers/:id/files
//     fails (missing files:read scope)
//   - token-access rejection on terminal/admin/token surfaces (403
//     api_token_forbidden)
//   - JWT sessions are unaffected by requireScope
//   - default scopes for a token without a scopes list is ["*"]
//   - the scope allowlist rejects unknown scopes (400)

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// createTokenViaAPI creates a token through the API as the admin session and
// returns the plaintext gp_tok_ value.
func createTokenViaAPI(t *testing.T, r http.Handler, session, csrf string, body string) (string, map[string]any) {
	t.Helper()
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/tokens", bytes.NewReader([]byte(body)))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: "gopilot_session", Value: session})
	req.Header.Set("X-CSRF-Token", csrf)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("create token: status %d body %s", w.Code, w.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode create token response: %v", err)
	}
	token, _ := resp["token"].(string)
	if token == "" {
		t.Fatalf("create token response missing plaintext token: %s", w.Body.String())
	}
	return token, resp
}

// tokenRequest sends a request authenticated with the given Bearer token.
func tokenRequest(r http.Handler, method, path, bearer string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, nil)
	req.Header.Set("Authorization", "Bearer "+bearer)
	r.ServeHTTP(w, req)
	return w
}

// errCode extracts error.code from a JSON error body.
func errCode(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		return ""
	}
	errObj, _ := body["error"].(map[string]any)
	if errObj == nil {
		return ""
	}
	code, _ := errObj["code"].(string)
	return code
}

// errNeed extracts error.need from a JSON error body.
func errNeed(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		return ""
	}
	errObj, _ := body["error"].(map[string]any)
	if errObj == nil {
		return ""
	}
	need, _ := errObj["need"].(string)
	return need
}

// TestTokenScopes_ReadOnlyServersRead exercises the exact spec:
// scopes ["servers:read"], read_only=true -> GET /api/servers works; POST
// anything fails; GET /api/servers/:id/files fails (scope).
func TestTokenScopes_ReadOnlyServersRead(t *testing.T) {
	srv, authSvc, _, _ := newFullTestServer(t)
	r := srv.Router()
	token, _ := authSvc.GenerateSetupToken()
	if _, err := authSvc.Register("admin", "password123", token); err != nil {
		t.Fatalf("register: %v", err)
	}
	session, csrf := loginSession(t, r, "admin", "password123")
	bearer, _ := createTokenViaAPI(t, r, session, csrf,
		`{"name":"ci","scopes":["servers:read"],"read_only":true}`)

	// GET /api/servers works.
	w := tokenRequest(r, http.MethodGet, "/api/servers", bearer)
	if w.Code != http.StatusOK {
		t.Errorf("GET /api/servers with servers:read token: status %d, want 200; body %s", w.Code, w.Body.String())
	}

	// POST anything fails: a write needs servers:write (the read_only flag
	// would also block it — the scope check fires first).
	w2 := tokenRequest(r, http.MethodPost, "/api/server-groups", bearer)
	if w2.Code != http.StatusForbidden {
		t.Errorf("POST /api/server-groups with servers:read token: status %d, want 403; body %s", w2.Code, w2.Body.String())
	}
	if code := errCode(t, w2); code != "insufficient_scope" {
		t.Errorf("POST with wrong scope: code = %q, want insufficient_scope", code)
	}
	if need := errNeed(t, w2); need != "servers:write" {
		t.Errorf("POST with wrong scope: need = %q, want servers:write", need)
	}

	// GET /api/servers/:id/files fails: the token lacks files:read.
	w3 := tokenRequest(r, http.MethodGet, "/api/servers/1/files", bearer)
	if w3.Code != http.StatusForbidden {
		t.Errorf("GET /api/servers/1/files with servers:read token: status %d, want 403; body %s", w3.Code, w3.Body.String())
	}
	if code := errCode(t, w3); code != "insufficient_scope" {
		t.Errorf("GET files with wrong scope: code = %q, want insufficient_scope", code)
	}
	if need := errNeed(t, w3); need != "files:read" {
		t.Errorf("GET files with wrong scope: need = %q, want files:read", need)
	}

	// A read_only token also cannot do state changes on the scope it HAS.
	// (servers:read is on the group; the write endpoint requires
	// servers:write which the token lacks, so this hits the scope check. To
	// directly exercise the read_only flag, give the token the write scope
	// but keep read_only.)
	bearerRO, _ := createTokenViaAPI(t, r, session, csrf,
		`{"name":"ci-ro2","scopes":["servers:read","servers:write"],"read_only":true}`)
	w4 := tokenRequest(r, http.MethodPost, "/api/server-groups", bearerRO)
	if w4.Code != http.StatusForbidden {
		t.Errorf("POST with read_only token: status %d, want 403; body %s", w4.Code, w4.Body.String())
	}
	if code := errCode(t, w4); code != "insufficient_scope" {
		t.Errorf("POST with read_only token: code = %q, want insufficient_scope", code)
	}
	if reason := errReason(t, w4); reason != "read_only_token" {
		t.Errorf("POST with read_only token: reason = %q, want read_only_token", reason)
	}

	// JWT user unaffected: the same routes work with the admin session.
	w5 := httptest.NewRecorder()
	req5 := httptest.NewRequest("GET", "/api/servers", nil)
	req5.AddCookie(&http.Cookie{Name: "gopilot_session", Value: session})
	r.ServeHTTP(w5, req5)
	if w5.Code != http.StatusOK {
		t.Errorf("GET /api/servers with JWT session: status %d, want 200", w5.Code)
	}
	w6 := httptest.NewRecorder()
	req6 := httptest.NewRequest("GET", "/api/servers/1/files?path=/var/www", nil)
	req6.AddCookie(&http.Cookie{Name: "gopilot_session", Value: session})
	r.ServeHTTP(w6, req6)
	if w6.Code != http.StatusOK {
		t.Errorf("GET files with JWT session: status %d, want 200; body %s", w6.Code, w6.Body.String())
	}
}

// errReason extracts error.reason from a JSON error body.
func errReason(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		return ""
	}
	errObj, _ := body["error"].(map[string]any)
	if errObj == nil {
		return ""
	}
	reason, _ := errObj["reason"].(string)
	return reason
}

// TestTokenScopes_NotTokenAccessibleSurfaces: terminal, admin, and
// token/user management endpoints reject API tokens outright.
func TestTokenScopes_NotTokenAccessibleSurfaces(t *testing.T) {
	srv, authSvc, _, _ := newFullTestServer(t)
	r := srv.Router()
	token, _ := authSvc.GenerateSetupToken()
	if _, err := authSvc.Register("admin", "password123", token); err != nil {
		t.Fatalf("register: %v", err)
	}
	session, csrf := loginSession(t, r, "admin", "password123")
	// "*" full-access token owned by the ADMIN: even it must be rejected on
	// the session-only surfaces.
	bearer, _ := createTokenViaAPI(t, r, session, csrf, `{"name":"ci-full","scopes":["*"]}`)

	for _, path := range []string{
		"/api/terminal/state",    // terminal
		"/api/admin/vault/state", // admin
		"/api/admin/settings",    // admin settings
		"/api/tokens",            // token management
		"/api/users",             // user management
		"/api/auth/me",           // account surface
		"/settings/tokens",       // settings page
	} {
		w := tokenRequest(r, http.MethodGet, path, bearer)
		if w.Code != http.StatusForbidden {
			t.Errorf("GET %s with full-access token: status %d, want 403; body %s", path, w.Code, w.Body.String())
		}
		if code := errCode(t, w); code != "api_token_forbidden" {
			t.Errorf("GET %s with token: code = %q, want api_token_forbidden", path, code)
		}
	}

	// Rotation endpoint is also session-only.
	w := tokenRequest(r, http.MethodPost, "/api/admin/signing-keys/rotate", bearer)
	if w.Code != http.StatusForbidden {
		t.Errorf("rotate with token: status %d, want 403; body %s", w.Code, w.Body.String())
	}

	// JWT sessions still reach these surfaces.
	w2 := httptest.NewRecorder()
	req2 := httptest.NewRequest("GET", "/api/admin/vault/state", nil)
	req2.AddCookie(&http.Cookie{Name: "gopilot_session", Value: session})
	r.ServeHTTP(w2, req2)
	if w2.Code != http.StatusOK {
		t.Errorf("GET /api/admin/vault/state with JWT: status %d, want 200", w2.Code)
	}
}

// TestTokenScopes_DefaultAndValidation: empty scopes default to ["*"];
// unknown scopes are rejected with 400 invalid_scope.
func TestTokenScopes_DefaultAndValidation(t *testing.T) {
	srv, authSvc, _, _ := newFullTestServer(t)
	r := srv.Router()
	token, _ := authSvc.GenerateSetupToken()
	if _, err := authSvc.Register("admin", "password123", token); err != nil {
		t.Fatalf("register: %v", err)
	}
	session, csrf := loginSession(t, r, "admin", "password123")

	// Default: no scopes -> ["*"], read_only honored.
	bearer, resp := createTokenViaAPI(t, r, session, csrf, `{"name":"legacy-default"}`)
	scopes, _ := resp["scopes"].([]any)
	if len(scopes) != 1 || scopes[0] != "*" {
		t.Errorf("default scopes = %v, want [\"*\"]", resp["scopes"])
	}
	// The default token can write (not read_only, admin owner, "*" scope).
	w := httptest.NewRecorder()
	body, _ := json.Marshal(map[string]string{"name": "grp-default", "color": "#123456"})
	req := httptest.NewRequest("POST", "/api/server-groups", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+bearer)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Errorf("POST /api/server-groups with default-scope token: status %d, want 201; body %s", w.Code, w.Body.String())
	}

	// Unknown scope: 400 invalid_scope.
	w2 := httptest.NewRecorder()
	body2, _ := json.Marshal(map[string]any{"name": "bad", "scopes": []string{"bogus:read"}})
	req2 := httptest.NewRequest("POST", "/api/tokens", bytes.NewReader(body2))
	req2.Header.Set("Content-Type", "application/json")
	req2.AddCookie(&http.Cookie{Name: "gopilot_session", Value: session})
	req2.Header.Set("X-CSRF-Token", csrf)
	r.ServeHTTP(w2, req2)
	if w2.Code != http.StatusBadRequest {
		t.Errorf("create token with bogus scope: status %d, want 400", w2.Code)
	}
	if code := errCode(t, w2); code != "invalid_scope" {
		t.Errorf("create token with bogus scope: code = %q, want invalid_scope", code)
	}

	// An invalid token string is rejected with 401.
	w3 := tokenRequest(r, http.MethodGet, "/api/servers", "gp_tok_deadbeef")
	if w3.Code != http.StatusUnauthorized {
		t.Errorf("GET with invalid token: status %d, want 401", w3.Code)
	}
}
