package server

// server_test.go: integration tests for the HTTP server.

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mrmhthegreat/gopilot/internal/auth"
	"github.com/mrmhthegreat/gopilot/internal/vault"
	"github.com/mrmhthegreat/gopilot/web"
	_ "modernc.org/sqlite"
)

// testServer creates a Server backed by an in-memory DB and an unsealed vault.
func testServer(t *testing.T) (*Server, *auth.Service, *vault.Vault) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:gp_srv_"+sanitizeDSNName(t.Name())+"?mode=memory&cache=shared")
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	applyMigrationsToDB(t, db)

	priv := newEd25519Key(t)
	jwtSvc := auth.NewJWTService(priv)
	authSvc := auth.New(db, jwtSvc, nil)

	// Unsealed vault for the integration tests.
	v := vault.New()
	if _, err := v.Init("test-passphrase"); err != nil {
		t.Fatalf("vault Init: %v", err)
	}

	srv := New(authSvc, v, jwtSvc, testLogger())
	// Create and set the renderer for page tests.
	renderer, err := web.NewRenderer()
	if err != nil {
		t.Fatalf("renderer: %v", err)
	}
	srv.SetRenderer(renderer)
	return srv, authSvc, v
}

// TestHealthz verifies /healthz returns ok.
func TestHealthz(t *testing.T) {
	srv, _, _ := testServer(t)
	r := srv.Router()

	w := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/healthz", nil)
	r.ServeHTTP(w, req)

	if w.Code != 200 {
		t.Errorf("status = %d, want 200", w.Code)
	}
	var body map[string]any
	json.Unmarshal(w.Body.Bytes(), &body)
	if body["status"] != "ok" {
		t.Errorf("status field = %v, want ok", body["status"])
	}
}

// TestSecurityHeaders verifies CSP, HSTS, X-Frame-Options are set.
func TestSecurityHeaders(t *testing.T) {
	srv, _, _ := testServer(t)
	r := srv.Router()

	w := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/healthz", nil)
	r.ServeHTTP(w, req)

	csp := w.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "connect-src 'self'") {
		t.Errorf("CSP should contain connect-src 'self': %s", csp)
	}
	if strings.Contains(csp, "wss:") {
		t.Errorf("CSP must NOT contain wss: scheme-source: %s", csp)
	}
	if !strings.Contains(csp, "nonce-") {
		t.Errorf("CSP should use nonces: %s", csp)
	}
	if h := w.Header().Get("Strict-Transport-Security"); !strings.Contains(h, "includeSubDomains") {
		t.Errorf("HSTS should contain includeSubDomains: %s", h)
	}
	if strings.Contains(w.Header().Get("Strict-Transport-Security"), "preload") {
		t.Error("HSTS should NOT contain preload by default (R-hsts fix)")
	}
	if w.Header().Get("X-Frame-Options") != "DENY" {
		t.Errorf("X-Frame-Options = %q, want DENY", w.Header().Get("X-Frame-Options"))
	}
}

// TestRegisterFlow verifies the full first-admin registration flow.
func TestRegisterFlow(t *testing.T) {
	srv, authSvc, _ := testServer(t)
	r := srv.Router()

	// Generate a setup token.
	token, err := authSvc.GenerateSetupToken()
	if err != nil {
		t.Fatalf("GenerateSetupToken: %v", err)
	}

	// Register.
	body, _ := json.Marshal(map[string]string{
		"setup_token": token,
		"username":    "admin",
		"password":    "password123",
	})
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/auth/register", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)

	if w.Code != 201 {
		t.Fatalf("register status = %d, want 201; body: %s", w.Code, w.Body.String())
	}

	// Second registration should fail (closed).
	token2, _ := authSvc.GenerateSetupToken()
	body2, _ := json.Marshal(map[string]string{
		"setup_token": token2,
		"username":    "second",
		"password":    "password456",
	})
	w2 := httptest.NewRecorder()
	req2 := httptest.NewRequest("POST", "/api/auth/register", bytes.NewReader(body2))
	req2.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w2, req2)
	if w2.Code != 403 {
		t.Errorf("second register status = %d, want 403 (closed)", w2.Code)
	}
}

// TestLoginFlow verifies login sets cookies and /api/auth/me works.
func TestLoginFlow(t *testing.T) {
	srv, authSvc, _ := testServer(t)
	r := srv.Router()

	// Register first.
	token, _ := authSvc.GenerateSetupToken()
	authSvc.Register("admin", "password123", token)

	// Login.
	body, _ := json.Marshal(map[string]string{
		"username": "admin",
		"password": "password123",
	})
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/auth/login", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)

	if w.Code != 200 {
		t.Fatalf("login status = %d, want 200; body: %s", w.Code, w.Body.String())
	}

	// Extract the session cookie.
	var sessionCookie string
	for _, c := range w.Result().Cookies() {
		if c.Name == "gopilot_session" {
			sessionCookie = c.Value
		}
	}
	if sessionCookie == "" {
		t.Fatal("no gopilot_session cookie set")
	}

	// Also need the CSRF token from the response body.
	var respBody map[string]any
	json.Unmarshal(w.Body.Bytes(), &respBody)
	_ = respBody // csrf not needed for GET /me

	// Call /api/auth/me with the cookie.
	w2 := httptest.NewRecorder()
	req2 := httptest.NewRequest("GET", "/api/auth/me", nil)
	req2.AddCookie(&http.Cookie{Name: "gopilot_session", Value: sessionCookie})
	r.ServeHTTP(w2, req2)

	if w2.Code != 200 {
		t.Errorf("me status = %d, want 200; body: %s", w2.Code, w2.Body.String())
	}
}

// TestVaultSealedGate verifies that when the vault is sealed, most endpoints
// return 503.
func TestVaultSealedGate(t *testing.T) {
	srv, _, v := testServer(t)
	r := srv.Router()

	// Seal the vault.
	v.Seal()

	// /api/auth/me should be 503.
	w := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/api/auth/me", nil)
	r.ServeHTTP(w, req)
	if w.Code != 503 {
		t.Errorf("sealed /api/auth/me status = %d, want 503", w.Code)
	}

	// /healthz should still work.
	w2 := httptest.NewRecorder()
	req2 := httptest.NewRequest("GET", "/healthz", nil)
	r.ServeHTTP(w2, req2)
	if w2.Code != 200 {
		t.Errorf("sealed /healthz status = %d, want 200", w2.Code)
	}
}

// TestRoleEnforcement verifies that a non-admin (developer) cannot access
// /api/admin/*.
func TestRoleEnforcement(t *testing.T) {
	srv, authSvc, _ := testServer(t)
	r := srv.Router()

	// Register admin, then create a developer (directly in DB for the test).
	token, _ := authSvc.GenerateSetupToken()
	res, _ := authSvc.Register("admin", "password123", token)

	// Make a developer user directly.
	hash, _ := auth.HashPassword("devpass123", nil)
	dev, _ := authSvc.CreateUser("dev", hash, auth.RoleDeveloper)
	_ = dev

	// Login as developer.
	body, _ := json.Marshal(map[string]string{"username": "dev", "password": "devpass123"})
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/auth/login", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("dev login status = %d, body: %s", w.Code, w.Body.String())
	}
	var sessionCookie string
	for _, c := range w.Result().Cookies() {
		if c.Name == "gopilot_session" {
			sessionCookie = c.Value
		}
	}

	// Try to access /api/admin/vault/state — should be 403.
	w2 := httptest.NewRecorder()
	req2 := httptest.NewRequest("GET", "/api/admin/vault/state", nil)
	req2.AddCookie(&http.Cookie{Name: "gopilot_session", Value: sessionCookie})
	r.ServeHTTP(w2, req2)
	if w2.Code != 403 {
		t.Errorf("developer accessing admin endpoint: status = %d, want 403", w2.Code)
	}

	// Login as admin and verify it works.
	body2, _ := json.Marshal(map[string]string{"username": "admin", "password": "password123"})
	w3 := httptest.NewRecorder()
	req3 := httptest.NewRequest("POST", "/api/auth/login", bytes.NewReader(body2))
	req3.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w3, req3)
	var adminCookie string
	for _, c := range w3.Result().Cookies() {
		if c.Name == "gopilot_session" {
			adminCookie = c.Value
		}
	}
	w4 := httptest.NewRecorder()
	req4 := httptest.NewRequest("GET", "/api/admin/vault/state", nil)
	req4.AddCookie(&http.Cookie{Name: "gopilot_session", Value: adminCookie})
	r.ServeHTTP(w4, req4)
	if w4.Code != 200 {
		t.Errorf("admin accessing admin endpoint: status = %d, want 200", w4.Code)
	}
	_ = res
}

// TestLoginPage verifies the login page renders with the sealed banner when sealed.
func TestLoginPage(t *testing.T) {
	srv, _, v := testServer(t)
	r := srv.Router()
	v.Seal()

	w := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/", nil)
	r.ServeHTTP(w, req)

	if w.Code != 200 {
		t.Errorf("login page status = %d, want 200", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Vault is sealed") {
		t.Error("sealed login page should show sealed banner")
	}
}

// TestDashboardRequiresAuth verifies /dashboard requires a session.
func TestDashboardRequiresAuth(t *testing.T) {
	srv, _, _ := testServer(t)
	r := srv.Router()

	w := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/dashboard", nil)
	r.ServeHTTP(w, req)
	if w.Code != 401 {
		t.Errorf("dashboard without auth: status = %d, want 401", w.Code)
	}
}

// --- helpers ---

func applyMigrationsToDB(t *testing.T, db *sql.DB) {
	t.Helper()
	// Read and apply the migration. Use a small timeout for SQLite.
	upBytes, err := readMigrationFileForServer("../../../internal/db/migrations/000001_init.up.sql")
	if err != nil {
		// Try alternate path.
		upBytes, err = readMigrationFileForServer("../db/migrations/000001_init.up.sql")
		if err != nil {
			t.Fatalf("read migration: %v", err)
		}
	}
	if _, err := db.Exec(string(upBytes)); err != nil {
		t.Fatalf("apply migration: %v", err)
	}
}

func readMigrationFileForServer(relPath string) ([]byte, error) {
	return readFile(relPath)
}
