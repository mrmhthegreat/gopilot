package server

// webhook_vault_test.go: verifies the H-02 fix end-to-end with a REAL unsealed
// vault + in-memory SQLite:
//
//   - POST .../webhook/setup stores a vault envelope {"ct","n","wk"} in
//     settings (no plaintext substring anywhere), the SHA-256 hash in
//     projects.webhook_secret_hash, and sets webhook_enabled;
//   - getWebhookSecret vault-decrypts the envelope back to the plaintext;
//   - a sealed vault fails setup closed with 503;
//   - a legacy plaintext settings row is transparently migrated to a vault
//     envelope on first read (and fails closed when the vault is sealed);
//   - the public webhook endpoint serves the decrypted secret for HMAC
//     verification and returns a generic 500 when the secret is unavailable.

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mhmhthegreat/gopilot/internal/auth"
	"github.com/mhmhthegreat/gopilot/internal/deploy"
	"github.com/mhmhthegreat/gopilot/internal/vault"
	_ "modernc.org/sqlite"
)

// noopDeployAgent is a deploy.CommandSender stub: deployments triggered by
// webhook tests succeed without a real agent.
type noopDeployAgent struct{}

func (noopDeployAgent) SendCommand(serverID int64, action string, params map[string]any) (string, error) {
	return "ok", nil
}

// webhookVaultTestServer builds a Server backed by its OWN named in-memory
// SQLite DB (unique DSN per call, so the async webhook deploy goroutine of
// one test can never hold another test's shared memory DB open), with all
// needed migrations applied, an unsealed vault, and a deploy service wired
// to a no-op command sender.
func webhookVaultTestServer(t *testing.T) (*Server, *auth.Service, *vault.Vault, *sql.DB) {
	t.Helper()
	dsn := fmt.Sprintf("file:webhookvault_%d?mode=memory&cache=shared", time.Now().UnixNano())
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	applyMigrationsToDB(t, db) // settings, users, agent_enrollments, agent_certificates...
	// 000012 (server_acl) is applied too: the per-server access checks
	// (acl.go) used by the webhook setup handler read this table.
	// 000015 adds the branch/start_command columns and the project_env /
	// deploy_keys tables the v0.1.1 deploy service reads and writes.
	for _, m := range []string{"000002_servers.up.sql", "000004_deploy.up.sql", "000015_deploy_ext.up.sql", "000012_server_acl.up.sql"} {
		b, err := readFile("../../../internal/db/migrations/" + m)
		if err != nil {
			b, err = readFile("../db/migrations/" + m)
			if err != nil {
				t.Fatalf("read %s: %v", m, err)
			}
		}
		if _, err := db.Exec(string(b)); err != nil {
			t.Fatalf("apply %s: %v", m, err)
		}
	}
	if _, err := db.Exec(
		`INSERT INTO servers (uuid, name, ip, ssh_port, ssh_user, status, created_at, updated_at)
                 VALUES ('uuid-webhook-vault', 'webhook-srv', '10.0.0.9', 22, 'root', 'online', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`); err != nil {
		t.Fatalf("insert server: %v", err)
	}
	jwtSvc := auth.NewJWTService(newEd25519Key(t))
	authSvc := auth.New(db, jwtSvc, nil)
	v := vault.New()
	if _, err := v.Init("test-passphrase"); err != nil {
		t.Fatalf("vault Init: %v", err)
	}
	srv := New(authSvc, v, jwtSvc, testLogger())
	srv.SetDeployService(deploy.NewService(db, noopDeployAgent{}))
	return srv, authSvc, v, db
}

// adminSession registers the first admin and logs in, returning the session
// cookie value and the per-session CSRF token (the rate-limit middleware
// surfaces jwt_id early, so any authenticated response's X-CSRF-Token header
// carries the session-derived token).
func adminSession(t *testing.T, r http.Handler, authSvc *auth.Service) (string, string) {
	t.Helper()
	token, err := authSvc.GenerateSetupToken()
	if err != nil {
		t.Fatalf("setup token: %v", err)
	}
	regBody, _ := json.Marshal(map[string]string{"setup_token": token, "username": "admin", "password": "password123"})
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/auth/register", bytes.NewReader(regBody))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("register: status %d body %s", w.Code, w.Body.String())
	}
	loginBody, _ := json.Marshal(map[string]string{"username": "admin", "password": "password123"})
	w2 := httptest.NewRecorder()
	req2 := httptest.NewRequest("POST", "/api/auth/login", bytes.NewReader(loginBody))
	req2.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w2, req2)
	if w2.Code != http.StatusOK {
		t.Fatalf("login: status %d body %s", w2.Code, w2.Body.String())
	}
	var session string
	for _, c := range w2.Result().Cookies() {
		if c.Name == "gopilot_session" {
			session = c.Value
		}
	}
	if session == "" {
		t.Fatal("no session cookie after login")
	}
	w3 := httptest.NewRecorder()
	req3 := httptest.NewRequest("GET", "/api/auth/me", nil)
	req3.AddCookie(&http.Cookie{Name: "gopilot_session", Value: session})
	r.ServeHTTP(w3, req3)
	csrf := w3.Header().Get("X-CSRF-Token")
	if csrf == "" {
		t.Fatal("no X-CSRF-Token header on authenticated response")
	}
	return session, csrf
}

// newTestProject inserts a project row via the deploy service.
func newTestProject(t *testing.T, srv *Server, name string) int64 {
	t.Helper()
	p, err := srv.deploy.Create(deploy.CreateRequest{
		ServerID: 1, Name: name, DeployMode: deploy.ModeDirectGo, Runtime: deploy.RuntimeGo,
		SourceType: deploy.SourceGit, SourceURL: "https://github.com/user/repo.git",
	})
	if err != nil {
		t.Fatalf("create project: %v", err)
	}
	return p.ID
}

func postSetupJSON(t *testing.T, r http.Handler, pid int64, session, csrf, body string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/servers/1/projects/"+strconv.FormatInt(pid, 10)+"/webhook/setup", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: "gopilot_session", Value: session})
	req.Header.Set("X-CSRF-Token", csrf)
	r.ServeHTTP(w, req)
	return w
}

// TestWebhookSetup_VaultEncryptedAtRest verifies the full setup flow:
// the response returns the secret once, the settings row holds a vault
// envelope (ct/n/wk) with no plaintext substring, the projects row holds the
// SHA-256 hash + webhook_enabled, and getWebhookSecret decrypts it back.
func TestWebhookSetup_VaultEncryptedAtRest(t *testing.T) {
	srv, authSvc, v, db := webhookVaultTestServer(t)
	if v.State() != vault.Unsealed {
		t.Fatal("test vault must be unsealed")
	}
	r := srv.Router()
	session, csrf := adminSession(t, r, authSvc)
	pid := newTestProject(t, srv, "hookapp1")

	w := postSetupJSON(t, r, pid, session, csrf, `{"generate": true}`)
	if w.Code != http.StatusOK {
		t.Fatalf("setup: status %d body %s", w.Code, w.Body.String())
	}
	var resp struct {
		Secret string `json:"secret"`
		Note   string `json:"note"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode setup response: %v", err)
	}
	if resp.Note != "shown once" {
		t.Errorf("note = %q, want \"shown once\"", resp.Note)
	}
	// 32 random bytes -> 43 chars base64 RawURLEncoding.
	if len(resp.Secret) != 43 {
		t.Errorf("generated secret length = %d, want 43 (base64 RawURLEncoding of 32 bytes)", len(resp.Secret))
	}

	// Settings row: a vault envelope, no plaintext.
	var stored string
	if err := db.QueryRow(`SELECT value FROM settings WHERE key = ?`, deploy.WebhookSecretSettingsKey(pid)).Scan(&stored); err != nil {
		t.Fatalf("read settings row: %v", err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(stored), &raw); err != nil {
		t.Fatalf("settings value is not JSON: %v (value: %.80s...)", err, stored)
	}
	for _, key := range []string{"ct", "n", "wk"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("envelope missing %q key; value: %.80s...", key, stored)
		}
	}
	if strings.Contains(stored, resp.Secret) {
		t.Error("stored settings value contains the plaintext secret")
	}

	// Projects row: hash + enabled.
	var hash string
	var enabled int
	if err := db.QueryRow(`SELECT webhook_secret_hash, webhook_enabled FROM projects WHERE id = ?`, pid).Scan(&hash, &enabled); err != nil {
		t.Fatalf("read project row: %v", err)
	}
	if enabled != 1 {
		t.Errorf("webhook_enabled = %d, want 1", enabled)
	}
	sum := sha256.Sum256([]byte(resp.Secret))
	if hash != hex.EncodeToString(sum[:]) {
		t.Errorf("webhook_secret_hash = %s, want sha256 hex of the secret", hash)
	}

	// getWebhookSecret decrypts the envelope back to the plaintext.
	got, err := srv.getWebhookSecret(pid)
	if err != nil {
		t.Fatalf("getWebhookSecret: %v", err)
	}
	if got != resp.Secret {
		t.Error("getWebhookSecret does not return the provisioned plaintext")
	}
}

// TestWebhookSetup_CustomSecretAndValidation verifies a caller-supplied
// secret round-trips and that an empty request body is rejected.
func TestWebhookSetup_CustomSecretAndValidation(t *testing.T) {
	srv, authSvc, _, _ := webhookVaultTestServer(t)
	r := srv.Router()
	session, csrf := adminSession(t, r, authSvc)
	pid := newTestProject(t, srv, "hookapp2a")

	w := postSetupJSON(t, r, pid, session, csrf, `{"secret": "my-own-webhook-secret"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("setup: status %d body %s", w.Code, w.Body.String())
	}
	var resp struct {
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if resp.Secret != "my-own-webhook-secret" {
		t.Errorf("echoed secret = %q", resp.Secret)
	}
	got, err := srv.getWebhookSecret(pid)
	if err != nil || got != "my-own-webhook-secret" {
		t.Errorf("getWebhookSecret = (%q, %v)", got, err)
	}

	// Neither generate nor secret -> 400.
	pid2 := newTestProject(t, srv, "hookapp2b")
	w2 := postSetupJSON(t, r, pid2, session, csrf, `{}`)
	if w2.Code != http.StatusBadRequest {
		t.Errorf("empty setup body: status %d, want 400", w2.Code)
	}
}

// TestWebhookSetup_SealedVaultFailsClosed503 verifies setup is refused with
// 503 when the vault is sealed (no plaintext fallback anywhere).
func TestWebhookSetup_SealedVaultFailsClosed503(t *testing.T) {
	srv, authSvc, v, _ := webhookVaultTestServer(t)
	r := srv.Router()
	session, csrf := adminSession(t, r, authSvc) // authenticate while unsealed
	pid := newTestProject(t, srv, "hookapp3")
	v.Seal() // then seal

	w := postSetupJSON(t, r, pid, session, csrf, `{"generate": true}`)
	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("sealed-vault setup: status %d, want 503; body: %s", w.Code, w.Body.String())
	}
	// Nothing was stored.
	got, err := srv.getWebhookSecret(pid)
	if err != nil {
		t.Errorf("getWebhookSecret after refused setup should be (\"\", nil), got (%q, %v)", got, err)
	}
	if got != "" {
		t.Errorf("no secret may be stored when setup is refused, got %q", got)
	}
}

// TestGetWebhookSecret_MigratesLegacyPlaintext verifies a legacy plaintext
// settings row (pre-vault format) is transparently re-encrypted on first
// read while the vault is unsealed, and fails closed when it is sealed.
func TestGetWebhookSecret_MigratesLegacyPlaintext(t *testing.T) {
	srv, _, v, db := webhookVaultTestServer(t)
	pid := newTestProject(t, srv, "hookapp4a")
	const legacy = "legacy-plaintext-secret-42"
	if _, err := db.Exec(`INSERT OR REPLACE INTO settings (key, value, updated_at) VALUES (?, ?, ?)`,
		deploy.WebhookSecretSettingsKey(pid), legacy, time.Now()); err != nil {
		t.Fatalf("seed legacy row: %v", err)
	}

	// Unsealed: first read migrates the row to a vault envelope.
	got, err := srv.getWebhookSecret(pid)
	if err != nil {
		t.Fatalf("getWebhookSecret (legacy, unsealed): %v", err)
	}
	if got != legacy {
		t.Errorf("legacy secret mismatch: got %q want %q", got, legacy)
	}
	var stored string
	if err := db.QueryRow(`SELECT value FROM settings WHERE key = ?`, deploy.WebhookSecretSettingsKey(pid)).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored, legacy) {
		t.Error("legacy plaintext still present after migration")
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(stored), &raw); err != nil {
		t.Fatalf("migrated row is not JSON: %v", err)
	}
	if _, ok := raw["ct"]; !ok {
		t.Error("migrated row is not a vault envelope (missing ct)")
	}

	// Sealed: a remaining legacy row fails closed (never handed out).
	pid2 := newTestProject(t, srv, "hookapp4b")
	const legacy2 = "legacy-plaintext-secret-99"
	if _, err := db.Exec(`INSERT OR REPLACE INTO settings (key, value, updated_at) VALUES (?, ?, ?)`,
		deploy.WebhookSecretSettingsKey(pid2), legacy2, time.Now()); err != nil {
		t.Fatal(err)
	}
	v.Seal()
	if got, err := srv.getWebhookSecret(pid2); err == nil {
		t.Errorf("sealed vault with legacy plaintext must fail closed, got (%q, nil)", got)
	}
	// The migrated envelope row also fails closed when sealed.
	if _, err := srv.getWebhookSecret(pid); err == nil {
		t.Error("sealed vault must refuse to decrypt the envelope")
	}
}

// TestWebhookEndpoint_UsesVaultSecret verifies the public HMAC-verified
// webhook endpoint decrypts the vault envelope to validate signatures, and
// that an unreadable secret yields a generic 500 (no detail leak).
func TestWebhookEndpoint_UsesVaultSecret(t *testing.T) {
	srv, authSvc, _, _ := webhookVaultTestServer(t)
	r := srv.Router()
	session, csrf := adminSession(t, r, authSvc)
	pid := newTestProject(t, srv, "hookapp5")

	w := postSetupJSON(t, r, pid, session, csrf, `{"secret": "vaulted-webhook-secret"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("setup: status %d body %s", w.Code, w.Body.String())
	}

	// Valid HMAC signature -> accepted (deploy queued).
	body := `{"ref":"refs/heads/main"}`
	mac := hmac.New(sha256.New, []byte("vaulted-webhook-secret"))
	mac.Write([]byte(body))
	sig := hex.EncodeToString(mac.Sum(nil))
	w2 := httptest.NewRecorder()
	req2 := httptest.NewRequest("POST", "/api/servers/1/projects/"+strconv.FormatInt(pid, 10)+"/webhook", strings.NewReader(body))
	req2.Header.Set("X-Hub-Signature-256", "sha256="+sig)
	req2.Header.Set("X-GitHub-Event", "push")
	r.ServeHTTP(w2, req2)
	if w2.Code != http.StatusOK {
		t.Fatalf("webhook with vault-backed secret: status %d body %s", w2.Code, w2.Body.String())
	}
	if !strings.Contains(w2.Body.String(), "deploy queued") {
		t.Errorf("unexpected webhook response: %s", w2.Body.String())
	}

	// Corrupt envelope -> generic 500, no internal details leaked.
	if _, err := srv.auth.DB().Exec(`INSERT OR REPLACE INTO settings (key, value, updated_at) VALUES (?, ?, ?)`,
		deploy.WebhookSecretSettingsKey(pid), `{"ct":"garbage","n":"x","wk":"y"}`, time.Now()); err != nil {
		t.Fatal(err)
	}
	w3 := httptest.NewRecorder()
	req3 := httptest.NewRequest("POST", "/api/servers/1/projects/"+strconv.FormatInt(pid, 10)+"/webhook", strings.NewReader(body))
	req3.Header.Set("X-Hub-Signature-256", "sha256="+sig)
	req3.Header.Set("X-GitHub-Event", "push")
	r.ServeHTTP(w3, req3)
	if w3.Code != http.StatusInternalServerError {
		t.Errorf("corrupt secret: status %d, want 500", w3.Code)
	}
	if strings.Contains(w3.Body.String(), "vault") || strings.Contains(w3.Body.String(), "decrypt") {
		t.Errorf("500 response leaks internals: %s", w3.Body.String())
	}
}

// TestWebhookSetup_RoleEnforcement verifies a viewer cannot provision
// webhook secrets (admin/developer only).
func TestWebhookSetup_RoleEnforcement(t *testing.T) {
	srv, authSvc, _, _ := webhookVaultTestServer(t)
	r := srv.Router()
	session, csrf := adminSession(t, r, authSvc)
	pid := newTestProject(t, srv, "hookapp6")
	_ = session
	_ = csrf

	// Create a viewer directly and log in.
	hash, err := auth.HashPassword("viewerpass123", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authSvc.CreateUser("viewer", hash, auth.RoleViewer); err != nil {
		t.Fatalf("create viewer: %v", err)
	}
	loginBody, _ := json.Marshal(map[string]string{"username": "viewer", "password": "viewerpass123"})
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/auth/login", bytes.NewReader(loginBody))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("viewer login: %d %s", w.Code, w.Body.String())
	}
	var viewerSession string
	for _, c := range w.Result().Cookies() {
		if c.Name == "gopilot_session" {
			viewerSession = c.Value
		}
	}
	wv := httptest.NewRecorder()
	reqv := httptest.NewRequest("GET", "/api/auth/me", nil)
	reqv.AddCookie(&http.Cookie{Name: "gopilot_session", Value: viewerSession})
	r.ServeHTTP(wv, reqv)
	viewerCSRF := wv.Header().Get("X-CSRF-Token")

	wv2 := postSetupJSON(t, r, pid, viewerSession, viewerCSRF, `{"generate": true}`)
	if wv2.Code != http.StatusForbidden {
		t.Errorf("viewer webhook setup: status %d, want 403", wv2.Code)
	}
}
