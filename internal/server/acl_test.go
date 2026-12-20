package server

// acl_test.go: AUTH-12 per-user server ACL integration tests, plus the shared
// full-wiring test server used by the ACL / token-scope / signing-rotation
// test files.
//
// Covered:
//   - global-admin bypass (no ACL row required)
//   - user WITHOUT a row is rejected (403 no_server_access)
//   - per-server "developer" can run a developer-level action (POST
//     /api/servers/:id/sites/:siteId/reload) but is locked out of other servers
//   - per-server "viewer" cannot write (reload -> 403)
//   - effective role = max(global, per-server): a global viewer with a
//     per-server developer row CAN write on that server; a global developer
//     with a per-server viewer row is not downgraded
//   - ACL CRUD: PUT upsert, GET list, DELETE removes access; non-admins
//     cannot manage ACLs

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mhmhthegreat/gopilot/internal/auth"
	"github.com/mhmhthegreat/gopilot/internal/backup"
	"github.com/mhmhthegreat/gopilot/internal/cron"
	"github.com/mhmhthegreat/gopilot/internal/database"
	dbmigrations "github.com/mhmhthegreat/gopilot/internal/db"
	"github.com/mhmhthegreat/gopilot/internal/deploy"
	"github.com/mhmhthegreat/gopilot/internal/docker"
	"github.com/mhmhthegreat/gopilot/internal/files"
	"github.com/mhmhthegreat/gopilot/internal/keepalive"
	"github.com/mhmhthegreat/gopilot/internal/monitor"
	"github.com/mhmhthegreat/gopilot/internal/nginx"
	"github.com/mhmhthegreat/gopilot/internal/security"
	"github.com/mhmhthegreat/gopilot/internal/server/hosts"
	"github.com/mhmhthegreat/gopilot/internal/ssl"
	"github.com/mhmhthegreat/gopilot/internal/terminal"
	"github.com/mhmhthegreat/gopilot/internal/vault"
	"github.com/mhmhthegreat/gopilot/web"
	_ "modernc.org/sqlite"
)

// noopCommandSender satisfies every internal/* CommandSender interface
// (identical shape in nginx/ssl/deploy/docker/database/files/backup/cron/
// security/monitor/keepalive).
type noopCommandSender struct{}

func (noopCommandSender) SendCommand(serverID int64, action string, params map[string]any) (string, error) {
	return `"ok"`, nil
}

// applyAllMigrationsForTests runs the FULL embedded migration set (including
// 000012 server_acl and 000013 signing_keys) via internal/db.MigrateUp.
func applyAllMigrationsForTests(t *testing.T, db *sql.DB) {
	t.Helper()
	if err := dbmigrations.MigrateUp(db); err != nil {
		t.Fatalf("MigrateUp: %v", err)
	}
}

// newFullTestServer builds a Server with every service wired (noop command
// sender), all migrations applied, SetDB called, an unsealed vault, and two
// server rows (IDs 1 and 2). Shared by the ACL, token-scope, and
// signing-rotation tests.
func newFullTestServer(t *testing.T) (*Server, *auth.Service, *vault.Vault, *sql.DB) {
	t.Helper()
	dsn := fmt.Sprintf("file:acltok_%d?mode=memory&cache=shared", time.Now().UnixNano())
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	applyAllMigrationsForTests(t, db)
	// Reset the per-IP rate-limit bucket so this test starts with a clean
	// window (all httptest requests come from 192.0.2.1).
	rlState.buckets.Delete("192.0.2.1")

	priv := newEd25519Key(t)
	jwtSvc := auth.NewJWTService(priv)
	authSvc := auth.New(db, jwtSvc, nil)

	v := vault.New()
	if _, err := v.Init("test-passphrase"); err != nil {
		t.Fatalf("vault Init: %v", err)
	}

	srv := New(authSvc, v, jwtSvc, testLogger())
	srv.SetDB(db)
	renderer, err := web.NewRenderer()
	if err != nil {
		t.Fatalf("renderer: %v", err)
	}
	srv.SetRenderer(renderer)

	// Services (noop agent channel).
	noop := noopCommandSender{}
	srv.SetHostsService(hosts.New(db, nil))
	srv.SetSitesServices(nginx.NewService(db, noop), ssl.NewService(db, noop), terminal.NewManager(db))
	srv.SetDeployService(deploy.NewService(db, noop))
	srv.SetInfraServices(
		docker.NewService(db, noop), database.NewService(db, noop), files.NewService(noop),
		backup.NewService(db, noop), cron.NewService(db, noop),
		security.NewService(db, noop), monitor.NewService(db, noop),
	)
	srv.SetKeepaliveService(keepalive.NewService(db, noop))

	// Two servers to prove ACLs are per-server.
	for i, name := range []string{"srv-one", "srv-two"} {
		if _, err := db.Exec(
			`INSERT INTO servers (uuid, name, ip, ssh_port, ssh_user, status, created_at, updated_at)
                         VALUES (?, ?, ?, 22, 'root', 'online', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`,
			fmt.Sprintf("uuid-acl-%d", i), name, fmt.Sprintf("10.0.0.%d", i+1),
		); err != nil {
			t.Fatalf("insert server %d: %v", i, err)
		}
	}
	return srv, authSvc, v, db
}

// loginSession logs in username/password and returns (sessionCookie, csrf).
func loginSession(t *testing.T, r http.Handler, username, password string) (string, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"username": username, "password": password})
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/auth/login", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("login %s: status %d body %s", username, w.Code, w.Body.String())
	}
	var session string
	for _, c := range w.Result().Cookies() {
		if c.Name == "gopilot_session" {
			session = c.Value
		}
	}
	if session == "" {
		t.Fatalf("login %s: no session cookie", username)
	}
	// CSRF token: any authenticated response carries it in X-CSRF-Token.
	w2 := httptest.NewRecorder()
	req2 := httptest.NewRequest("GET", "/api/auth/me", nil)
	req2.AddCookie(&http.Cookie{Name: "gopilot_session", Value: session})
	r.ServeHTTP(w2, req2)
	csrf := w2.Header().Get("X-CSRF-Token")
	if csrf == "" {
		t.Fatalf("login %s: no CSRF token on authenticated response", username)
	}
	return session, csrf
}

// createUserWithPassword creates a user with a known password and returns it.
func createUserWithPassword(t *testing.T, authSvc *auth.Service, username, password, role string) *auth.User {
	t.Helper()
	hash, err := auth.HashPassword(password, nil)
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	u, err := authSvc.CreateUser(username, hash, role)
	if err != nil {
		t.Fatalf("create user %s: %v", username, err)
	}
	return u
}

// grantACL inserts a server_acl row directly (bypassing the API).
func grantACL(t *testing.T, db *sql.DB, userID, serverID int64, role string) {
	t.Helper()
	now := time.Now().Unix()
	if _, err := db.Exec(
		`INSERT INTO server_acl (user_id, server_id, role, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?)
                 ON CONFLICT(user_id, server_id) DO UPDATE SET role = excluded.role, updated_at = excluded.updated_at`,
		userID, serverID, role, now, now,
	); err != nil {
		t.Fatalf("grant acl: %v", err)
	}
}

// TestACL_AdminBypass: a global admin needs no server_acl row.
func TestACL_AdminBypass(t *testing.T) {
	srv, authSvc, _, _ := newFullTestServer(t)
	r := srv.Router()
	token, _ := authSvc.GenerateSetupToken()
	if _, err := authSvc.Register("admin", "password123", token); err != nil {
		t.Fatalf("register: %v", err)
	}
	session, _ := loginSession(t, r, "admin", "password123")

	for _, path := range []string{"/api/servers/1", "/api/servers/1/sites", "/api/servers/2/keepalive", "/servers/1/sites"} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("GET", path, nil)
		req.AddCookie(&http.Cookie{Name: "gopilot_session", Value: session})
		r.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Errorf("admin GET %s: status %d, want 200 (admin bypass); body %s", path, w.Code, w.Body.String())
		}
	}
}

// TestACL_NoRowRejected: a non-admin without an ACL row gets 403
// no_server_access on every per-server route (API + pages).
func TestACL_NoRowRejected(t *testing.T) {
	srv, authSvc, _, _ := newFullTestServer(t)
	r := srv.Router()
	token, _ := authSvc.GenerateSetupToken()
	if _, err := authSvc.Register("admin", "password123", token); err != nil {
		t.Fatalf("register: %v", err)
	}
	dev := createUserWithPassword(t, authSvc, "dev", "devpass123", auth.RoleDeveloper)
	_ = dev
	session, _ := loginSession(t, r, "dev", "devpass123")

	for _, path := range []string{"/api/servers/1", "/api/servers/1/sites", "/api/servers/1/monitor", "/servers/1/sites"} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("GET", path, nil)
		req.AddCookie(&http.Cookie{Name: "gopilot_session", Value: session})
		r.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Errorf("dev without ACL row GET %s: status %d, want 403; body %s", path, w.Code, w.Body.String())
		}
		var body map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		errObj, _ := body["error"].(map[string]any)
		if errObj == nil || errObj["code"] != "no_server_access" {
			t.Errorf("dev without ACL row GET %s: error code = %v, want no_server_access", path, body["error"])
		}
	}
}

// TestACL_DeveloperCanReloadButNotOnOtherServers: a global-viewer with a
// per-server "developer" row can run developer-level actions on THAT server
// only; a server without a row stays forbidden.
func TestACL_DeveloperCanReloadButNotOnOtherServers(t *testing.T) {
	srv, authSvc, _, db := newFullTestServer(t)
	r := srv.Router()
	token, _ := authSvc.GenerateSetupToken()
	if _, err := authSvc.Register("admin", "password123", token); err != nil {
		t.Fatalf("register: %v", err)
	}
	// Global viewer granted per-server developer on server 1.
	alice := createUserWithPassword(t, authSvc, "alice", "alicepass123", auth.RoleViewer)
	grantACL(t, db, alice.ID, 1, auth.RoleDeveloper)

	session, csrf := loginSession(t, r, "alice", "alicepass123")

	// Developer-level write on server 1: allowed by the effective role.
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/servers/1/sites/1/reload", nil)
	req.AddCookie(&http.Cookie{Name: "gopilot_session", Value: session})
	req.Header.Set("X-CSRF-Token", csrf)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("per-server developer reload: status %d, want 200; body %s", w.Code, w.Body.String())
	}

	// Server 2 has no row for alice: still forbidden.
	w2 := httptest.NewRecorder()
	req2 := httptest.NewRequest("GET", "/api/servers/2", nil)
	req2.AddCookie(&http.Cookie{Name: "gopilot_session", Value: session})
	r.ServeHTTP(w2, req2)
	if w2.Code != http.StatusForbidden {
		t.Errorf("per-server developer on other server: status %d, want 403", w2.Code)
	}

	// An admin-only write on server 1 (site delete) is still above the
	// per-server developer role.
	w3 := httptest.NewRecorder()
	req3 := httptest.NewRequest("POST", "/api/servers/1/sites/1/stop", nil)
	req3.AddCookie(&http.Cookie{Name: "gopilot_session", Value: session})
	req3.Header.Set("X-CSRF-Token", csrf)
	r.ServeHTTP(w3, req3)
	if w3.Code != http.StatusForbidden {
		t.Errorf("per-server developer admin-only write: status %d, want 403", w3.Code)
	}
}

// TestACL_ViewerCannotWrite: a per-server viewer passes viewer-level reads
// but not developer-level writes.
func TestACL_ViewerCannotWrite(t *testing.T) {
	srv, authSvc, _, db := newFullTestServer(t)
	r := srv.Router()
	token, _ := authSvc.GenerateSetupToken()
	if _, err := authSvc.Register("admin", "password123", token); err != nil {
		t.Fatalf("register: %v", err)
	}
	bob := createUserWithPassword(t, authSvc, "bob", "bobpass123", auth.RoleViewer)
	grantACL(t, db, bob.ID, 1, auth.RoleViewer)

	session, csrf := loginSession(t, r, "bob", "bobpass123")

	// Viewer-level read: OK.
	w := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/api/servers/1/sites", nil)
	req.AddCookie(&http.Cookie{Name: "gopilot_session", Value: session})
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("per-server viewer read: status %d, want 200; body %s", w.Code, w.Body.String())
	}

	// Developer-level write: forbidden.
	w2 := httptest.NewRecorder()
	req2 := httptest.NewRequest("POST", "/api/servers/1/sites/1/reload", nil)
	req2.AddCookie(&http.Cookie{Name: "gopilot_session", Value: session})
	req2.Header.Set("X-CSRF-Token", csrf)
	r.ServeHTTP(w2, req2)
	if w2.Code != http.StatusForbidden {
		t.Errorf("per-server viewer write: status %d, want 403", w2.Code)
	}
}

// TestACL_GlobalDeveloperNotDowngradedByViewerRow: the effective role is
// whichever grants more, so a global developer keeps developer rights even
// with a per-server viewer row.
func TestACL_GlobalDeveloperNotDowngradedByViewerRow(t *testing.T) {
	srv, authSvc, _, db := newFullTestServer(t)
	r := srv.Router()
	token, _ := authSvc.GenerateSetupToken()
	if _, err := authSvc.Register("admin", "password123", token); err != nil {
		t.Fatalf("register: %v", err)
	}
	carol := createUserWithPassword(t, authSvc, "carol", "carolpass123", auth.RoleDeveloper)
	grantACL(t, db, carol.ID, 1, auth.RoleViewer)

	session, csrf := loginSession(t, r, "carol", "carolpass123")

	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/servers/1/sites/1/reload", nil)
	req.AddCookie(&http.Cookie{Name: "gopilot_session", Value: session})
	req.Header.Set("X-CSRF-Token", csrf)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("global developer with viewer row: status %d, want 200 (effective = developer)", w.Code)
	}
}

// TestACL_ManagementCRUD: PUT upserts, GET lists, DELETE removes access; a
// non-admin cannot manage ACLs; removal actually revokes access.
func TestACL_ManagementCRUD(t *testing.T) {
	srv, authSvc, _, db := newFullTestServer(t)
	r := srv.Router()
	token, _ := authSvc.GenerateSetupToken()
	if _, err := authSvc.Register("admin", "password123", token); err != nil {
		t.Fatalf("register: %v", err)
	}
	dave := createUserWithPassword(t, authSvc, "dave", "davepass123", auth.RoleDeveloper)

	adminSess, adminCSRF := loginSession(t, r, "admin", "password123")
	devSess, devCSRF := loginSession(t, r, "dave", "davepass123")

	// Non-admin PUT: 403.
	body, _ := json.Marshal(map[string]any{"user_id": dave.ID, "role": "developer"})
	w := httptest.NewRecorder()
	req := httptest.NewRequest("PUT", "/api/servers/1/acl", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: "gopilot_session", Value: devSess})
	req.Header.Set("X-CSRF-Token", devCSRF)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Errorf("non-admin PUT acl: status %d, want 403", w.Code)
	}

	// Admin PUT upsert: 200.
	w2 := httptest.NewRecorder()
	req2 := httptest.NewRequest("PUT", "/api/servers/1/acl", bytes.NewReader(body))
	req2.Header.Set("Content-Type", "application/json")
	req2.AddCookie(&http.Cookie{Name: "gopilot_session", Value: adminSess})
	req2.Header.Set("X-CSRF-Token", adminCSRF)
	r.ServeHTTP(w2, req2)
	if w2.Code != http.StatusOK {
		t.Fatalf("admin PUT acl: status %d body %s", w2.Code, w2.Body.String())
	}

	// List shows the row with the username.
	w3 := httptest.NewRecorder()
	req3 := httptest.NewRequest("GET", "/api/servers/1/acl", nil)
	req3.AddCookie(&http.Cookie{Name: "gopilot_session", Value: adminSess})
	r.ServeHTTP(w3, req3)
	if w3.Code != http.StatusOK {
		t.Fatalf("admin GET acl: status %d", w3.Code)
	}
	var rows []map[string]any
	_ = json.Unmarshal(w3.Body.Bytes(), &rows)
	found := false
	for _, row := range rows {
		if row["user_id"] == float64(dave.ID) && row["role"] == "developer" && row["username"] == "dave" {
			found = true
		}
	}
	if !found {
		t.Errorf("acl list missing dave row: %s", w3.Body.String())
	}

	// Dave now has access to server 1.
	w4 := httptest.NewRecorder()
	req4 := httptest.NewRequest("GET", "/api/servers/1", nil)
	req4.AddCookie(&http.Cookie{Name: "gopilot_session", Value: devSess})
	r.ServeHTTP(w4, req4)
	if w4.Code != http.StatusOK {
		t.Errorf("dave after grant: status %d, want 200", w4.Code)
	}

	// DELETE removes the row and the access.
	w5 := httptest.NewRecorder()
	req5 := httptest.NewRequest("DELETE", fmt.Sprintf("/api/servers/1/acl/%d", dave.ID), nil)
	req5.AddCookie(&http.Cookie{Name: "gopilot_session", Value: adminSess})
	req5.Header.Set("X-CSRF-Token", adminCSRF)
	r.ServeHTTP(w5, req5)
	if w5.Code != http.StatusOK {
		t.Fatalf("admin DELETE acl: status %d body %s", w5.Code, w5.Body.String())
	}
	w6 := httptest.NewRecorder()
	req6 := httptest.NewRequest("GET", "/api/servers/1", nil)
	req6.AddCookie(&http.Cookie{Name: "gopilot_session", Value: devSess})
	r.ServeHTTP(w6, req6)
	if w6.Code != http.StatusForbidden {
		t.Errorf("dave after revoke: status %d, want 403", w6.Code)
	}
	_ = db
}
