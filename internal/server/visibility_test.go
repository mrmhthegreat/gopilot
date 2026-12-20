package server

import (
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mrmhthegreat/gopilot/internal/audit"
	"github.com/mrmhthegreat/gopilot/internal/auth"
	"github.com/mrmhthegreat/gopilot/internal/deploy"
	"github.com/mrmhthegreat/gopilot/internal/notify"
)

// A non-admin sees only the servers they were given, also through the list
// and backup routes that carry no server id in the URL.
func TestNonAdminSeesOnlyGrantedServers(t *testing.T) {
	srv, authSvc, _, db := newFullTestServer(t)
	r := srv.Router()
	token, _ := authSvc.GenerateSetupToken()
	if _, err := authSvc.Register("admin", "password123", token); err != nil {
		t.Fatal(err)
	}
	dev := createUserWithPassword(t, authSvc, "dev", "devpass123", auth.RoleDeveloper)
	grantACL(t, db, dev.ID, 1, auth.RoleDeveloper)
	for _, sid := range []int{1, 2} {
		if _, err := db.Exec(`INSERT INTO backups (id, server_id, type, target, schedule, retention_count, encryption, target_type, enc_key_vault, created_at) VALUES (?, ?, 'files', '/var/www/x', '', 7, 'none', 'local', '', CURRENT_TIMESTAMP)`, sid, sid); err != nil {
			t.Fatal(err)
		}
	}
	session, csrf := loginSession(t, r, "dev", "devpass123")
	do := func(method, path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, nil)
		req.AddCookie(&http.Cookie{Name: "gopilot_session", Value: session})
		req.Header.Set("X-CSRF-Token", csrf)
		r.ServeHTTP(w, req)
		return w
	}
	for _, path := range []string{"/api/servers", "/api/backups"} {
		var list []map[string]any
		w := do("GET", path)
		if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
			t.Fatalf("%s: %v (%s)", path, err, w.Body)
		}
		if len(list) != 1 {
			t.Errorf("%s returned %d rows, want 1", path, len(list))
		}
	}
	if w := do("GET", "/api/servers/overview"); !strings.Contains(w.Body.String(), `"total_servers":1`) {
		t.Errorf("overview counts hidden servers: %s", w.Body)
	}
	if _, err := srv.deploy.Create(deploy.CreateRequest{ServerID: 2, Name: "other", DeployMode: deploy.ModeDirectGo, Runtime: deploy.RuntimeGo, SourceType: deploy.SourceGit, SourceURL: "https://github.com/user/repo.git"}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"", "/deployments", "/env"} {
		if w := do("GET", "/api/servers/1/projects/1"+path); w.Code != http.StatusNotFound {
			t.Errorf("project of server 2 through server 1 (%q): HTTP %d, want 404", path, w.Code)
		}
	}
	if w := do("POST", "/api/servers/1/projects/1/deploy"); w.Code != http.StatusNotFound {
		t.Errorf("deploying server 2's project through server 1: HTTP %d, want 404", w.Code)
	}
	for _, path := range []string{"/ws/metrics/2", "/ws/deploy/1"} {
		if w := do("GET", path); w.Code != http.StatusForbidden {
			t.Errorf("%s: HTTP %d, want 403", path, w.Code)
		}
	}
	if w := do("GET", "/api/backups/2/files"); w.Code != http.StatusForbidden {
		t.Errorf("files of another server's backup: HTTP %d, want 403", w.Code)
	}
	if w := do("POST", "/api/backups/2/run"); w.Code != http.StatusForbidden {
		t.Errorf("running another server's backup: HTTP %d, want 403", w.Code)
	}
}

// The CLI sends its session as a bearer token. A browser never adds that
// header by itself, so no CSRF token is needed; cookies still need one.
func TestBearerSessionNeedsNoCSRFToken(t *testing.T) {
	srv, authSvc, _, _ := newFullTestServer(t)
	r := srv.Router()
	token, _ := authSvc.GenerateSetupToken()
	if _, err := authSvc.Register("admin", "password123", token); err != nil {
		t.Fatal(err)
	}
	session, _ := loginSession(t, r, "admin", "password123")
	post := func(auth func(*http.Request)) int {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/api/servers/1/delete", strings.NewReader(`{"confirm":"YES"}`))
		req.Header.Set("Content-Type", "application/json")
		auth(req)
		r.ServeHTTP(w, req)
		return w.Code
	}
	cookie := func(q *http.Request) { q.AddCookie(&http.Cookie{Name: "gopilot_session", Value: session}) }
	if code := post(cookie); code != http.StatusForbidden {
		t.Errorf("cookie without CSRF token: HTTP %d, want 403", code)
	}
	if code := post(func(q *http.Request) { cookie(q); q.Header.Set("Authorization", "Bearer "+session) }); code != http.StatusForbidden {
		t.Errorf("cookie plus bearer without CSRF token: HTTP %d, want 403", code)
	}
	if code := post(func(q *http.Request) { q.Header.Set("Authorization", "Bearer "+session) }); code != http.StatusOK {
		t.Errorf("bearer session: HTTP %d, want 200", code)
	}
}

func TestAuditCSVIsValidAndInert(t *testing.T) {
	out := (&Server{}).auditEntriesToCSV([]audit.Entry{{Seq: 1, Who: `=HYPERLINK("http://evil")`, What: `cron job "nightly", done`, Result: "success"}})
	rows, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil {
		t.Fatalf("not valid CSV: %v\n%s", err, out)
	}
	if rows[1][3] != `cron job "nightly", done` || !strings.HasPrefix(rows[1][2], "'=") {
		t.Errorf("row = %q", rows[1])
	}
}

// Saving the settings form, which shows the password as ********, must not
// replace the stored SMTP password with the mask.
func TestSettingsSaveKeepsSMTPPassword(t *testing.T) {
	srv, authSvc, _, db := newFullTestServer(t)
	srv.SetNotifyService(notify.NewService(db, testLogger()))
	r := srv.Router()
	token, _ := authSvc.GenerateSetupToken()
	if _, err := authSvc.Register("admin", "password123", token); err != nil {
		t.Fatal(err)
	}
	session, _ := loginSession(t, r, "admin", "password123")
	for _, pw := range []string{"s3cret", "********"} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("PUT", "/api/admin/settings", strings.NewReader(`{"settings":{"smtp_host":"mail.example.com","smtp_password":"`+pw+`"}}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+session)
		r.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("save: HTTP %d %s", w.Code, w.Body)
		}
	}
	var stored string
	if err := db.QueryRow(`SELECT value FROM settings WHERE key = 'smtp_password'`).Scan(&stored); err != nil || stored != "s3cret" {
		t.Errorf("stored password = %q (err %v), want s3cret", stored, err)
	}
}
