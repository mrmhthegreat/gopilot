package server

import (
	"os"
	"strings"
	"testing"
)

// docs/API.md lists every API route, and nothing that does not exist.
func TestAPIDocsMatchRouter(t *testing.T) {
	doc, err := os.ReadFile("../../docs/API.md")
	if err != nil {
		t.Fatal(err)
	}
	documented := map[string]bool{}
	for _, line := range strings.Split(string(doc), "\n") {
		if cells := strings.Split(line, "|"); len(cells) > 2 && strings.Contains(cells[1], " /api/") {
			documented[strings.Trim(strings.TrimSpace(cells[1]), "`")] = true
		}
	}
	srv, _, _, _ := newFullTestServer(t)
	for _, r := range srv.Router().Routes() {
		if !strings.HasPrefix(r.Path, "/api/") {
			continue
		}
		key := r.Method + " " + r.Path
		if !documented[key] {
			t.Errorf("not documented in docs/API.md: %s", key)
		}
		delete(documented, key)
	}
	for key := range documented {
		t.Errorf("docs/API.md documents a route that does not exist: %s", key)
	}
}

func TestSitesWriteNeedsWriteScope(t *testing.T) {
	srv, authSvc, _, _ := newFullTestServer(t)
	r := srv.Router()
	token, _ := authSvc.GenerateSetupToken()
	if _, err := authSvc.Register("admin", "password123", token); err != nil {
		t.Fatal(err)
	}
	session, csrf := loginSession(t, r, "admin", "password123")
	bearer, _ := createTokenViaAPI(t, r, session, csrf, `{"name":"ro","scopes":["sites:read"]}`)
	if w := tokenRequest(r, "GET", "/api/servers/1/sites", bearer); w.Code != 200 {
		t.Errorf("read: HTTP %d", w.Code)
	}
	if w := tokenRequest(r, "POST", "/api/servers/1/sites/1/delete", bearer); errNeed(t, w) != "sites:write" {
		t.Errorf("delete with sites:read: HTTP %d %s", w.Code, w.Body)
	}
}
