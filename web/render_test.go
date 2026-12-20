package web

import (
	"strings"
	"testing"
)

// TestRenderPages verifies that each page renders its OWN content block
// (regression test for the F8 renderer bug where multiple {{define "content"}}
// blocks in the shared namespace caused every page to render the last-parsed
// page's content).
func TestRenderPages(t *testing.T) {
	r, err := NewRenderer()
	if err != nil {
		t.Fatalf("NewRenderer: %v", err)
	}
	cases := []struct {
		active string
		page   string
		title  string
		want   string // a substring expected in the rendered output
	}{
		{"dashboard", "dashboard.html", "Dashboard", "Total Servers"},
		{"servers", "servers.html", "Servers", "Add Server"},
		{"sites", "sites.html", "Sites", "Create Site"},
		{"audit", "audit.html", "Audit Log", "Audit Journal"},
		{"files", "files.html", "Files", "Edit File"},
		{"security", "security.html", "Security", "Security Score"},
	}
	for _, c := range cases {
		var sb strings.Builder
		err := r.RenderPageWithLayout(&sb, PageData{
			Title: c.title, Active: c.active, Page: c.page,
			CSRFToken: "csrf-test", Nonce: "nonce-test",
			BuildVersion: "test",
		})
		if err != nil {
			t.Errorf("render %s: %v", c.page, err)
			continue
		}
		out := sb.String()
		if !strings.Contains(out, c.want) {
			t.Errorf("render %s: output did not contain %q", c.page, c.want)
		}
		// Verify BuildVersion appears in cache-busting query string.
		if !strings.Contains(out, "?v=test") {
			t.Errorf("render %s: BuildVersion cache-bust missing", c.page)
		}
	}
}

// TestRenderLogin renders the login page standalone.
func TestRenderLogin(t *testing.T) {
	r, err := NewRenderer()
	if err != nil {
		t.Fatalf("NewRenderer: %v", err)
	}
	var sb strings.Builder
	if err := r.RenderLogin(&sb, PageData{
		Title: "Login", CSRFToken: "csrf-test", Nonce: "nonce-test",
		BuildVersion: "test",
	}); err != nil {
		t.Fatalf("RenderLogin: %v", err)
	}
	out := sb.String()
	if !strings.Contains(out, "Secure Server Control Center") {
		t.Errorf("login page did not contain expected brand subtitle")
	}
	if !strings.Contains(out, "?v=test") {
		t.Errorf("login page missing BuildVersion cache-bust")
	}
}
