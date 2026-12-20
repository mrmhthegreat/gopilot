package web

// render.go: template rendering helpers.
//
// F8 fix: the original renderer parsed every page template into a single
// shared namespace. Because every page defines `{{define "content"}}...`,
// only the LAST-parsed page's "content" block survived — every page in
// the UI rendered the same content. The new renderer parses each page
// into its OWN clone of the layout template, so each "content" definition
// lives in an isolated tree and the correct page is rendered every time.
//
// BuildVersion is auto-filled on every render so handlers don't have to
// set it on each PageData literal (F40 fix).

import (
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"path/filepath"
	"strings"
)

// BuildVersion is the frontend asset version, used for cache-busting query
// strings on /static/* URLs in layout.html. Bump this on every release that
// ships changed CSS/JS so browsers fetch fresh assets instead of serving
// stale cached copies (F40 fix).
const BuildVersion = "0.2.0"

// PageData is passed to every template.
type PageData struct {
	Title        string
	Active       string
	Username     string
	Role         string
	CSRFToken    string
	Nonce        string
	ServerID     string
	Sealed       bool
	FirstRun     bool // no admin exists yet: show the create-admin form
	BuildVersion string
	// Page is the page template filename, e.g. "dashboard.html". The
	// renderer uses it to pick the right cloned layout tree. If empty,
	// the renderer falls back to Active + ".html".
	Page  string
	Extra map[string]any
}

// Renderer holds the parsed templates.
//
// layoutTmpl is the shared base (layout.html + login.html, parsed once).
// pages maps a page filename (e.g. "dashboard.html") to a CLONE of the
// layout with that page's {{define "content"}} block parsed in. Cloning
// per page keeps each "content" definition in its own namespace.
type Renderer struct {
	layoutTmpl *template.Template
	pages      map[string]*template.Template
}

// NewRenderer parses all templates from the embedded FS.
//
// layout.html and login.html are parsed into the shared base tree. Every
// other .html file is parsed into a fresh clone of that base so its
// "content" block lives in an isolated namespace.
func NewRenderer() (*Renderer, error) {
	base := template.New("")

	// First pass: parse layout.html and login.html into the shared base.
	layoutData, err := fs.ReadFile(TemplateFS(), "layout.html")
	if err != nil {
		return nil, fmt.Errorf("layout.html: %w", err)
	}
	if _, err := base.New("layout.html").Parse(string(layoutData)); err != nil {
		return nil, fmt.Errorf("parse layout.html: %w", err)
	}
	if loginData, err := fs.ReadFile(TemplateFS(), "login.html"); err == nil {
		if _, err := base.New("login.html").Parse(string(loginData)); err != nil {
			return nil, fmt.Errorf("parse login.html: %w", err)
		}
	} else {
		return nil, fmt.Errorf("login.html: %w", err)
	}

	r := &Renderer{layoutTmpl: base, pages: map[string]*template.Template{}}

	// Second pass: parse every other .html file into its own clone.
	walkErr := fs.WalkDir(TemplateFS(), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(path) != ".html" {
			return nil
		}
		if path == "layout.html" || path == "login.html" {
			return nil
		}
		data, err := fs.ReadFile(TemplateFS(), path)
		if err != nil {
			return fmt.Errorf("read %s: %w", path, err)
		}
		clone, err := base.Clone()
		if err != nil {
			return fmt.Errorf("clone for %s: %w", path, err)
		}
		if _, err := clone.New(path).Parse(string(data)); err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
		}
		r.pages[path] = clone
		return nil
	})
	if walkErr != nil {
		return nil, walkErr
	}
	return r, nil
}

// RenderPageWithLayout renders a page using the layout template.
// The page is selected via data.Page (preferred) or data.Active + ".html".
// BuildVersion is auto-filled.
func (r *Renderer) RenderPageWithLayout(w io.Writer, data PageData) error {
	if data.BuildVersion == "" {
		data.BuildVersion = BuildVersion
	}
	page := data.Page
	if page == "" {
		page = strings.ToLower(data.Active) + ".html"
	}
	tmpl, ok := r.pages[page]
	if !ok {
		return fmt.Errorf("page template %q not found", page)
	}
	// Clone per render so concurrent renders can't share mutable state.
	clone, err := tmpl.Clone()
	if err != nil {
		return err
	}
	return clone.ExecuteTemplate(w, "layout", data)
}

// RenderLogin renders the login page (standalone, no layout).
func (r *Renderer) RenderLogin(w io.Writer, data PageData) error {
	if data.BuildVersion == "" {
		data.BuildVersion = BuildVersion
	}
	tmpl := r.layoutTmpl.Lookup("login.html")
	if tmpl == nil {
		return fmt.Errorf("login template not found")
	}
	// Clone to avoid sharing state across concurrent renders.
	clone, err := tmpl.Clone()
	if err != nil {
		return err
	}
	return clone.Execute(w, data)
}
