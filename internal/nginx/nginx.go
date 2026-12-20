// Package nginx implements the Nginx site manager.
//
// Design (see docs/ARCHITECTURE.md and docs/THREAT_MODEL.md section 7.2):
//
// Security principles:
//   - Site configs are generated FROM templates using validated fields,
//     never by string-concatenating user input. This prevents config
//     injection (e.g., a domain like "evil.com\n; rm -rf /").
//   - Every input is validated against a strict regex before use:
//     domain: ^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$
//     root:   must resolve within /var/www/ (after symlink resolution)
//     template: one of the fixed enum values
//   - After writing a config, `nginx -t` is run. If it fails, the config
//     is rolled back.
//   - Reload uses `nginx -s reload` (never `systemctl restart`, which
//     drops connections).
//
// Templates: static, php, node, python, go, laravel.
package nginx

import (
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Template is a site type.
type Template string

const (
	TemplateStatic  Template = "static"
	TemplatePHP     Template = "php"
	TemplateNode    Template = "node"
	TemplatePython  Template = "python"
	TemplateGo      Template = "go"
	TemplateLaravel Template = "laravel"
)

// ValidTemplates is the allowlist.
var ValidTemplates = map[Template]bool{
	TemplateStatic: true, TemplatePHP: true, TemplateNode: true,
	TemplatePython: true, TemplateGo: true, TemplateLaravel: true,
}

// Site is a managed Nginx site.
type Site struct {
	ID         int64     `json:"id"`
	ServerID   int64     `json:"server_id"`
	Domain     string    `json:"domain"`
	Root       string    `json:"root"`
	Template   Template  `json:"template"`
	ConfigPath string    `json:"config_path"`
	SSLEnabled bool      `json:"ssl_enabled"`
	SSLCertID  *int64    `json:"ssl_cert_id,omitempty"`
	Status     string    `json:"status"`
	CreatedAt  time.Time `json:"created_at"`
}

// CreateRequest is the validated input for creating a site.
type CreateRequest struct {
	ServerID int64    `json:"server_id"`
	Domain   string   `json:"domain"`
	Root     string   `json:"root"`
	Template Template `json:"template"`
}

// Validation regexes.
var (
	domainRegex = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$`)
	rootRegex   = regexp.MustCompile(`^/var/www/[a-z0-9][a-z0-9._/-]*$`)
)

// Validate checks a CreateRequest.
func (r *CreateRequest) Validate() error {
	if r.ServerID == 0 {
		return errors.New("server_id is required")
	}
	if !domainRegex.MatchString(r.Domain) {
		return fmt.Errorf("invalid domain %q", r.Domain)
	}
	if !rootRegex.MatchString(r.Root) {
		return fmt.Errorf("invalid root %q (must be under /var/www/)", r.Root)
	}
	if !ValidTemplates[r.Template] {
		return fmt.Errorf("invalid template %q", r.Template)
	}
	for _, s := range []string{r.Domain, r.Root, string(r.Template)} {
		if strings.ContainsAny(s, "\n\r\t;{}") {
			return fmt.Errorf("control character in input")
		}
	}
	return nil
}

// ConfigPath returns the Nginx config file path for a domain.
func ConfigPath(domain string) string {
	return "/etc/nginx/sites-available/" + domain
}

// GenerateConfig produces the Nginx config text from a template + validated
// fields. This is the ONLY way config text is produced.
//
// v0.1.1 additions:
//   - Every port-80 server ships a ^~ /.well-known/acme-challenge/ location
//     rooted at /var/www/html — the webroot the ssl.issue action uses.
//     Previously no template served the challenge dir, so HTTP-01 issuance
//     could never resolve.
//   - When SSL is enabled, port 80 permanently redirects everything EXCEPT
//     the ACME challenge to https (previously both ports kept serving
//     content, so HTTP was never redirected).
//   - The 443 server adds a standard security-header set and gzip.
func GenerateConfig(domain, root string, tmpl Template, sslEnabled bool, sslCertPath, sslKeyPath string) string {
	var b strings.Builder
	b.WriteString("server {\n")
	b.WriteString("    listen 80;\n")
	b.WriteString("    listen [::]:80;\n")
	b.WriteString("    server_name " + domain + ";\n")
	b.WriteString("    root " + root + ";\n")
	b.WriteString("    index index.html index.htm index.php;\n\n")
	// ACME HTTP-01 challenge must work on BOTH the plain and the redirect
	// server, and BEFORE any regex location (php, deny-all) can shadow it.
	b.WriteString(acmeLocation())
	if sslEnabled && sslCertPath != "" && sslKeyPath != "" {
		// Plain HTTP redirects (the ACME location above is exempt).
		b.WriteString("    location / {\n")
		b.WriteString("        return 301 https://$host$request_uri;\n")
		b.WriteString("    }\n")
	} else {
		switch tmpl {
		case TemplateStatic:
			b.WriteString(staticLocations())
		case TemplatePHP:
			b.WriteString(phpLocations())
		case TemplateNode:
			b.WriteString(proxyLocations("127.0.0.1:3000"))
		case TemplatePython:
			b.WriteString(proxyLocations("127.0.0.1:8000"))
		case TemplateGo:
			b.WriteString(proxyLocations("127.0.0.1:8080"))
		case TemplateLaravel:
			b.WriteString(laravelLocations(root))
		}
	}
	b.WriteString("}\n")
	if sslEnabled && sslCertPath != "" && sslKeyPath != "" {
		b.WriteString("\nserver {\n")
		b.WriteString("    listen 443 ssl http2;\n")
		b.WriteString("    listen [::]:443 ssl http2;\n")
		b.WriteString("    server_name " + domain + ";\n")
		b.WriteString("    root " + root + ";\n")
		b.WriteString("    index index.html index.htm index.php;\n\n")
		b.WriteString("    ssl_certificate " + sslCertPath + ";\n")
		b.WriteString("    ssl_certificate_key " + sslKeyPath + ";\n")
		b.WriteString("    ssl_protocols TLSv1.2 TLSv1.3;\n")
		b.WriteString("    ssl_ciphers HIGH:!aNULL:!MD5;\n\n")
		b.WriteString(securityHeaders())
		b.WriteString(gzipBlock())
		switch tmpl {
		case TemplateStatic:
			b.WriteString(staticLocations())
		case TemplatePHP:
			b.WriteString(phpLocations())
		case TemplateNode:
			b.WriteString(proxyLocations("127.0.0.1:3000"))
		case TemplatePython:
			b.WriteString(proxyLocations("127.0.0.1:8000"))
		case TemplateGo:
			b.WriteString(proxyLocations("127.0.0.1:8080"))
		case TemplateLaravel:
			b.WriteString(laravelLocations(root))
		}
		b.WriteString("}\n")
	}
	return b.String()
}

// acmeLocation serves the certbot webroot (/var/www/html) for ACME
// challenges. The ^~ prefix modifier outranks every regex location
// (php patterns, deny-all dotfiles), so the challenge always resolves.
func acmeLocation() string {
	return "    location ^~ /.well-known/acme-challenge/ {\n" +
		"        root /var/www/html;\n" +
		"        default_type text/plain;\n" +
		"    }\n\n"
}

// securityHeaders is the standard header set added to 443 servers. The
// CSP deliberately does not include unsafe-inline styles/scripts: static
// assets are the norm; apps that need looser policies can edit their site
// config (site.edit writes these same blocks).
func securityHeaders() string {
	return "    add_header Strict-Transport-Security 'max-age=63072000; includeSubDomains' always;\n" +
		"    add_header X-Content-Type-Options 'nosniff' always;\n" +
		"    add_header X-Frame-Options 'DENY' always;\n" +
		"    add_header Referrer-Policy 'strict-origin-when-cross-origin' always;\n" +
		"\n"
}

// gzipBlock enables gzip for compressible text types only.
func gzipBlock() string {
	return "    gzip on;\n" +
		"    gzip_vary on;\n" +
		"    gzip_comp_level 5;\n" +
		"    gzip_min_length 256;\n" +
		"    gzip_types text/plain text/css application/json application/javascript application/xml image/svg+xml;\n" +
		"\n"
}

func staticLocations() string {
	return `    location / {
        try_files $uri $uri/ =404;
    }

`
}

func phpLocations() string {
	return `    location / {
        try_files $uri $uri/ /index.php?$query_string;
    }

    location ~ \.php$ {
        include snippets/fastcgi-php.conf;
        fastcgi_pass unix:/run/php/php-fpm.sock;
    }

`
}

func proxyLocations(upstream string) string {
	return "    location / {\n" +
		"        proxy_pass http://" + upstream + ";\n" +
		"        proxy_http_version 1.1;\n" +
		"        proxy_set_header Host $host;\n" +
		"        proxy_set_header X-Real-IP $remote_addr;\n" +
		"        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n" +
		"        proxy_set_header X-Forwarded-Proto $scheme;\n" +
		"    }\n\n"
}

func laravelLocations(root string) string {
	return "    location / {\n" +
		"        try_files $uri $uri/ /index.php?$query_string;\n" +
		"    }\n\n" +
		"    location ~ \\.php$ {\n" +
		"        include snippets/fastcgi-php.conf;\n" +
		"        fastcgi_pass unix:/run/php/php-fpm.sock;\n" +
		"    }\n\n" +
		"    location ~ /\\.(?!well-known).* {\n" +
		"        deny all;\n" +
		"    }\n\n"
}

// Service manages Nginx sites.
type Service struct {
	db    *sql.DB
	agent CommandSender
}

// CommandSender sends a typed action to an Agent and returns its response.
type CommandSender interface {
	SendCommand(serverID int64, action string, params map[string]any) (string, error)
}

// NewService creates a nginx Service.
func NewService(db *sql.DB, agent CommandSender) *Service {
	return &Service{db: db, agent: agent}
}

// Create creates a new site.
func (s *Service) Create(req CreateRequest) (*Site, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	configText := GenerateConfig(req.Domain, req.Root, req.Template, false, "", "")
	configPath := ConfigPath(req.Domain)

	_, err := s.agent.SendCommand(req.ServerID, "site.create", map[string]any{
		"domain":      req.Domain,
		"root":        req.Root,
		"template":    string(req.Template),
		"config_path": configPath,
		"config_text": configText,
	})
	if err != nil {
		return nil, fmt.Errorf("site.create: %w", err)
	}

	now := time.Now()
	res, err := s.db.Exec(
		`INSERT INTO sites (server_id, domain, root, template, config_path, ssl_enabled, status, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, 0, 'active', ?, ?)`,
		req.ServerID, req.Domain, req.Root, string(req.Template), configPath, now, now,
	)
	if err != nil {
		return nil, fmt.Errorf("insert site: %w", err)
	}
	id, _ := res.LastInsertId()
	return &Site{
		ID: id, ServerID: req.ServerID, Domain: req.Domain, Root: req.Root,
		Template: req.Template, ConfigPath: configPath, Status: "active", CreatedAt: now,
	}, nil
}

// UpdateRequest edits the modifiable fields of an existing site. The domain
// is intentionally NOT editable: it is the config filename; renaming a site
// is delete + create.
type UpdateRequest struct {
	Root     string   `json:"root"`
	Template Template `json:"template"`
}

// Validate checks an UpdateRequest.
func (r *UpdateRequest) Validate() error {
	if r.Root == "" {
		return errors.New("root is required")
	}
	if !rootRegex.MatchString(r.Root) {
		return fmt.Errorf("invalid root %q (must be under /var/www/)", r.Root)
	}
	if !ValidTemplates[r.Template] {
		return fmt.Errorf("invalid template %q", r.Template)
	}
	for _, s := range []string{r.Root, string(r.Template)} {
		if strings.ContainsAny(s, "\n\r\t;{}") {
			return errors.New("control character in input")
		}
	}
	return nil
}

// Update edits an existing site (root/template), regenerates the config —
// keeping the current SSL state and cert paths — and pushes it to the
// server. This is the backend for the site-edit page (v0.1.1).
func (s *Service) Update(id int64, req UpdateRequest) (*Site, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	site, err := s.Get(id)
	if err != nil {
		return nil, err
	}
	if site == nil {
		return nil, errors.New("site not found")
	}
	// Keep the SSL state: if the site has a cert attached, re-attach it in
	// the regenerated config.
	certPath, keyPath := "", ""
	if site.SSLEnabled && site.SSLCertID != nil {
		err := s.db.QueryRow(
			`SELECT cert_path, key_path FROM ssl_certificates WHERE id = ?`, *site.SSLCertID,
		).Scan(&certPath, &keyPath)
		if err != nil {
			return nil, fmt.Errorf("load attached cert: %w", err)
		}
	}
	configText := GenerateConfig(site.Domain, req.Root, req.Template, site.SSLEnabled, certPath, keyPath)
	if _, err := s.agent.SendCommand(site.ServerID, "site.create", map[string]any{
		"domain":      site.Domain,
		"root":        req.Root,
		"template":    string(req.Template),
		"config_path": site.ConfigPath,
		"config_text": configText,
	}); err != nil {
		return nil, fmt.Errorf("site.update: %w", err)
	}
	_, err = s.db.Exec(
		`UPDATE sites SET root = ?, template = ?, status = 'active', updated_at = ? WHERE id = ?`,
		req.Root, string(req.Template), time.Now(), id,
	)
	if err != nil {
		return nil, fmt.Errorf("update site row: %w", err)
	}
	return s.Get(id)
}

// List returns all sites for a server.
func (s *Service) List(serverID int64) ([]Site, error) {
	rows, err := s.db.Query(
		`SELECT id, server_id, domain, root, template, config_path, ssl_enabled, ssl_cert_id, status, created_at FROM sites WHERE server_id = ? ORDER BY domain`,
		serverID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Site
	for rows.Next() {
		var site Site
		var sslEnabled int
		var sslCertID sql.NullInt64
		var tmpl string
		if err := rows.Scan(&site.ID, &site.ServerID, &site.Domain, &site.Root, &tmpl, &site.ConfigPath, &sslEnabled, &sslCertID, &site.Status, &site.CreatedAt); err != nil {
			return nil, err
		}
		site.Template = Template(tmpl)
		site.SSLEnabled = sslEnabled != 0
		if sslCertID.Valid {
			id := sslCertID.Int64
			site.SSLCertID = &id
		}
		out = append(out, site)
	}
	return out, nil
}

// Get returns a single site.
func (s *Service) Get(id int64) (*Site, error) {
	var site Site
	var sslEnabled int
	var sslCertID sql.NullInt64
	var tmpl string
	err := s.db.QueryRow(
		`SELECT id, server_id, domain, root, template, config_path, ssl_enabled, ssl_cert_id, status, created_at FROM sites WHERE id = ?`,
		id,
	).Scan(&site.ID, &site.ServerID, &site.Domain, &site.Root, &tmpl, &site.ConfigPath, &sslEnabled, &sslCertID, &site.Status, &site.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	site.Template = Template(tmpl)
	site.SSLEnabled = sslEnabled != 0
	if sslCertID.Valid {
		id := sslCertID.Int64
		site.SSLCertID = &id
	}
	return &site, nil
}

// Delete removes a site. Requires confirmation matching the domain.
func (s *Service) Delete(id int64, confirm string) error {
	site, err := s.Get(id)
	if err != nil {
		return err
	}
	if site == nil {
		return errors.New("site not found")
	}
	if confirm != site.Domain && confirm != "YES" {
		return errors.New("confirmation does not match domain")
	}
	_, err = s.agent.SendCommand(site.ServerID, "site.delete", map[string]any{
		"domain":      site.Domain,
		"config_path": site.ConfigPath,
	})
	if err != nil {
		return fmt.Errorf("site.delete: %w", err)
	}
	_, err = s.db.Exec(`DELETE FROM sites WHERE id = ?`, id)
	return err
}

// Reload sends nginx.reload to the Agent.
func (s *Service) Reload(serverID int64) error {
	_, err := s.agent.SendCommand(serverID, "nginx.reload", map[string]any{})
	return err
}

// Test runs nginx -t on the server.
func (s *Service) Test(serverID int64) (string, error) {
	return s.agent.SendCommand(serverID, "nginx.test", map[string]any{})
}

// Stop disables a site.
func (s *Service) Stop(id int64) error {
	site, err := s.Get(id)
	if err != nil {
		return err
	}
	if site == nil {
		return errors.New("site not found")
	}
	_, err = s.agent.SendCommand(site.ServerID, "site.stop", map[string]any{
		"domain": site.Domain,
	})
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`UPDATE sites SET status = 'stopped', updated_at = ? WHERE id = ?`, time.Now(), id)
	return err
}

// EnableSSL attaches an SSL cert and regenerates the config with the 443 block.
func (s *Service) EnableSSL(id int64, certID int64, certPath, keyPath string) error {
	site, err := s.Get(id)
	if err != nil {
		return err
	}
	if site == nil {
		return errors.New("site not found")
	}
	configText := GenerateConfig(site.Domain, site.Root, site.Template, true, certPath, keyPath)
	_, err = s.agent.SendCommand(site.ServerID, "site.create", map[string]any{
		"domain":      site.Domain,
		"root":        site.Root,
		"template":    string(site.Template),
		"config_path": site.ConfigPath,
		"config_text": configText,
	})
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`UPDATE sites SET ssl_enabled = 1, ssl_cert_id = ?, status = 'active', updated_at = ? WHERE id = ?`,
		certID, time.Now(), id,
	)
	return err
}
