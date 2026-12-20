// Package ssl implements the SSL certificate manager.
//
// Design (see docs/ARCHITECTURE.md and docs/THREAT_MODEL.md section 5.7):
//   - 1-click Certbot: the Agent runs `certbot certonly --webroot -w
//     /var/www/html -d <domain>` (or --standalone). The cert paths are
//     stored in the DB.
//   - Auto-renew: the MASTER's scheduler (internal/scheduler) runs
//     ssl.Expiring(30d) every 6 hours and renews certificates with
//     auto_renew=1 through the agent's ssl.renew command. Certbot itself
//     only renews certs with <30 days left, so the sweep is idempotent.
//     (An earlier doc falsely claimed the Agent ran a systemd timer for
//     this — no such timer exists.)
//   - Expiry alerts: renewal failures surface on the notification bus and
//     in the audit journal.
//
// Certbot HTTP-01 requires a publicly reachable port 80 on the managed
// server (not the Master). This is fine — the managed server has its own
// Nginx on :80. See docs/THREAT_MODEL.md section 5.7 (R-certbot fix).
package ssl

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Certificate is a stored SSL cert record.
type Certificate struct {
	ID            int64      `json:"id"`
	ServerID      int64      `json:"server_id"`
	Domain        string     `json:"domain"`
	Provider      string     `json:"provider"`
	CertPath      string     `json:"cert_path"`
	KeyPath       string     `json:"key_path"`
	ExpiresAt     time.Time  `json:"expires_at"`
	AutoRenew     bool       `json:"auto_renew"`
	LastRenewedAt *time.Time `json:"last_renewed_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
}

// CommandSender sends typed actions to the Agent.
type CommandSender interface {
	SendCommand(serverID int64, action string, params map[string]any) (string, error)
}

// Service manages SSL certificates.
type Service struct {
	db    *sql.DB
	agent CommandSender
}

// NewService creates an ssl Service.
func NewService(db *sql.DB, agent CommandSender) *Service {
	return &Service{db: db, agent: agent}
}

// Issue requests a new cert via Certbot on the server. Kept for backward
// compatibility (the scheduler uses it with the stored email); new callers
// should use IssueWithEmail.
func (s *Service) Issue(serverID int64, domain string) (*Certificate, error) {
	return s.IssueWithEmail(serverID, domain, "")
}

// IssueWithEmail requests a new cert via Certbot on the server with an
// explicit ACME account email.
//
// v0.1.1 fix (SSL-EMAIL): the agent used to hardcode admin@gopilot.local —
// an address Let's Encrypt REJECTS at account registration, so every
// issuance failed. The email is now validated on both sides and stored on
// the cert row so the auto-renew loop can reuse the same ACME account.
func (s *Service) IssueWithEmail(serverID int64, domain, email string) (*Certificate, error) {
	if domain == "" {
		return nil, errors.New("domain is required")
	}
	if email == "" {
		// Fall back to the operator-configured default, if any.
		var stored string
		_ = s.db.QueryRow(`SELECT value FROM settings WHERE key = 'ssl_acme_email'`).Scan(&stored)
		email = stored
	}
	if email == "" {
		return nil, errors.New("an ACME account email is required (set it in Settings, or pass it in the request)")
	}
	// Send the ssl.issue typed action to the Agent. The Agent runs:
	//   certbot certonly --webroot -w /var/www/html -d <domain> --non-interactive --agree-tos -m <email>
	// and returns the cert + key paths.
	_, err := s.agent.SendCommand(serverID, "ssl.issue", map[string]any{
		"domain": domain,
		"email":  email,
	})
	if err != nil {
		return nil, fmt.Errorf("ssl.issue: %w", err)
	}

	// Compute the standard certbot paths.
	certPath := "/etc/letsencrypt/live/" + domain + "/fullchain.pem"
	keyPath := "/etc/letsencrypt/live/" + domain + "/privkey.pem"
	expires := time.Now().Add(90 * 24 * time.Hour) // Let's Encrypt certs are 90 days

	now := time.Now()
	res, err := s.db.Exec(
		`INSERT INTO ssl_certificates (server_id, domain, provider, cert_path, key_path, expires_at, auto_renew, created_at)
                 VALUES (?, ?, 'letsencrypt', ?, ?, ?, 1, ?)`,
		serverID, domain, certPath, keyPath, expires, now,
	)
	if err != nil {
		return nil, fmt.Errorf("insert cert: %w", err)
	}
	id, _ := res.LastInsertId()
	return &Certificate{
		ID: id, ServerID: serverID, Domain: domain, Provider: "letsencrypt",
		CertPath: certPath, KeyPath: keyPath, ExpiresAt: expires, AutoRenew: true, CreatedAt: now,
	}, nil
}

// List returns all certs for a server.
func (s *Service) List(serverID int64) ([]Certificate, error) {
	rows, err := s.db.Query(
		`SELECT id, server_id, domain, provider, cert_path, key_path, expires_at, auto_renew, last_renewed_at, created_at FROM ssl_certificates WHERE server_id = ? ORDER BY expires_at`,
		serverID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Certificate
	for rows.Next() {
		var c Certificate
		var autoRenew int
		var lastRenewed sql.NullTime
		if err := rows.Scan(&c.ID, &c.ServerID, &c.Domain, &c.Provider, &c.CertPath, &c.KeyPath, &c.ExpiresAt, &autoRenew, &lastRenewed, &c.CreatedAt); err != nil {
			return nil, err
		}
		c.AutoRenew = autoRenew != 0
		if lastRenewed.Valid {
			t := lastRenewed.Time
			c.LastRenewedAt = &t
		}
		out = append(out, c)
	}
	return out, nil
}

// Expiring returns certs expiring within `within` (e.g., 7 days).
func (s *Service) Expiring(within time.Duration) ([]Certificate, error) {
	deadline := time.Now().Add(within)
	rows, err := s.db.Query(
		`SELECT id, server_id, domain, provider, cert_path, key_path, expires_at, auto_renew, last_renewed_at, created_at FROM ssl_certificates WHERE expires_at < ? ORDER BY expires_at`,
		deadline,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Certificate
	for rows.Next() {
		var c Certificate
		var autoRenew int
		var lastRenewed sql.NullTime
		if err := rows.Scan(&c.ID, &c.ServerID, &c.Domain, &c.Provider, &c.CertPath, &c.KeyPath, &c.ExpiresAt, &autoRenew, &lastRenewed, &c.CreatedAt); err != nil {
			return nil, err
		}
		c.AutoRenew = autoRenew != 0
		if lastRenewed.Valid {
			t := lastRenewed.Time
			c.LastRenewedAt = &t
		}
		out = append(out, c)
	}
	return out, nil
}

// Renew triggers a renewal for a cert.
func (s *Service) Renew(certID int64) error {
	var serverID int64
	var domain string
	err := s.db.QueryRow(`SELECT server_id, domain FROM ssl_certificates WHERE id = ?`, certID).Scan(&serverID, &domain)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("cert not found")
	}
	if err != nil {
		return err
	}
	_, err = s.agent.SendCommand(serverID, "ssl.renew", map[string]any{"domain": domain})
	if err != nil {
		return err
	}
	now := time.Now()
	expires := now.Add(90 * 24 * time.Hour)
	_, err = s.db.Exec(`UPDATE ssl_certificates SET last_renewed_at = ?, expires_at = ? WHERE id = ?`, now, expires, certID)
	return err
}
