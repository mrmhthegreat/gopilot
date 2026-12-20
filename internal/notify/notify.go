// Package notify implements GoPilot's email notification service (G20).
//
// Design:
//   - Notifier is a small interface so tests / dev can swap in a console
//     notifier that just logs the email instead of opening an SMTP socket.
//   - SMTPNotifier wraps net/smtp.SendMail with optional TLS (STARTTLS).
//   - Service reads SMTP config from the `settings` table and routes
//     notifications to the configured notifier; if SMTP is not configured
//     (host empty), the Service falls back to the ConsoleNotifier so the
//     deploy pipeline never blocks on missing mail config.
//   - The Service also persists each notification to the email_queue table
//     (migration 000010) so an async worker can retry failed sends.
package notify

import (
	"bytes"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/smtp"
	neturl "net/url"
	"strings"
	"sync"
	"time"
)

// EmailConfig holds SMTP delivery settings. Password is read from the vault
// in production; the Service stores it under the `smtp_password` settings key
// and the master resolves it before constructing a Notifier.
type EmailConfig struct {
	Host     string
	Port     int
	User     string
	Password string
	From     string // envelope + display From
	TLS      bool   // require STARTTLS
}

// Notifier sends an email. Errors are surfaced to the caller; the caller
// should NOT retry synchronously — write to the email_queue and let the
// async worker drain it.
type Notifier interface {
	SendEmail(to, subject, body string) error
}

// SMTPNotifier sends mail via net/smtp.
type SMTPNotifier struct {
	cfg EmailConfig
	log *slog.Logger
}

// NewSMTPNotifier constructs an SMTPNotifier.
func NewSMTPNotifier(cfg EmailConfig, log *slog.Logger) *SMTPNotifier {
	if log == nil {
		log = slog.Default()
	}
	return &SMTPNotifier{cfg: cfg, log: log}
}

// SendEmail delivers a single message. Plain auth is used when a username is
// configured; otherwise the delivery is anonymous (relay open to the master).
func (n *SMTPNotifier) SendEmail(to, subject, body string) error {
	if n.cfg.Host == "" {
		return fmt.Errorf("notify: smtp host not configured")
	}
	addr := net.JoinHostPort(n.cfg.Host, fmt.Sprintf("%d", n.cfg.Port))
	// Build RFC 5322 message. We use \r\n per spec and a single From/To/Subject.
	header := strings.NewReplacer("\r", " ", "\n", " ") // no header injection
	msg := strings.Join([]string{
		"From: " + header.Replace(n.cfg.From),
		"To: " + header.Replace(to),
		"Subject: " + header.Replace(subject),
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=UTF-8",
		"Date: " + time.Now().Format(time.RFC1123Z),
		"",
		body,
	}, "\r\n")

	var auth smtp.Auth
	if n.cfg.User != "" {
		auth = smtp.PlainAuth("", n.cfg.User, n.cfg.Password, n.cfg.Host)
	}

	// Custom client so we can opt into TLS (STARTTLS) explicitly when configured.
	client, err := smtp.Dial(addr)
	if err != nil {
		return fmt.Errorf("notify: dial %s: %w", addr, err)
	}
	defer client.Close()

	if err := client.Hello("gopilot.local"); err != nil {
		return fmt.Errorf("notify: helo: %w", err)
	}
	if ok, _ := client.Extension("STARTTLS"); ok {
		if err := client.StartTLS(&tls.Config{ServerName: n.cfg.Host, MinVersion: tls.VersionTLS12}); err != nil {
			if n.cfg.TLS {
				return fmt.Errorf("notify: starttls required but failed: %w", err)
			}
			// TLS not required — continue anyway (some internal relays don't do TLS).
			n.log.Debug("notify: starttls unavailable, continuing plaintext", "host", n.cfg.Host)
		}
	}
	if auth != nil {
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("notify: auth: %w", err)
		}
	}
	if err := client.Mail(n.cfg.From); err != nil {
		return fmt.Errorf("notify: mail from: %w", err)
	}
	if err := client.Rcpt(to); err != nil {
		return fmt.Errorf("notify: rcpt to: %w", err)
	}
	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("notify: data: %w", err)
	}
	if _, err := w.Write([]byte(msg)); err != nil {
		return fmt.Errorf("notify: write body: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("notify: close body: %w", err)
	}
	return client.Quit()
}

// ConsoleNotifier is the dev/test fallback: it logs the email instead of
// sending it. This keeps the deploy pipeline moving when SMTP isn't set up.
type ConsoleNotifier struct {
	Log *slog.Logger
}

// SendEmail logs the message to the configured logger (or slog.Default).
func (n *ConsoleNotifier) SendEmail(to, subject, body string) error {
	log := n.Log
	if log == nil {
		log = slog.Default()
	}
	log.Info("notify: (console) email",
		"to", to, "subject", subject, "body_len", len(body),
		"body_preview", truncStr(body, 120))
	return nil
}

func truncStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// Service reads SMTP config from the settings table and routes notifications.
// It also writes each notification to email_queue for async retry.
//
// Settings keys (all prefixed `smtp_`):
//
//	smtp_host, smtp_port, smtp_user, smtp_password, smtp_from, smtp_tls
//
// If smtp_host is empty, the Service falls back to ConsoleNotifier.
type Service struct {
	db  *sql.DB
	log *slog.Logger

	mu     sync.Mutex // guards notify
	notify Notifier
}

// NewService constructs a notify Service. The notifier is resolved from the
// settings table on first call (lazy) so config changes don't require a
// restart.
func NewService(db *sql.DB, log *slog.Logger) *Service {
	if log == nil {
		log = slog.Default()
	}
	return &Service{db: db, log: log, notify: nil}
}

// SetNotifier overrides the auto-resolved notifier (used by tests).
func (s *Service) SetNotifier(n Notifier) {
	s.mu.Lock()
	s.notify = n
	s.mu.Unlock()
}

// notifier returns the active Notifier, building one from settings on first
// use. If SMTP isn't configured, returns a ConsoleNotifier.
func (s *Service) notifier() Notifier {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.notify != nil {
		return s.notify
	}
	cfg := s.loadConfig()
	if cfg.Host == "" {
		s.notify = &ConsoleNotifier{Log: s.log}
		return s.notify
	}
	s.notify = NewSMTPNotifier(cfg, s.log)
	return s.notify
}

// loadConfig reads SMTP settings from the settings table.
func (s *Service) loadConfig() EmailConfig {
	if s.db == nil {
		return EmailConfig{}
	}
	cfg := EmailConfig{Port: 587, TLS: true}
	row := func(key string) string {
		var v string
		_ = s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
		return v
	}
	cfg.Host = row("smtp_host")
	if p := row("smtp_port"); p != "" {
		var pi int
		if _, err := fmt.Sscanf(p, "%d", &pi); err == nil && pi > 0 {
			cfg.Port = pi
		}
	}
	cfg.User = row("smtp_user")
	// The password is stored under smtp_password; production wires the value
	// from the vault. We read the plaintext here for simplicity — the admin
	// settings UI writes the resolved value.
	cfg.Password = row("smtp_password")
	cfg.From = row("smtp_from")
	if cfg.From == "" {
		cfg.From = "gopilot@localhost"
	}
	if t := row("smtp_tls"); t == "0" || t == "false" {
		cfg.TLS = false
	}
	return cfg
}

// NotifyDeployResult sends a deploy success/failure email. The recipient list
// is resolved from the project's `notify_recipients_<project>` setting
// (comma-separated) or the global `notify_default_recipient` setting. Errors
// are logged but not returned so a mail failure can never block a deploy.
func (s *Service) NotifyDeployResult(projectName, release, status, logTail string) {
	if s == nil || s.db == nil {
		return
	}
	recipients := s.recipientsForProject(projectName)
	if len(recipients) == 0 {
		return
	}
	subject := fmt.Sprintf("[GoPilot] Deploy %s: %s @ %s", status, projectName, release)
	body := fmt.Sprintf(
		"Project: %s\nRelease: %s\nStatus: %s\nTime: %s\n\nLog:\n%s\n",
		projectName, release, status,
		time.Now().Format(time.RFC1123Z),
		truncStr(logTail, 4000),
	)
	for _, rcpt := range recipients {
		s.enqueue(rcpt, subject, body)
	}
}

// recipientsForProject reads the comma-separated recipient list. Falls back to
// the global default.
func (s *Service) recipientsForProject(projectName string) []string {
	var raw string
	_ = s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, "notify_recipients_"+projectName).Scan(&raw)
	if raw == "" {
		_ = s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, "notify_default_recipient").Scan(&raw)
	}
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// enqueue writes a row to email_queue and tries a synchronous best-effort
// send. If the synchronous send fails, the row stays pending for the async
// worker.
func (s *Service) enqueue(to, subject, body string) {
	if s.db == nil {
		return
	}
	now := time.Now().Unix()
	res, err := s.db.Exec(
		`INSERT INTO email_queue (recipient, subject, body, status, created_at) VALUES (?, ?, ?, 'pending', ?)`,
		to, subject, body, now,
	)
	if err != nil {
		s.log.Error("notify: enqueue failed", "to", to, "subject", subject, "err", err)
		return
	}
	id, _ := res.LastInsertId()
	// Best-effort synchronous send.
	n := s.notifier()
	if err := n.SendEmail(to, subject, body); err != nil {
		s.log.Warn("notify: send failed (queued for retry)", "to", to, "err", err)
		_, _ = s.db.Exec(`UPDATE email_queue SET status = 'pending', attempts = attempts + 1, last_error = ? WHERE id = ?`, err.Error(), id)
		return
	}
	_, _ = s.db.Exec(`UPDATE email_queue SET status = 'sent', sent_at = ? WHERE id = ?`, time.Now().Unix(), id)
}

// QueuedEmail is a small email summary used by the admin UI.
type QueuedEmail struct {
	ID        int64  `json:"id"`
	Recipient string `json:"recipient"`
	Subject   string `json:"subject"`
	Status    string `json:"status"`
	Attempts  int    `json:"attempts"`
	CreatedAt int64  `json:"created_at"`
	SentAt    *int64 `json:"sent_at,omitempty"`
}

// ListQueue returns the most recent N queued emails for the admin UI.
func (s *Service) ListQueue(limit int) ([]QueuedEmail, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.Query(
		`SELECT id, recipient, subject, status, attempts, created_at, sent_at FROM email_queue ORDER BY id DESC LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []QueuedEmail
	for rows.Next() {
		var q QueuedEmail
		var sent sql.NullInt64
		if err := rows.Scan(&q.ID, &q.Recipient, &q.Subject, &q.Status, &q.Attempts, &q.CreatedAt, &sent); err != nil {
			return nil, err
		}
		if sent.Valid {
			v := sent.Int64
			q.SentAt = &v
		}
		out = append(out, q)
	}
	return out, nil
}

// SaveConfig persists an EmailConfig into the settings table.
func (s *Service) SaveConfig(cfg EmailConfig) error {
	if s.db == nil {
		return fmt.Errorf("notify: no db")
	}
	pairs := map[string]string{
		"smtp_host":     cfg.Host,
		"smtp_port":     fmt.Sprintf("%d", cfg.Port),
		"smtp_user":     cfg.User,
		"smtp_password": cfg.Password,
		"smtp_from":     cfg.From,
	}
	if cfg.TLS {
		pairs["smtp_tls"] = "1"
	} else {
		pairs["smtp_tls"] = "0"
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for k, v := range pairs {
		if _, err := tx.Exec(
			`INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
			 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
			k, v, time.Now(),
		); err != nil {
			return fmt.Errorf("save smtp %s: %w", k, err)
		}
	}
	// Invalidate the cached notifier so the next send picks up the new config.
	if err := tx.Commit(); err != nil {
		return err
	}
	s.Reload()
	return nil
}

// Reload makes the next email read the SMTP settings again.
func (s *Service) Reload() {
	s.mu.Lock()
	s.notify = nil
	s.mu.Unlock()
}

// LoadConfig exposes the current SMTP config (password masked) for the UI.
func (s *Service) LoadConfig() EmailConfig {
	cfg := s.loadConfig()
	if cfg.Password != "" {
		cfg.Password = "********"
	}
	return cfg
}

// MarshalJSON helper for safe logging — never logs the password.
func (c EmailConfig) MarshalJSON() ([]byte, error) {
	type out struct {
		Host string `json:"host"`
		Port int    `json:"port"`
		User string `json:"user"`
		From string `json:"from"`
		TLS  bool   `json:"tls"`
	}
	return json.Marshal(out{Host: c.Host, Port: c.Port, User: c.User, From: c.From, TLS: c.TLS})
}

// --- Slack / Telegram alert channels (v0.1.1) ---

// NotifyAlert pushes an alert to every configured channel: the SMTP/email
// recipients, a Slack incoming-webhook, and a Telegram bot chat. Each
// channel is independent; a failure in one is logged and never blocks the
// others (an alerting outage must not break monitoring).
//
// Settings keys (admin-configurable):
//
//	alert_slack_webhook   https://hooks.slack.com/services/T.../B.../xxx
//	alert_telegram_token  the bot token from @BotFather
//	alert_telegram_chat   the numeric chat id
//	alert_email           optional; falls back to notify_default_recipient
func (s *Service) NotifyAlert(serverName, message string) {
	if s == nil || s.db == nil {
		return
	}
	row := func(key string) string {
		var v string
		_ = s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
		return v
	}
	text := fmt.Sprintf("[%s] %s", serverName, message)
	if hook := row("alert_slack_webhook"); hook != "" {
		if err := postJSON(hook, map[string]string{"text": text}); err != nil {
			s.log.Error("slack alert", "err", err)
		}
	}
	if token, chat := row("alert_telegram_token"), row("alert_telegram_chat"); token != "" && chat != "" {
		url := "https://api.telegram.org/bot" + token + "/sendMessage"
		if err := postJSON(url, map[string]string{"chat_id": chat, "text": text}); err != nil {
			s.log.Error("telegram alert", "err", err)
		}
	}
	// Email (reuse the existing queue machinery).
	var rcpt string
	_ = s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, "alert_email").Scan(&rcpt)
	if rcpt == "" {
		_ = s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, "notify_default_recipient").Scan(&rcpt)
	}
	if rcpt != "" {
		subject := fmt.Sprintf("[GoPilot] Alert: %s", serverName)
		s.enqueue(rcpt, subject, message)
	}
}

var alertClient = &http.Client{Timeout: 15 * time.Second}

// postJSON sends an alert to an admin-configured webhook. Slack and Telegram
// URLs contain a secret, so the URL is removed from returned errors.
func postJSON(target string, body any) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	resp, err := alertClient.Post(target, "application/json", bytes.NewReader(payload)) // #nosec G107 -- admin-configured alert URL from settings
	if err != nil {
		var urlErr *neturl.Error
		if errors.As(err, &urlErr) {
			return urlErr.Err
		}
		return errors.New("request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("the service answered with HTTP %d", resp.StatusCode)
	}
	return nil
}
