package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	envToken     = "GOPILOT_TOKEN"
	envMasterURL = "GOPILOT_MASTER_URL"

	sessionCookie = "gopilot_session"
	refreshCookie = "gopilot_refresh"
)

// --- saved state (~/.gopilot) ---

// cliConfig is the CLI's saved configuration. It holds no secrets.
type cliConfig struct {
	MasterURL     string `json:"master_url"`
	CurrentServer string `json:"current_server"`
	// CertSHA256 pins the Master's own certificate authority, confirmed by
	// the user at login. Empty when the certificate is publicly trusted.
	CertSHA256 string `json:"cert_sha256,omitempty"`
}

func statePath(name string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("find home directory: %w", err)
	}
	return filepath.Join(home, ".gopilot", name), nil
}

func loadConfig() cliConfig {
	var c cliConfig
	if b := readState("config.json"); b != "" {
		if err := json.Unmarshal([]byte(b), &c); err != nil {
			fmt.Fprintln(os.Stderr, "warning: ignoring unreadable config.json:", err)
			return cliConfig{}
		}
	}
	return c
}

func saveConfig(c cliConfig) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return writeState("config.json", string(b))
}

func readState(name string) string {
	path, err := statePath(name)
	if err != nil {
		return ""
	}
	b, err := os.ReadFile(path) // #nosec G304 -- fixed names under ~/.gopilot
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func writeState(name, content string) error {
	path, err := statePath(name)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(content+"\n"), 0o600)
}

// clearSession deletes the saved tokens.
func clearSession() error {
	for _, name := range []string{"token", "refresh_token"} {
		path, err := statePath(name)
		if err != nil {
			return err
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// savedToken reads the session token. Older versions stored the Master URL on
// the first line, so the token is always the last one.
func savedToken() string {
	lines := strings.Split(readState("token"), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

// --- API client ---

type client struct {
	base    string
	token   string
	refresh string // empty when the token comes from GOPILOT_TOKEN
	pin     string // SHA-256 of the pinned CA certificate, or empty
	http    *http.Client
}

// apiError is an error reported by the Master.
type apiError struct {
	Status      int
	Code        string `json:"code"`
	Message     string `json:"message"`
	Fingerprint string `json:"fingerprint"`
}

func (e *apiError) Error() string {
	msg := e.Message
	if msg == "" {
		msg = e.Code
	}
	if msg == "" {
		return fmt.Sprintf("the Master answered with HTTP %d", e.Status)
	}
	return fmt.Sprintf("%s (HTTP %d)", msg, e.Status)
}

// newClient picks the Master URL (flag, then environment, then saved login)
// and the credentials that belong to it.
func newClient(flagURL string) (*client, error) {
	cfg := loadConfig()
	base := flagURL
	if base == "" {
		base = os.Getenv(envMasterURL)
	}
	if base == "" {
		base = cfg.MasterURL
	}
	if base == "" {
		return nil, errors.New("no Master URL: use --master, GOPILOT_MASTER_URL or `gopilot login`")
	}
	base = strings.TrimRight(base, "/")
	u, err := url.Parse(base)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, fmt.Errorf("invalid Master URL %q (example: https://master.example.com:8443)", base)
	}
	c := &client{base: base, token: os.Getenv(envToken)}
	// The saved session and certificate belong to one Master only. Never
	// send them to a different one.
	if base == cfg.MasterURL {
		c.pin = cfg.CertSHA256
		if c.token == "" {
			c.token, c.refresh = savedToken(), readState("refresh_token")
		}
	}
	c.setHTTP()
	return c, nil
}

// setHTTP builds the HTTP client, trusting only the pinned certificate when
// there is one.
func (c *client) setHTTP() {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13}
	if c.pin != "" {
		tlsCfg.InsecureSkipVerify = true // #nosec G402 -- replaced by the pinned CA check below
		tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
			return verifyPinned(cs.PeerCertificates, c.pin)
		}
	}
	// Builds, installs and backups can take minutes.
	c.http = &http.Client{
		Timeout: 65 * time.Minute,
		Transport: &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			TLSClientConfig:     tlsCfg,
			TLSHandshakeTimeout: 15 * time.Second,
		},
	}
}

// verifyPinned checks that the Master's certificate was issued by the pinned
// CA. Pinning the CA, not the certificate, keeps working after a renewal. The
// host name is not checked: this private CA only ever signs for one Master.
func verifyPinned(chain []*x509.Certificate, pin string) error {
	roots := x509.NewCertPool()
	for _, cert := range chain {
		if fingerprint(cert) == pin {
			roots.AddCert(cert)
			_, err := chain[0].Verify(x509.VerifyOptions{Roots: roots})
			return err
		}
	}
	return fmt.Errorf("the Master's identity changed (now %s); if you expected this, run `gopilot logout` and log in again", fingerprint(chain[len(chain)-1]))
}

func fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// trustCertificate checks the Master's certificate. A self-signed one, which
// is the default, is shown to the user and pinned once confirmed.
func (c *client) trustCertificate(confirm func(string) (bool, error)) error {
	resp, err := c.http.Get(c.base + "/healthz")
	if err == nil {
		return resp.Body.Close()
	}
	var certErr *tls.CertificateVerificationError
	if c.pin != "" || !errors.As(err, &certErr) {
		return err
	}
	u, perr := url.Parse(c.base)
	if perr != nil {
		return perr
	}
	host := u.Host
	if u.Port() == "" {
		host += ":443"
	}
	conn, derr := tls.Dial("tcp", host, &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}) // #nosec G402 -- only reads the certificate so the user can verify it
	if derr != nil {
		return derr
	}
	chain := conn.ConnectionState().PeerCertificates
	got := fingerprint(chain[len(chain)-1]) // the CA is sent last
	if cerr := conn.Close(); cerr != nil {
		return cerr
	}
	ok, perr := confirm("The Master uses its own certificate authority.\nSHA-256: " + got +
		"\nCompare it with `curl -k https://localhost:8443/api/master/fingerprint` run on the Master itself.\n")
	if perr != nil {
		return perr
	}
	if !ok {
		return errors.New("certificate not confirmed")
	}
	c.pin = got
	c.setHTTP()
	return nil
}

// send performs one request and returns the body of a successful reply.
func (c *client) send(method, path string, body any, cookies ...*http.Cookie) ([]byte, *http.Response, error) {
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, nil, err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, reader)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	for _, ck := range cookies {
		req.AddCookie(ck)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode >= 300 {
		envelope := struct {
			Error apiError `json:"error"`
		}{}
		_ = json.Unmarshal(b, &envelope) // a non-JSON error still has its status
		envelope.Error.Status = resp.StatusCode
		return nil, resp, &envelope.Error
	}
	return b, resp, nil
}

// call performs an authenticated request and decodes the reply into out. An
// expired session is renewed once with the refresh token.
func (c *client) call(method, path string, body, out any) error {
	b, resp, err := c.send(method, path, body)
	if resp != nil && resp.StatusCode == http.StatusUnauthorized && c.refresh != "" {
		if c.renew() != nil {
			return errors.New("your session has expired: run `gopilot login`")
		}
		b, _, err = c.send(method, path, body)
	}
	if err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("unexpected reply from the Master: %w", err)
	}
	return nil
}

func (c *client) renew() error {
	_, resp, err := c.send(http.MethodPost, "/api/auth/refresh", nil, &http.Cookie{Name: refreshCookie, Value: c.refresh}) // #nosec G124 -- request cookie
	if err != nil {
		return err
	}
	return c.storeSession(resp)
}

func (c *client) login(username, password string, askCode func() (string, error)) error {
	c.token, c.refresh = "", ""
	b, resp, err := c.send(http.MethodPost, "/api/auth/login", map[string]string{"username": username, "password": password})
	if err != nil {
		return fmt.Errorf("login failed: %w", err)
	}
	if resp.StatusCode == http.StatusAccepted { // 2FA is enabled
		var challenge struct {
			Token string `json:"challenge_token"`
		}
		if err := json.Unmarshal(b, &challenge); err != nil || challenge.Token == "" {
			return errors.New("login failed: malformed 2FA challenge")
		}
		code, err := askCode()
		if err != nil {
			return err
		}
		_, resp, err = c.send(http.MethodPost, "/api/auth/2fa/verify", map[string]string{"challenge_token": challenge.Token, "totp_code": code})
		if err != nil {
			return fmt.Errorf("login failed: %w", err)
		}
	}
	if err := c.storeSession(resp); err != nil {
		return err
	}
	cfg := loadConfig()
	if cfg.MasterURL != c.base {
		cfg.CurrentServer = ""
	}
	cfg.MasterURL, cfg.CertSHA256 = c.base, c.pin
	return saveConfig(cfg)
}

func (c *client) logout() {
	if c.refresh != "" {
		_, _, _ = c.send(http.MethodPost, "/api/auth/logout", nil,
			&http.Cookie{Name: refreshCookie, Value: c.refresh}) // #nosec G124 -- request cookie
	}
}

// storeSession saves the tokens the Master set as cookies.
func (c *client) storeSession(resp *http.Response) error {
	var session, refresh string
	for _, ck := range resp.Cookies() {
		switch ck.Name {
		case sessionCookie:
			session = ck.Value
		case refreshCookie:
			refresh = ck.Value
		}
	}
	if session == "" {
		return errors.New("the Master did not return a session")
	}
	c.token, c.refresh = session, refresh
	if err := writeState("token", session); err != nil {
		return fmt.Errorf("save session: %w", err)
	}
	if err := writeState("refresh_token", refresh); err != nil {
		return fmt.Errorf("save session: %w", err)
	}
	return nil
}
