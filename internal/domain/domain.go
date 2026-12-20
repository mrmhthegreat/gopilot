// Package domain implements domain validation, DNS checks, and health checks.
//
// Design (see docs/ARCHITECTURE.md):
//   - Domain validation reuses the nginx package's regex.
//   - DNS check: resolves the domain and compares the A record to the
//     server's IP. The UI shows "Point your domain to IP: X.X.X.X".
//   - SSL expiry: reads the cert's NotAfter and warns 7 days before.
//   - Domain health: an HTTP GET to the domain and checks for a 2xx/3xx.
package domain

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"
)

var domainRegex = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$`)

// CheckResult is the outcome of a domain check.
type CheckResult struct {
	Domain      string `json:"domain"`
	DNSIP       string `json:"dns_ip"`
	ExpectedIP  string `json:"expected_ip"`
	DNSOK       bool   `json:"dns_ok"`
	HTTPStatus  int    `json:"http_status"`
	HealthOK    bool   `json:"health_ok"`
	SSLExpiry   string `json:"ssl_expiry,omitempty"`
	SSLDaysLeft int    `json:"ssl_days_left,omitempty"`
	SSLOK       bool   `json:"ssl_ok"`
}

// Validate returns nil if the domain is syntactically valid.
func Validate(domain string) error {
	if !domainRegex.MatchString(domain) {
		return fmt.Errorf("invalid domain %q", domain)
	}
	if strings.ContainsAny(domain, "\n\r\t;") {
		return fmt.Errorf("control character in domain")
	}
	return nil
}

// Check performs a DNS + health + SSL check for a domain.
// expectedIP is the server's IP (so we can tell the user if DNS points there).
func Check(ctx context.Context, domain, expectedIP string) (*CheckResult, error) {
	if err := Validate(domain); err != nil {
		return nil, err
	}
	res := &CheckResult{Domain: domain, ExpectedIP: expectedIP}

	// DNS check.
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", domain)
	if err == nil && len(ips) > 0 {
		res.DNSIP = ips[0].String()
		res.DNSOK = res.DNSIP == expectedIP
	}

	// HTTP health check (follow redirects, 10s timeout).
	client := &http.Client{Timeout: 10 * time.Second}
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://"+domain, nil)
	if resp, err := client.Do(req); err == nil {
		resp.Body.Close()
		res.HTTPStatus = resp.StatusCode
		res.HealthOK = resp.StatusCode < 400
	}

	// SSL expiry check.
	res.SSLOK, res.SSLExpiry, res.SSLDaysLeft = checkSSLExpiry(domain)
	return res, nil
}

// checkSSLExpiry connects to the domain on 443 and reads the cert's NotAfter.
//
// InsecureSkipVerify is intentional here: the connection is used ONLY to
// read the presented certificate's expiration date (a fact about whatever
// cert the server presents, valid or not). The cert itself is NOT stored
// or trusted as a result of this check, so skipping chain validation is
// safe for this purpose.
func checkSSLExpiry(domain string) (ok bool, expiry string, daysLeft int) {
	cfg := &tls.Config{ // #nosec G402 -- the untrusted cert IS the object being inspected (expiry check)
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // #nosec G402 -- see the comment in the dial line above: chain validation is intentionally skipped for the expiry probe
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", domain+":443", cfg) // #nosec G402 -- expiry probe only

	if err != nil {
		return false, "", 0
	}
	defer conn.Close()
	if len(conn.ConnectionState().PeerCertificates) == 0 {
		return false, "", 0
	}
	cert := conn.ConnectionState().PeerCertificates[0]
	days := int(time.Until(cert.NotAfter).Hours() / 24)
	expiry = cert.NotAfter.Format(time.RFC3339)
	ok = days > 7 // warn 7 days before
	return ok, expiry, days
}
