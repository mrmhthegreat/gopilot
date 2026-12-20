package provider

// provider_test.go: the honesty contract — every provider's Create must fail
// with the not-implemented error instead of fabricating a fake IP/ID. Real
// provisioning work will replace these assertions with API call tests.

import (
	"errors"
	"strings"
	"testing"

	"github.com/mhmhthegreat/gopilot/internal/server/hosts"
)

// TestCreate_NotImplemented verifies all three providers refuse to provision
// and never return fabricated results.
func TestCreate_NotImplemented(t *testing.T) {
	providers := map[string]hosts.Provider{
		"hetzner":      &Hetzner{Token: "fake-token"},
		"digitalocean": &DigitalOcean{Token: "fake-token"},
		"vultr":        &Vultr{Token: "fake-token"},
	}
	for name, p := range providers {
		res, err := p.Create(hosts.CreateParams{Region: "fra1", Size: "cx22", OS: "ubuntu-24.04", Name: "test-01"})
		if err == nil {
			t.Fatalf("%s: Create must return an error (provisioning is not implemented)", name)
		}
		if res != nil {
			t.Errorf("%s: Create must not return a result, got %+v (fabricated data?)", name, res)
		}
		if !errors.Is(err, hosts.ErrProviderNotImplemented) {
			t.Errorf("%s: error must wrap hosts.ErrProviderNotImplemented so the API can answer 501, got: %v", name, err)
		}
		if !strings.Contains(err.Error(), "not implemented") {
			t.Errorf("%s: error should say 'not implemented': %v", name, err)
		}
		if !strings.Contains(err.Error(), "Add existing server") {
			t.Errorf("%s: error should point at the SSH bootstrap alternative: %v", name, err)
		}
		// No fabricated IPs anywhere in the error text.
		if strings.Contains(err.Error(), "203.0.113.") {
			t.Errorf("%s: error must not contain a fake IP: %v", name, err)
		}
	}
}

// TestValidateToken_StillEnforced verifies the token check (part of the
// interface) still behaves: empty token fails, set token passes.
func TestValidateToken_StillEnforced(t *testing.T) {
	if err := (&Hetzner{}).ValidateToken(1); err == nil {
		t.Error("hetzner without token should fail ValidateToken")
	}
	if err := (&DigitalOcean{}).ValidateToken(1); err == nil {
		t.Error("digitalocean without token should fail ValidateToken")
	}
	if err := (&Vultr{}).ValidateToken(1); err == nil {
		t.Error("vultr without token should fail ValidateToken")
	}
	if err := (&Hetzner{Token: "t"}).ValidateToken(1); err != nil {
		t.Errorf("hetzner with token should pass: %v", err)
	}
	if err := (&DigitalOcean{Token: "t"}).ValidateToken(1); err != nil {
		t.Errorf("digitalocean with token should pass: %v", err)
	}
	if err := (&Vultr{Token: "t"}).ValidateToken(1); err != nil {
		t.Errorf("vultr with token should pass: %v", err)
	}
}

// TestRegistry_Intact verifies the registry still exposes all three providers
// (future work can implement Create without rewiring).
func TestRegistry_Intact(t *testing.T) {
	r := NewRegistry()
	for _, name := range []string{"hetzner", "digitalocean", "vultr"} {
		p, err := r.Get(name)
		if err != nil {
			t.Errorf("registry should expose %s: %v", name, err)
			continue
		}
		if _, err := p.Create(hosts.CreateParams{}); !errors.Is(err, hosts.ErrProviderNotImplemented) {
			t.Errorf("%s from registry: Create should be not-implemented, got %v", name, err)
		}
	}
	if _, err := r.Get("unknown-cloud"); err == nil {
		t.Error("unknown provider should not resolve")
	}
}
