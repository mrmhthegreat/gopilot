// Package provider implements cloud server providers.
//
// HONESTY NOTICE: provider PROVISIONING (creating new cloud servers) is NOT
// implemented for any provider yet — Hetzner, DigitalOcean, and Vultr are
// registered so the interface and wiring exist, but every Create() call
// returns ErrProviderNotImplemented. No provider ever fabricates a fake IP
// or a fake server ID and presents it as real: doing so would make the
// master record a server that does not exist. Use "Add existing server"
// (SSH bootstrap) to manage a real machine today; implementing Create() for
// a provider means calling its real API and returning the actual IP/ID.
//
// Each provider's token is stored in the vault (never shown again after
// creation). See docs/THREAT_MODEL.md R2.
package provider

import (
	"errors"
	"fmt"

	"github.com/mhmhthegreat/gopilot/internal/server/hosts"
)

// Registry holds the available providers.
type Registry struct {
	providers map[string]hosts.Provider
}

// NewRegistry returns a registry with all providers registered.
func NewRegistry() *Registry {
	r := &Registry{providers: map[string]hosts.Provider{}}
	r.Register("hetzner", &Hetzner{})
	r.Register("digitalocean", &DigitalOcean{})
	r.Register("vultr", &Vultr{})
	return r
}

// Register adds a provider.
func (r *Registry) Register(name string, p hosts.Provider) {
	r.providers[name] = p
}

// Get returns a provider by name.
func (r *Registry) Get(name string) (hosts.Provider, error) {
	p, ok := r.providers[name]
	if !ok {
		return nil, fmt.Errorf("unknown provider %q", name)
	}
	return p, nil
}

// notImplemented is the shared error every Create() returns until real
// provisioning is implemented. It wraps hosts.ErrProviderNotImplemented so
// the API layer can answer 501 provider_not_implemented (errors.Is).
func notImplemented(name string) error {
	return fmt.Errorf("%s: provisioning not implemented — use 'Add existing server' (SSH bootstrap) instead: %w",
		name, hosts.ErrProviderNotImplemented)
}

// --- Hetzner ---

// Hetzner implements the hosts.Provider interface for Hetzner Cloud.
type Hetzner struct {
	Token string // in production, fetched from the vault by vaultID
}

// ValidateToken checks the token is non-empty.
func (h *Hetzner) ValidateToken(vaultID int64) error {
	if h.Token == "" {
		return errors.New("hetzner: token not set")
	}
	return nil
}

// Create provisions a server. NOT IMPLEMENTED: until the real Hetzner Cloud
// API call (POST https://api.hetzner.cloud/v1/servers) is wired up, this
// fails honestly instead of inventing an IP. See the package notice.
func (h *Hetzner) Create(p hosts.CreateParams) (*hosts.CreateResult, error) {
	return nil, notImplemented("hetzner")
}

// --- DigitalOcean ---

// DigitalOcean implements the hosts.Provider interface. Create is NOT
// IMPLEMENTED (see the package notice).
type DigitalOcean struct{ Token string }

func (d *DigitalOcean) ValidateToken(vaultID int64) error {
	if d.Token == "" {
		return errors.New("digitalocean: token not set")
	}
	return nil
}

// Create provisions a server. NOT IMPLEMENTED — fails honestly, no fake data.
func (d *DigitalOcean) Create(p hosts.CreateParams) (*hosts.CreateResult, error) {
	return nil, notImplemented("digitalocean")
}

// --- Vultr ---

// Vultr implements the hosts.Provider interface. Create is NOT IMPLEMENTED
// (see the package notice).
type Vultr struct{ Token string }

func (v *Vultr) ValidateToken(vaultID int64) error {
	if v.Token == "" {
		return errors.New("vultr: token not set")
	}
	return nil
}

// Create provisions a server. NOT IMPLEMENTED — fails honestly, no fake data.
func (v *Vultr) Create(p hosts.CreateParams) (*hosts.CreateResult, error) {
	return nil, notImplemented("vultr")
}
