package hosts

// interfaces.go: the SSH bootstrapper and cloud-provider interfaces.
//
// These are defined as interfaces so they can be mocked in tests. The real
// implementations live in internal/ssh and internal/provider.

import "fmt"

// SSHBootstrapParams is the input to SSHBootstrapper.Bootstrap.
type SSHBootstrapParams struct {
	IP            string
	Port          int
	User          string
	PrivateKeyPEM string // PEM-encoded SSH private key (for key auth)
	Password      string // optional, for password auth (initial connection only, R4)
	ServerUUID    string // the UUID to assign to this server

	// ConfirmFingerprint is the operator's TOFU confirmation. When the host
	// key is NEW (not yet in known_hosts), the bootstrapper returns a
	// *HostKeyUntrustedError unless this is true. On the confirmed retry the
	// key is recorded (trust-on-first-use) and the install proceeds.
	ConfirmFingerprint bool
}

// SSHBootstrapResult is the output.
type SSHBootstrapResult struct {
	HostKeyFingerprint string   // pinned (TOFU)
	EnrollmentToken    string   // single-use token for the Agent's first CSR
	InstallLog         []string // ordered list of completed install steps (for UI progress)
}

// HostKeyUntrustedError is returned by SSHBootstrapper.Bootstrap when the
// target host presents a host key that is not yet in known_hosts and the
// caller has not confirmed the fingerprint (ConfirmFingerprint = false).
// The API layer turns this into a 409 so the operator can compare the
// fingerprint out-of-band and retry with confirmation.
type HostKeyUntrustedError struct {
	Fingerprint string // SHA256:... fingerprint of the presented host key
	Addr        string // ip:port the key was presented by
}

func (e *HostKeyUntrustedError) Error() string {
	if e.Addr != "" {
		return fmt.Sprintf("host key for %s is not yet trusted (fingerprint %s); verify the fingerprint out-of-band and retry with confirm_fingerprint=true", e.Addr, e.Fingerprint)
	}
	return fmt.Sprintf("host key is not yet trusted (fingerprint %s); verify the fingerprint out-of-band and retry with confirm_fingerprint=true", e.Fingerprint)
}

// SSHBootstrapper connects to a server via SSH, installs the Agent, and
// creates an enrollment token.
type SSHBootstrapper interface {
	Bootstrap(params SSHBootstrapParams) (*SSHBootstrapResult, error)
}

// Provider is a cloud server provider (Hetzner, DigitalOcean, Vultr).
type Provider interface {
	// ValidateToken checks that the vault-stored token is usable.
	ValidateToken(vaultID int64) error
	// Create provisions a new server.
	Create(params CreateParams) (*CreateResult, error)
}

// CreateParams is the input to Provider.Create.
type CreateParams struct {
	Region string
	Size   string
	OS     string
	Name   string
}

// CreateResult is the output.
type CreateResult struct {
	IP         string
	ProviderID string
}

// --- stub implementations for testing ---

// MockSSHBootstrapper is a test double that succeeds without doing real SSH.
type MockSSHBootstrapper struct {
	HostKey string
	Token   string
	Err     error
}

func (m *MockSSHBootstrapper) Bootstrap(p SSHBootstrapParams) (*SSHBootstrapResult, error) {
	if m.Err != nil {
		return nil, m.Err
	}
	return &SSHBootstrapResult{
		HostKeyFingerprint: m.HostKey,
		EnrollmentToken:    m.Token,
	}, nil
}

// MockProvider is a test double for a cloud provider.
type MockProvider struct {
	Err error
}

func (m *MockProvider) ValidateToken(vaultID int64) error { return m.Err }
func (m *MockProvider) Create(p CreateParams) (*CreateResult, error) {
	if m.Err != nil {
		return nil, m.Err
	}
	return &CreateResult{IP: "203.0.113.42", ProviderID: "mock-123"}, nil
}
