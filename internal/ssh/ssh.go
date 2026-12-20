// Package ssh implements the SSH bootstrap for adding existing servers.
//
// Design (see docs/ARCHITECTURE.md and docs/THREAT_MODEL.md R4, R12):
//   - Connect via SSH using a key (preferred) or password (initial only).
//   - Verify the host key with TOFU (trust on first use): on the FIRST
//     connection the fingerprint is surfaced to the operator (HTTP 409 +
//     confirmation dialog); only a confirmed retry records the key in
//     <DataDir>/known_hosts. On every later connection the key must match
//     exactly — a mismatch is a hard error (R12 MITM protection).
//   - Install the Agent binary + config + systemd unit over exec channels
//     (tee + stdin streaming, no scp/sftp dependency).
//   - Every remote command runs under a per-command timeout (v0.1.3): a
//     wedged tee or a stalled link aborts the bootstrap instead of hanging
//     the goroutine forever, and every value written into the agent env
//     file is validated first so nothing can inject extra GOPILOT_* lines.
//   - Create a one-time enrollment token and place it on the server.
//   - Start the Agent service.
//   - Delete the bootstrap SSH key from the vault by default (R12).
package ssh

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/mrmhthegreat/gopilot/internal/server/hosts"
)

// dialTimeout is the TCP + SSH handshake timeout.
const dialTimeout = 15 * time.Second

const (
	// defaultCmdTimeout bounds every remote command except the binary
	// upload. Before v0.1.3 only the dial had a timeout: a remote command
	// that never finished (tee blocked on a full disk, a stalled link
	// mid-upload) hung the bootstrap goroutine forever.
	defaultCmdTimeout = 60 * time.Second
	// defaultUploadTimeout bounds the agent-binary upload — tens of MB over
	// a possibly slow link. Generous, but finite.
	defaultUploadTimeout = 10 * time.Minute
)

// enrollmentTokenBytes is the entropy of a generated enrollment token.
const enrollmentTokenBytes = 32

// remotePaths are the locations the agent is installed to on the target.
const (
	remoteBinaryPath = "/usr/local/bin/gopilot-agent"
	remoteConfDir    = "/etc/gopilot"
	remoteStateDir   = "/var/lib/gopilot"
	remoteTokenPath  = "/etc/gopilot/enrollment-token" // #nosec G101 -- a file path constant, not a credential
	remoteEnvPath    = "/etc/gopilot/agent.env"
	remoteUnitPath   = "/etc/systemd/system/gopilot-agent.service"
)

// Bootstrapper is the real SSH bootstrapper. It is configured by the master
// at startup via NewBootstrapperWithConfig; NewBootstrapper returns an
// unconfigured instance (tests) whose Bootstrap fails with a clear error.
type Bootstrapper struct {
	AgentBinaryPath string // path to the gopilot-agent binary to upload
	MasterURL       string // e.g. https://master.example.com:8444
	MasterPubKeyB64 string // base64 Ed25519 public key of the command-signing key
	MasterKeyID     string // key_id of MasterPubKeyB64 (rotation-aware masters; may be "")
	MasterCertFP    string // SHA-256 fingerprint of the master TLS cert (hex, colon or plain)
	DataDir         string // where known_hosts is stored

	// Per-command timeouts; zero means the defaults above. Tests may
	// shorten them to exercise the timeout path.
	cmdTimeout    time.Duration
	uploadTimeout time.Duration
}

func (b *Bootstrapper) commandTimeout() time.Duration {
	if b.cmdTimeout > 0 {
		return b.cmdTimeout
	}
	return defaultCmdTimeout
}

func (b *Bootstrapper) uploadCmdTimeout() time.Duration {
	if b.uploadTimeout > 0 {
		return b.uploadTimeout
	}
	return defaultUploadTimeout
}

// NewBootstrapper creates an unconfigured Bootstrapper (kept for tests).
// Bootstrap returns an error until the master wires the configuration via
// NewBootstrapperWithConfig.
func NewBootstrapper() *Bootstrapper {
	return &Bootstrapper{}
}

// NewBootstrapperWithConfig creates a fully configured Bootstrapper.
// masterKeyID is the key_id of masterPubKeyB64 — the newest active signing
// key on a rotation-aware master (cmd/master passes signer.NewestKeyID()).
// It is written to the agent's env file as GOPILOT_MASTER_KEY_ID so fresh
// enrollments pin the key under its ID; it may be empty for legacy masters.
func NewBootstrapperWithConfig(agentBinaryPath, masterURL, masterPubKeyB64, masterCertFP, dataDir, masterKeyID string) *Bootstrapper {
	return &Bootstrapper{
		AgentBinaryPath: agentBinaryPath,
		MasterURL:       masterURL,
		MasterPubKeyB64: masterPubKeyB64,
		MasterKeyID:     masterKeyID,
		MasterCertFP:    masterCertFP,
		DataDir:         dataDir,
	}
}

// Bootstrap connects to the server, verifies the host key (TOFU), installs
// the Agent, and creates an enrollment token.
func (b *Bootstrapper) Bootstrap(p hosts.SSHBootstrapParams) (*hosts.SSHBootstrapResult, error) {
	// --- validate request-side params ---
	if p.IP == "" {
		return nil, errors.New("ssh: ip is required")
	}
	if p.ServerUUID == "" {
		return nil, errors.New("ssh: server uuid is required")
	}
	if p.PrivateKeyPEM == "" && p.Password == "" {
		return nil, errors.New("ssh: need either a private key or a password")
	}
	// --- validate bootstrapper config ---
	if err := b.checkConfig(); err != nil {
		return nil, err
	}
	// --- validate values that end up in /etc/gopilot/agent.env ---
	// Every value below is written as a single KEY=value line into the
	// agent's env file. A newline in any of them would inject an extra
	// assignment (e.g. a crafted master URL adding its own GOPILOT_* keys
	// to the agent's environment), so they must be single-line printable
	// text. v0.1.3 (review round 4).
	for _, v := range []struct{ name, val string }{
		{"master_url", b.MasterURL},
		{"master_pubkey", b.MasterPubKeyB64},
		{"master_key_id", b.MasterKeyID},
		{"master_cert_fp", b.MasterCertFP},
		{"server_uuid", p.ServerUUID},
	} {
		if err := validateEnvValue(v.name, v.val); err != nil {
			return nil, err
		}
	}

	port := p.Port
	if port == 0 {
		port = 22
	}
	user := p.User
	if user == "" {
		user = "root"
	}
	hostAddr := net.JoinHostPort(p.IP, strconv.Itoa(port))

	// A remote Agent told to connect to "localhost" would install fine and
	// then never come online.
	if isLoopbackURL(b.MasterURL) && !isLoopbackHost(p.IP) {
		return nil, fmt.Errorf("the Master's address for Agents is %s, which %s cannot reach: set GOPILOT_MASTER_PUBLIC_URL (for example https://<this-host>:8444) and restart the Master", b.MasterURL, p.IP)
	}

	// --- auth method ---
	var authMethod ssh.AuthMethod
	if p.PrivateKeyPEM != "" {
		signer, err := parsePrivateKey(p.PrivateKeyPEM)
		if err != nil {
			return nil, fmt.Errorf("ssh: parse private key: %w", err)
		}
		authMethod = ssh.PublicKeys(signer)
	} else {
		authMethod = ssh.Password(p.Password)
	}

	// --- connect + verify host key (TOFU) ---
	var hostKeyFP string
	config := &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{authMethod},
		HostKeyCallback: b.tofuHostKeyCallback(hostAddr, p.ConfirmFingerprint, &hostKeyFP),
		Timeout:         dialTimeout,
	}
	client, err := ssh.Dial("tcp", hostAddr, config)
	if err != nil {
		return nil, fmt.Errorf("ssh: dial %s: %w", hostAddr, err)
	}
	defer client.Close()

	installLog := []string{
		fmt.Sprintf("connected to %s (host key %s)", hostAddr, hostKeyFP),
	}

	// --- run the install steps in order; any failure aborts ---
	if _, err := b.runSSH(client, fmt.Sprintf("mkdir -p %s %s", remoteConfDir, remoteStateDir), nil); err != nil {
		return nil, fmt.Errorf("ssh: create %s, %s: %w", remoteConfDir, remoteStateDir, err)
	}
	installLog = append(installLog, fmt.Sprintf("created %s and %s", remoteConfDir, remoteStateDir))

	if err := b.uploadBinary(client); err != nil {
		return nil, err
	}
	installLog = append(installLog, fmt.Sprintf("uploaded agent binary to %s", remoteBinaryPath))

	// --- one-time enrollment token (32 random bytes, 15-minute TTL) ---
	token, err := generateEnrollmentToken()
	if err != nil {
		return nil, fmt.Errorf("ssh: generate enrollment token: %w", err)
	}
	if _, err := b.runSSH(client, "tee "+remoteTokenPath+" > /dev/null", strings.NewReader(token)); err != nil {
		return nil, fmt.Errorf("ssh: write %s: %w", remoteTokenPath, err)
	}
	if _, err := b.runSSH(client, "chmod 0600 "+remoteTokenPath, nil); err != nil {
		return nil, fmt.Errorf("ssh: chmod %s: %w", remoteTokenPath, err)
	}
	installLog = append(installLog, "wrote "+remoteTokenPath+" (0600, expires in 15 minutes)")

	// --- agent env file ---
	envFile := fmt.Sprintf("GOPILOT_MASTER_URL=%s\nGOPILOT_MASTER_PUBKEY=%s\nGOPILOT_MASTER_KEY_ID=%s\nGOPILOT_MASTER_FINGERPRINT=%s\nGOPILOT_SERVER_UUID=%s\n",
		b.MasterURL, b.MasterPubKeyB64, b.MasterKeyID, b.MasterCertFP, p.ServerUUID)
	if _, err := b.runSSH(client, "tee "+remoteEnvPath+" > /dev/null", strings.NewReader(envFile)); err != nil {
		return nil, fmt.Errorf("ssh: write %s: %w", remoteEnvPath, err)
	}
	if _, err := b.runSSH(client, "chmod 0600 "+remoteEnvPath, nil); err != nil {
		return nil, fmt.Errorf("ssh: chmod %s: %w", remoteEnvPath, err)
	}
	installLog = append(installLog, "wrote "+remoteEnvPath+" (0600)")

	// --- systemd unit ---
	unit := `[Unit]
Description=GoPilot Agent
After=network-online.target
Wants=network-online.target

[Service]
EnvironmentFile=/etc/gopilot/agent.env
ExecStart=/usr/local/bin/gopilot-agent
Restart=always
RestartSec=5
User=root
# Hardening
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/gopilot /etc/gopilot
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
`
	if _, err := b.runSSH(client, "tee "+remoteUnitPath+" > /dev/null", strings.NewReader(unit)); err != nil {
		return nil, fmt.Errorf("ssh: write %s: %w", remoteUnitPath, err)
	}
	if _, err := b.runSSH(client, "chmod 0644 "+remoteUnitPath, nil); err != nil {
		return nil, fmt.Errorf("ssh: chmod %s: %w", remoteUnitPath, err)
	}
	installLog = append(installLog, "wrote "+remoteUnitPath)

	// --- enable + start ---
	if _, err := b.runSSH(client, "systemctl daemon-reload && systemctl enable --now gopilot-agent", nil); err != nil {
		return nil, fmt.Errorf("ssh: enable gopilot-agent: %w", err)
	}
	installLog = append(installLog, "enabled and started gopilot-agent service")

	return &hosts.SSHBootstrapResult{
		HostKeyFingerprint: hostKeyFP,
		EnrollmentToken:    token,
		InstallLog:         installLog,
	}, nil
}

// checkConfig verifies the bootstrapper was configured by the master.
func (b *Bootstrapper) checkConfig() error {
	switch {
	case b.AgentBinaryPath == "":
		return errors.New("ssh: bootstrapper not configured: agent binary path is empty")
	case b.MasterURL == "":
		return errors.New("ssh: bootstrapper not configured: master URL is empty")
	case b.MasterPubKeyB64 == "":
		return errors.New("ssh: bootstrapper not configured: master public key is empty")
	case b.MasterCertFP == "":
		return errors.New("ssh: bootstrapper not configured: master cert fingerprint is empty")
	case b.DataDir == "":
		return errors.New("ssh: bootstrapper not configured: data dir is empty")
	}
	return nil
}

// uploadBinary streams the local agent binary to remoteBinaryPath via
// tee over stdin (no scp/sftp needed).
func (b *Bootstrapper) uploadBinary(client *ssh.Client) error {
	f, err := os.Open(b.AgentBinaryPath)
	if err != nil {
		return fmt.Errorf("ssh: open agent binary %s: %w", b.AgentBinaryPath, err)
	}
	defer f.Close()
	cmd := "tee " + remoteBinaryPath + " > /dev/null && chmod 0755 " + remoteBinaryPath
	if _, err := b.runSSHWithTimeout(client, cmd, f, b.uploadCmdTimeout()); err != nil {
		return fmt.Errorf("ssh: upload agent binary: %w", err)
	}
	return nil
}

// syncBuffer is a concurrency-safe combined-output buffer. x/crypto/ssh
// copies Session.Stdout and Session.Stderr from two SEPARATE goroutines, so
// they must not share a plain bytes.Buffer (that was a data race, and could
// tear/interleave the captured output). Every method is mutex-guarded.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// runSSH runs cmd in a NEW session on client, optionally streaming stdin
// into the command, and returns the combined stdout+stderr output. The
// command is aborted when the per-command timeout elapses (v0.1.3).
func (b *Bootstrapper) runSSH(client *ssh.Client, cmd string, stdin io.Reader) (string, error) {
	return b.runSSHWithTimeout(client, cmd, stdin, b.commandTimeout())
}

// runSSHWithTimeout is runSSH with an explicit timeout (the binary upload
// gets its own, longer budget).
func (b *Bootstrapper) runSSHWithTimeout(client *ssh.Client, cmd string, stdin io.Reader, timeout time.Duration) (string, error) {
	session, err := client.NewSession()
	if err != nil {
		return "", fmt.Errorf("ssh: new session: %w", err)
	}
	defer session.Close()

	var out syncBuffer
	session.Stdout = &out
	session.Stderr = &out

	// A wedged remote command must not hang the bootstrap forever: close the
	// session when the deadline passes — that unblocks both Run() and the
	// stdin copy goroutine — and report it as a timeout.
	var timedOut atomic.Bool
	timer := time.AfterFunc(timeout, func() {
		timedOut.Store(true)
		_ = session.Close()
	})
	defer timer.Stop()

	if stdin != nil {
		pipe, err := session.StdinPipe()
		if err != nil {
			return out.String(), fmt.Errorf("ssh: stdin pipe: %w", err)
		}
		// Stream stdin concurrently: the remote command only exits after
		// stdin closes, and the channel window is smaller than large
		// binaries, so Run() and the copy must overlap.
		var copyErr error
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, copyErr = io.Copy(pipe, stdin)
			pipe.Close() // signals EOF so `tee` (and the session) can finish
		}()
		err = session.Run(cmd)
		<-done
		if err != nil {
			if timedOut.Load() {
				return out.String(), fmt.Errorf("ssh: run %q: timed out after %s", cmd, timeout)
			}
			return out.String(), fmt.Errorf("ssh: run %q: %w (output: %q)", cmd, err, truncate(out.String(), 512))
		}
		if copyErr != nil {
			if timedOut.Load() {
				return out.String(), fmt.Errorf("ssh: run %q: timed out after %s", cmd, timeout)
			}
			return out.String(), fmt.Errorf("ssh: stream stdin for %q: %w", cmd, copyErr)
		}
		return out.String(), nil
	}
	if err := session.Run(cmd); err != nil {
		if timedOut.Load() {
			return out.String(), fmt.Errorf("ssh: run %q: timed out after %s", cmd, timeout)
		}
		return out.String(), fmt.Errorf("ssh: run %q: %w (output: %q)", cmd, err, truncate(out.String(), 512))
	}
	return out.String(), nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// parsePrivateKey parses a PEM-encoded private key into an ssh.Signer.
func parsePrivateKey(pem string) (ssh.Signer, error) {
	if pem == "" {
		return nil, errors.New("empty key")
	}
	return ssh.ParsePrivateKey([]byte(pem))
}

// validateEnvValue rejects values that could break out of a single KEY=value
// line in the generated /etc/gopilot/agent.env: a newline or any other
// control character would inject an extra assignment into the agent's
// environment. master_key_id may be empty on legacy (pre-rotation) masters;
// every other value is required. v0.1.3 (review round 4).
func validateEnvValue(name, v string) error {
	if v == "" {
		if name == "master_key_id" {
			return nil
		}
		return fmt.Errorf("ssh: %s must not be empty", name)
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("ssh: %s must be a single line without control characters", name)
		}
	}
	return nil
}

// generateEnrollmentToken returns a URL-safe random enrollment token:
// 32 bytes from crypto/rand, base64 RawURLEncoding (43 chars), valid for
// enrollmentTokenTTL (the master stores the expiry; the agent only carries
// the token).
func generateEnrollmentToken() (string, error) {
	buf := make([]byte, enrollmentTokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// --- TOFU host-key verification ---

// knownHostsPath returns <DataDir>/known_hosts.
func (b *Bootstrapper) knownHostsPath() string {
	return filepath.Join(b.DataDir, "known_hosts")
}

// tofuHostKeyCallback returns an ssh.HostKeyCallback implementing
// trust-on-first-use with an explicit operator confirmation step:
//
//   - host known + key matches      -> proceed (every later connection)
//   - host known + key MISMATCH     -> hard error (potential MITM)
//   - host unknown + !confirm       -> *hosts.HostKeyUntrustedError (409)
//   - host unknown + confirm        -> record key in known_hosts, proceed
//
// The presented fingerprint is always written to fp (even on failure) so the
// caller can surface it in the 409 response.
func (b *Bootstrapper) tofuHostKeyCallback(hostAddr string, confirm bool, fp *string) ssh.HostKeyCallback {
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		*fp = ssh.FingerprintSHA256(key)

		known, err := lookupKnownHost(b.knownHostsPath(), hostAddr)
		if err != nil {
			return fmt.Errorf("ssh: read known_hosts: %w", err)
		}
		if known != "" {
			presented := base64.StdEncoding.EncodeToString(key.Marshal())
			if !constantTimeEqual(known, presented) {
				return fmt.Errorf("ssh: HOST KEY MISMATCH for %s: presented %s, expected the pinned key in %s — possible man-in-the-middle; connection refused", hostAddr, *fp, b.knownHostsPath())
			}
			return nil // known + matches
		}
		// First use: require explicit confirmation before pinning.
		if !confirm {
			return &hosts.HostKeyUntrustedError{Fingerprint: *fp, Addr: hostAddr}
		}
		if err := appendKnownHost(b.knownHostsPath(), hostAddr, key); err != nil {
			return fmt.Errorf("ssh: record host key: %w", err)
		}
		return nil
	}
}

// lookupKnownHost reads the known_hosts file (plain text, one
// "ip:port keytype base64key" line per host, OpenSSH-style) and returns the
// base64 key blob recorded for host, or "" if the host is unknown.
func lookupKnownHost(path, host string) (string, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 3 {
			continue // tolerate malformed lines
		}
		if fields[0] == host {
			return fields[2], nil
		}
	}
	return "", sc.Err()
}

// appendKnownHost appends "host keytype base64key" (OpenSSH format) to the
// known_hosts file, creating it with 0600 if needed.
func appendKnownHost(path, host string, key ssh.PublicKey) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	line := fmt.Sprintf("%s %s %s\n", host, key.Type(), base64.StdEncoding.EncodeToString(key.Marshal()))
	if _, err := f.WriteString(line); err != nil {
		return err
	}
	return nil
}

func isLoopbackURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && isLoopbackHost(u.Hostname())
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// constantTimeEqual compares two base64 strings without leaking length/
// prefix information through timing.
func constantTimeEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := 0; i < len(a); i++ {
		v |= a[i] ^ b[i]
	}
	return v == 0
}
