package ssh

// ssh_test.go: tests for the real SSH bootstrapper.
//
// Coverage (no external network needed — the SSH server runs in-process on
// 127.0.0.1):
//   - TestParsePrivateKey          ed25519 OpenSSH PEM round-trip
//   - TestGenerateEnrollmentToken  32-byte entropy, base64 RawURLEncoding, unique
//   - TestHostKeyTOFU              the TOFU known_hosts logic (required
//                                  minimum, exercised WITHOUT any socket)
//   - TestBootstrapRequiresConfig  unconfigured bootstrapper / bad params
//   - TestBootstrapEndToEnd        full Bootstrap against an in-process
//                                  x/crypto/ssh server: 409 flow, install
//                                  steps, stdin payloads, pinning, mismatch

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/mrmhthegreat/gopilot/internal/server/hosts"
)

// --- key parsing / token generation ---

func TestParsePrivateKey(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "gopilot-test")
	if err != nil {
		t.Fatalf("MarshalPrivateKey: %v", err)
	}
	signer, err := parsePrivateKey(string(pem.EncodeToMemory(block)))
	if err != nil {
		t.Fatalf("parsePrivateKey: %v", err)
	}
	want, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}
	if signer.PublicKey().Type() != ssh.KeyAlgoED25519 {
		t.Errorf("key type = %q, want %q", signer.PublicKey().Type(), ssh.KeyAlgoED25519)
	}
	if !bytes.Equal(signer.PublicKey().Marshal(), want.Marshal()) {
		t.Error("parsed signer public key does not match the generated key")
	}
	// Garbage and empty input must error, not panic.
	if _, err := parsePrivateKey(""); err == nil {
		t.Error("empty PEM should error")
	}
	if _, err := parsePrivateKey("not a pem key"); err == nil {
		t.Error("garbage PEM should error")
	}
}

func TestGenerateEnrollmentToken(t *testing.T) {
	tok1, err := generateEnrollmentToken()
	if err != nil {
		t.Fatalf("generateEnrollmentToken: %v", err)
	}
	// 32 bytes -> 43 chars of unpadded base64url.
	if len(tok1) != base64.RawURLEncoding.EncodedLen(enrollmentTokenBytes) {
		t.Errorf("token length = %d, want %d", len(tok1), base64.RawURLEncoding.EncodedLen(enrollmentTokenBytes))
	}
	if _, err := base64.RawURLEncoding.DecodeString(tok1); err != nil {
		t.Errorf("token is not valid RawURLEncoding base64: %v", err)
	}
	tok2, err := generateEnrollmentToken()
	if err != nil {
		t.Fatalf("generateEnrollmentToken(2): %v", err)
	}
	if tok1 == tok2 {
		t.Error("two generated tokens must differ")
	}
}

// --- TOFU host-key logic (no sockets) ---

func TestHostKeyTOFU(t *testing.T) {
	dir := t.TempDir()
	b := &Bootstrapper{DataDir: dir}

	pub1, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate host key: %v", err)
	}
	key1, err := ssh.NewPublicKey(pub1)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}
	wantFP := ssh.FingerprintSHA256(key1)

	var fp string
	cb := b.tofuHostKeyCallback("192.0.2.10:22", false, &fp)

	// 1. Unknown host, unconfirmed: HostKeyUntrustedError carrying the
	//    fingerprint, and nothing written to known_hosts yet.
	err = cb("", nil, key1)
	var hkErr *hosts.HostKeyUntrustedError
	if !errors.As(err, &hkErr) {
		t.Fatalf("want *hosts.HostKeyUntrustedError, got %T: %v", err, err)
	}
	if hkErr.Fingerprint != wantFP {
		t.Errorf("error fingerprint = %q, want %q", hkErr.Fingerprint, wantFP)
	}
	if hkErr.Addr != "192.0.2.10:22" {
		t.Errorf("error addr = %q, want 192.0.2.10:22", hkErr.Addr)
	}
	if fp != wantFP {
		t.Errorf("captured fingerprint = %q, want %q", fp, wantFP)
	}
	if _, err := os.Stat(filepath.Join(dir, "known_hosts")); !errors.Is(err, os.ErrNotExist) {
		t.Error("known_hosts must not be written before the operator confirms")
	}

	// 2. Unknown host, confirmed: records the key (TOFU) and returns nil.
	cb = b.tofuHostKeyCallback("192.0.2.10:22", true, &fp)
	if err := cb("", nil, key1); err != nil {
		t.Fatalf("confirmed first use should pin the key: %v", err)
	}
	kh, err := os.ReadFile(filepath.Join(dir, "known_hosts"))
	if err != nil {
		t.Fatalf("read known_hosts: %v", err)
	}
	wantLine := fmt.Sprintf("192.0.2.10:22 %s %s\n", key1.Type(), base64.StdEncoding.EncodeToString(key1.Marshal()))
	if !strings.Contains(string(kh), wantLine) {
		t.Errorf("known_hosts = %q, want line %q", string(kh), wantLine)
	}

	// 3. Known host, matching key: passes on every later connection — even
	//    without a confirmation flag.
	cb = b.tofuHostKeyCallback("192.0.2.10:22", false, &fp)
	if err := cb("", nil, key1); err != nil {
		t.Errorf("pinned key should match: %v", err)
	}

	// 4. Known host, DIFFERENT key: hard error, and confirmation must NOT
	//    bypass the mismatch (a MITM cannot re-pin).
	pub2, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate second host key: %v", err)
	}
	key2, err := ssh.NewPublicKey(pub2)
	if err != nil {
		t.Fatalf("NewPublicKey(2): %v", err)
	}
	cb = b.tofuHostKeyCallback("192.0.2.10:22", false, &fp)
	err = cb("", nil, key2)
	if err == nil {
		t.Fatal("host key mismatch must be a hard error")
	}
	if !strings.Contains(err.Error(), "MISMATCH") {
		t.Errorf("mismatch error should say MISMATCH, got: %v", err)
	}
	cb = b.tofuHostKeyCallback("192.0.2.10:22", true, &fp)
	if err := cb("", nil, key2); err == nil {
		t.Error("confirm=true must not bypass a pinned-key mismatch")
	}

	// 5. Comment lines and malformed lines in known_hosts are tolerated.
	other := &Bootstrapper{DataDir: t.TempDir()}
	khPath := filepath.Join(other.DataDir, "known_hosts")
	content := "# a comment\n\nthis line is garbage\n192.0.2.10:22 " +
		key1.Type() + " " + base64.StdEncoding.EncodeToString(key1.Marshal()) + "\n"
	if err := os.WriteFile(khPath, []byte(content), 0600); err != nil {
		t.Fatalf("write known_hosts: %v", err)
	}
	var fp2 string
	cb = other.tofuHostKeyCallback("192.0.2.10:22", false, &fp2)
	if err := cb("", nil, key1); err != nil {
		t.Errorf("comments/malformed lines should be tolerated: %v", err)
	}
}

// --- configuration / validation ---

func TestBootstrapRequiresConfig(t *testing.T) {
	b := NewBootstrapper() // unconfigured, as used by tests only
	_, err := b.Bootstrap(hosts.SSHBootstrapParams{
		IP: "203.0.113.10", ServerUUID: "uuid", PrivateKeyPEM: "some pem",
	})
	if err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("unconfigured bootstrapper must fail, got: %v", err)
	}

	// Configured bootstrapper still validates the request params.
	ok := NewBootstrapperWithConfig("/bin/true", "https://m:8444", "cHVi", "aa:bb", t.TempDir(), "sign-key-1")
	cases := []struct {
		name   string
		params hosts.SSHBootstrapParams
		want   string
	}{
		{"no ip", hosts.SSHBootstrapParams{ServerUUID: "u", PrivateKeyPEM: "k"}, "ip is required"},
		{"no uuid", hosts.SSHBootstrapParams{IP: "1.2.3.4", PrivateKeyPEM: "k"}, "server uuid is required"},
		{"no creds", hosts.SSHBootstrapParams{IP: "1.2.3.4", ServerUUID: "u"}, "either a private key or a password"},
	}
	for _, tc := range cases {
		if _, err := ok.Bootstrap(tc.params); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want error containing %q, got %v", tc.name, tc.want, err)
		}
	}
}

// --- in-process SSH server for the end-to-end test ---

// fakeSSHServer is a minimal x/crypto/ssh server that accepts public-key or
// password auth, handles "session" channels, and records every executed
// command together with the stdin bytes streamed to it.
type fakeSSHServer struct {
	listener net.Listener
	cfgMu    sync.Mutex
	cfg      *ssh.ServerConfig

	mu     sync.Mutex
	cmds   []string
	stdins map[string][]byte

	// hangCmd, when set, is a command the server accepts but never finishes
	// (a wedged remote command) — used to test the bootstrapper's
	// per-command timeout. hangRelease unblocks the wedged sessions at
	// cleanup. Both guarded by mu. v0.1.3.
	hangCmd     string
	hangRelease chan struct{}

	wg sync.WaitGroup
}

// setHangCmd marks cmd as a command the fake server accepts but never
// finishes.
func (s *fakeSSHServer) setHangCmd(cmd string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hangCmd = cmd
	if s.hangRelease == nil {
		s.hangRelease = make(chan struct{})
	}
}

// releaseHanging unblocks every wedged session. Tests register this with
// t.Cleanup AFTER newFakeSSHServer, so it runs BEFORE the listener cleanup
// (LIFO) and wg.Wait cannot deadlock on a wedged session goroutine.
func (s *fakeSSHServer) releaseHanging() {
	s.mu.Lock()
	if s.hangRelease != nil {
		close(s.hangRelease)
		s.hangRelease = nil
	}
	s.mu.Unlock()
}

const fakePassword = "sup3rs3cret"

func newFakeSSHServer(t *testing.T, hostKey ed25519.PrivateKey, authorized ssh.PublicKey) *fakeSSHServer {
	t.Helper()
	signer, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	cfg := &ssh.ServerConfig{}
	cfg.AddHostKey(signer)
	cfg.PublicKeyCallback = func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if bytes.Equal(key.Marshal(), authorized.Marshal()) {
			return &ssh.Permissions{}, nil
		}
		return nil, errors.New("unknown public key")
	}
	cfg.PasswordCallback = func(_ ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		if string(password) == fakePassword {
			return &ssh.Permissions{}, nil
		}
		return nil, errors.New("wrong password")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &fakeSSHServer{listener: ln, cfg: cfg, stdins: map[string][]byte{}}
	s.wg.Add(1)
	go s.acceptLoop()
	t.Cleanup(func() {
		ln.Close()
		s.wg.Wait()
	})
	return s
}

// swapHostKey makes subsequent connections present a different host key
// (used to exercise the pinned-key mismatch path).
func (s *fakeSSHServer) swapHostKey(t *testing.T, hostKey ed25519.PrivateKey) {
	t.Helper()
	signer, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	cfg := &ssh.ServerConfig{}
	cfg.AddHostKey(signer)
	cfg.PublicKeyCallback = func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		return &ssh.Permissions{}, nil // auth is not what this path tests
	}
	cfg.PasswordCallback = func(_ ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		if string(password) == fakePassword {
			return &ssh.Permissions{}, nil
		}
		return nil, errors.New("wrong password")
	}
	s.cfgMu.Lock()
	s.cfg = cfg
	s.cfgMu.Unlock()
}

func (s *fakeSSHServer) addr() string {
	return s.listener.Addr().String()
}

func (s *fakeSSHServer) commands() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.cmds))
	copy(out, s.cmds)
	return out
}

func (s *fakeSSHServer) stdinFor(cmd string) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stdins[cmd]
}

func (s *fakeSSHServer) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return // listener closed (test cleanup)
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.cfgMu.Lock()
			cfg := s.cfg
			s.cfgMu.Unlock()
			sconn, chans, reqs, err := ssh.NewServerConn(conn, cfg)
			if err != nil {
				conn.Close()
				return
			}
			defer sconn.Close()
			go ssh.DiscardRequests(reqs)
			for newChan := range chans {
				if newChan.ChannelType() != "session" {
					newChan.Reject(ssh.UnknownChannelType, "only session channels supported")
					continue
				}
				ch, chReqs, err := newChan.Accept()
				if err != nil {
					continue
				}
				s.wg.Add(1)
				go func() {
					defer s.wg.Done()
					s.serveSession(ch, chReqs)
				}()
			}
		}()
	}
}

// serveSession handles one "session" channel: it waits for the exec request,
// buffers the client->server (stdin) stream until EOF, records the
// (command, stdin) pair, then sends exit-status 0 and closes the channel.
func (s *fakeSSHServer) serveSession(ch ssh.Channel, reqs <-chan *ssh.Request) {
	cmdCh := make(chan string, 1)
	var stdin bytes.Buffer
	go func() {
		_, _ = io.Copy(&stdin, ch) // returns at channel EOF (client closed stdin)
		cmd := <-cmdCh             // exec is always the first request (WantReply)
		s.mu.Lock()
		s.cmds = append(s.cmds, cmd)
		s.stdins[cmd] = append([]byte(nil), stdin.Bytes()...)
		hang := cmd == s.hangCmd
		s.mu.Unlock()
		if hang {
			// Wedged command: never send exit-status. Block until the test
			// releases the session at cleanup — the CLIENT unblocks itself
			// through its own timeout close, and the server side must not
			// exit early (reading the channel returns EOF as soon as the
			// client's stdin direction is done, which would end the session
			// without a real hang).
			s.mu.Lock()
			release := s.hangRelease
			s.mu.Unlock()
			if release != nil {
				<-release
			}
			_ = ch.Close()
			return
		}
		status := struct{ Status uint32 }{0}
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(status))
		_ = ch.Close()
	}()
	for req := range reqs {
		if req.Type == "exec" {
			if len(req.Payload) < 4 {
				if req.WantReply {
					req.Reply(false, nil)
				}
				continue
			}
			n := binary.BigEndian.Uint32(req.Payload[:4])
			if int(n) > len(req.Payload)-4 {
				n = uint32(len(req.Payload) - 4)
			}
			cmdCh <- string(req.Payload[4 : 4+n])
			req.Reply(true, nil)
		} else if req.WantReply {
			req.Reply(false, nil)
		}
	}
}

// --- end-to-end Bootstrap against the in-process server ---

func TestBootstrapEndToEnd(t *testing.T) {
	hostPub, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("host key: %v", err)
	}
	hostKeySSH, err := ssh.NewPublicKey(hostPub)
	if err != nil {
		t.Fatalf("NewPublicKey(hostPub): %v", err)
	}
	wantHostFP := ssh.FingerprintSHA256(hostKeySSH)

	clientPub, clientPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("client key: %v", err)
	}
	authorized, err := ssh.NewPublicKey(clientPub)
	if err != nil {
		t.Fatalf("NewPublicKey(clientPub): %v", err)
	}
	block, err := ssh.MarshalPrivateKey(clientPriv, "gopilot-test")
	if err != nil {
		t.Fatalf("MarshalPrivateKey: %v", err)
	}
	clientPEM := string(pem.EncodeToMemory(block))

	srv := newFakeSSHServer(t, hostPriv, authorized)
	_, port, err := net.SplitHostPort(srv.addr())
	if err != nil {
		t.Fatalf("split addr: %v", err)
	}

	// Local fake agent binary to upload.
	binBytes := []byte("\x7fELF fake gopilot-agent binary payload 0123456789")
	binDir := t.TempDir()
	binPath := filepath.Join(binDir, "gopilot-agent")
	if err := os.WriteFile(binPath, binBytes, 0755); err != nil {
		t.Fatalf("write agent binary: %v", err)
	}

	dataDir := t.TempDir()
	b := NewBootstrapperWithConfig(
		binPath,
		"https://master.example.com:8444",
		"c2lnbmluZy1wdWItYmFzZTY0",
		"aa:bb:cc:dd:ee",
		dataDir,
		"sign-key-1",
	)
	params := hosts.SSHBootstrapParams{
		IP:            "127.0.0.1",
		Port:          mustAtoi(t, port),
		User:          "root",
		PrivateKeyPEM: clientPEM,
		ServerUUID:    "11111111-2222-3333-4444-555555555555",
	}

	// --- step 1: first connect without confirmation -> 409-style error ---
	res, err := b.Bootstrap(params)
	if err == nil {
		t.Fatal("first connect without confirm_fingerprint must fail")
	}
	var hkErr *hosts.HostKeyUntrustedError
	if !errors.As(err, &hkErr) {
		t.Fatalf("want *hosts.HostKeyUntrustedError, got %T: %v", err, err)
	}
	if hkErr.Fingerprint != wantHostFP {
		t.Errorf("untrusted fingerprint = %q, want %q", hkErr.Fingerprint, wantHostFP)
	}
	if res != nil {
		t.Error("no result expected on untrusted host key")
	}
	if got := len(srv.commands()); got != 0 {
		t.Errorf("no remote commands may run before confirmation, got %d", got)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "known_hosts")); !errors.Is(err, os.ErrNotExist) {
		t.Error("known_hosts must not exist before confirmation")
	}

	// --- step 2: confirmed retry -> full install ---
	confirmed := params
	confirmed.ConfirmFingerprint = true
	res, err = b.Bootstrap(confirmed)
	if err != nil {
		t.Fatalf("confirmed Bootstrap: %v", err)
	}
	if res.HostKeyFingerprint != wantHostFP {
		t.Errorf("HostKeyFingerprint = %q, want %q", res.HostKeyFingerprint, wantHostFP)
	}
	if len(res.EnrollmentToken) != base64.RawURLEncoding.EncodedLen(enrollmentTokenBytes) {
		t.Errorf("EnrollmentToken length = %d, want %d", len(res.EnrollmentToken), base64.RawURLEncoding.EncodedLen(enrollmentTokenBytes))
	}
	if len(res.InstallLog) < 7 {
		t.Errorf("InstallLog too short (%d entries): %v", len(res.InstallLog), res.InstallLog)
	}

	// known_hosts got the pinned host key.
	kh, err := os.ReadFile(filepath.Join(dataDir, "known_hosts"))
	if err != nil {
		t.Fatalf("read known_hosts: %v", err)
	}
	wantLine := fmt.Sprintf("127.0.0.1:%s ssh-ed25519 %s\n", port, base64.StdEncoding.EncodeToString(hostKeySSH.Marshal()))
	if !strings.Contains(string(kh), wantLine) {
		t.Errorf("known_hosts = %q, want line %q", string(kh), wantLine)
	}

	// The install steps ran in order.
	wantCmds := []string{
		"mkdir -p /etc/gopilot /var/lib/gopilot",
		"tee /usr/local/bin/gopilot-agent > /dev/null && chmod 0755 /usr/local/bin/gopilot-agent",
		"tee /etc/gopilot/enrollment-token > /dev/null",
		"chmod 0600 /etc/gopilot/enrollment-token",
		"tee /etc/gopilot/agent.env > /dev/null",
		"chmod 0600 /etc/gopilot/agent.env",
		"tee /etc/systemd/system/gopilot-agent.service > /dev/null",
		"chmod 0644 /etc/systemd/system/gopilot-agent.service",
		"systemctl daemon-reload && systemctl enable --now gopilot-agent",
	}
	gotCmds := srv.commands()
	if len(gotCmds) != len(wantCmds) {
		t.Fatalf("got %d commands (%v), want %d", len(gotCmds), gotCmds, len(wantCmds))
	}
	for i, want := range wantCmds {
		if gotCmds[i] != want {
			t.Errorf("command[%d] = %q, want %q", i, gotCmds[i], want)
		}
	}

	// Stdin payloads: binary streamed verbatim, token/env/unit via stdin,
	// no interpolation of anything into the command line.
	if got := srv.stdinFor(wantCmds[1]); !bytes.Equal(got, binBytes) {
		t.Errorf("uploaded binary = %d bytes, want %d bytes (verbatim stream)", len(got), len(binBytes))
	}
	if got := string(srv.stdinFor(wantCmds[2])); got != res.EnrollmentToken {
		t.Errorf("enrollment-token stdin = %q, want the returned token %q", got, res.EnrollmentToken)
	}
	// R-rot2: the bootstrapped agent.env now also pins the master's
	// signing key_id (GOPILOT_MASTER_KEY_ID) next to the pubkey.
	wantEnv := "GOPILOT_MASTER_URL=https://master.example.com:8444\n" +
		"GOPILOT_MASTER_PUBKEY=c2lnbmluZy1wdWItYmFzZTY0\n" +
		"GOPILOT_MASTER_KEY_ID=sign-key-1\n" +
		"GOPILOT_MASTER_FINGERPRINT=aa:bb:cc:dd:ee\n" +
		"GOPILOT_SERVER_UUID=11111111-2222-3333-4444-555555555555\n"
	if got := string(srv.stdinFor(wantCmds[4])); got != wantEnv {
		t.Errorf("agent.env stdin = %q, want %q", got, wantEnv)
	}
	wantUnit := "[Unit]\nDescription=GoPilot Agent\n"
	if got := string(srv.stdinFor(wantCmds[6])); !strings.HasPrefix(got, wantUnit) || !strings.Contains(got, "ExecStart=/usr/local/bin/gopilot-agent") {
		t.Errorf("systemd unit stdin = %q", got)
	}
	for _, i := range []int{0, 3, 5, 7, 8} {
		if got := len(srv.stdinFor(wantCmds[i])); got != 0 {
			t.Errorf("command %q should have empty stdin, got %d bytes", wantCmds[i], got)
		}
	}

	// --- step 3: reconnect (pinned key) needs no confirmation anymore ---
	res3, err := b.Bootstrap(params) // ConfirmFingerprint = false
	if err != nil {
		t.Fatalf("reconnect with pinned host key should succeed: %v", err)
	}
	if res3.HostKeyFingerprint != wantHostFP {
		t.Errorf("reconnect fingerprint = %q, want %q", res3.HostKeyFingerprint, wantHostFP)
	}
	if got := len(srv.commands()); got != 2*len(wantCmds) {
		t.Errorf("after reinstall, %d commands recorded, want %d", got, 2*len(wantCmds))
	}

	// --- step 4: a different host key on the same address is a hard error ---
	otherPub, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate attacker key: %v", err)
	}
	_ = otherPub
	srv.swapHostKey(t, otherPriv)
	_, err = b.Bootstrap(confirmed) // even with confirm=true
	if err == nil {
		t.Fatal("host key mismatch must fail even when confirm_fingerprint=true")
	}
	if !strings.Contains(err.Error(), "MISMATCH") {
		t.Errorf("mismatch error should say MISMATCH, got: %v", err)
	}

	// --- step 5: password auth path ---
	khPass := t.TempDir()
	bp := NewBootstrapperWithConfig(binPath, "https://master.example.com:8444", "cHVi", "aabb", khPass, "sign-key-1")
	// Restore the original host key so the password test pins key1.
	srv.restoreHostKey(t, hostPriv, authorized)
	res5, err := bp.Bootstrap(hosts.SSHBootstrapParams{
		IP: "127.0.0.1", Port: mustAtoi(t, port), User: "root",
		Password: fakePassword, ServerUUID: "99999999-8888-7777-6666-555555555555",
		ConfirmFingerprint: true,
	})
	if err != nil {
		t.Fatalf("password auth bootstrap: %v", err)
	}
	if res5.EnrollmentToken == "" || res5.HostKeyFingerprint == "" {
		t.Errorf("password bootstrap result incomplete: %+v", res5)
	}
}

// restoreHostKey swaps the server back to its original host key config.
func (s *fakeSSHServer) restoreHostKey(t *testing.T, hostKey ed25519.PrivateKey, authorized ssh.PublicKey) {
	t.Helper()
	signer, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	cfg := &ssh.ServerConfig{}
	cfg.AddHostKey(signer)
	cfg.PublicKeyCallback = func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if bytes.Equal(key.Marshal(), authorized.Marshal()) {
			return &ssh.Permissions{}, nil
		}
		return nil, errors.New("unknown public key")
	}
	cfg.PasswordCallback = func(_ ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		if string(password) == fakePassword {
			return &ssh.Permissions{}, nil
		}
		return nil, errors.New("wrong password")
	}
	s.cfgMu.Lock()
	s.cfg = cfg
	s.cfgMu.Unlock()
}

func mustAtoi(t *testing.T, s string) int {
	t.Helper()
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			t.Fatalf("bad port %q", s)
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// --- v0.1.3 review round: per-command timeout + env-file validation ---

// TestRunSSHCommandTimeout proves a remote command that never exits cannot
// hang the bootstrap: the per-command timer closes the session and runSSH
// returns a timeout error (before v0.1.3 it waited forever).
func TestRunSSHCommandTimeout(t *testing.T) {
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate host key: %v", err)
	}
	anyKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	authorized, err := ssh.NewPublicKey(anyKey)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}
	srv := newFakeSSHServer(t, hostPriv, authorized)
	srv.setHangCmd("hang-the-bootstrap")
	t.Cleanup(srv.releaseHanging) // before the listener cleanup (LIFO)

	cfg := &ssh.ClientConfig{
		User:            "root",
		Auth:            []ssh.AuthMethod{ssh.Password(fakePassword)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), // #nosec G106 -- unit test against the in-process fake server
		Timeout:         5 * time.Second,
	}
	client, err := ssh.Dial("tcp", srv.addr(), cfg)
	if err != nil {
		t.Fatalf("dial fake server: %v", err)
	}
	defer client.Close()

	b := NewBootstrapper()
	b.cmdTimeout = 150 * time.Millisecond
	start := time.Now()
	_, err = b.runSSH(client, "hang-the-bootstrap", nil)
	if err == nil {
		t.Fatal("runSSH must fail when the remote command never exits")
	}
	if !strings.Contains(err.Error(), "timed out") {
		t.Errorf("expected a timeout error, got: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("timeout took %s — the timer must bound the command", elapsed)
	}
}

// TestBootstrapRejectsEnvFileInjection: every value written into
// /etc/gopilot/agent.env is validated BEFORE connecting, so a newline in any
// of them (which would inject an extra assignment line into the agent's
// environment) fails fast instead of being installed on the server.
func TestBootstrapRejectsEnvFileInjection(t *testing.T) {
	binDir := t.TempDir()
	binPath := filepath.Join(binDir, "gopilot-agent")
	if err := os.WriteFile(binPath, []byte("fake"), 0755); err != nil {
		t.Fatalf("write fake binary: %v", err)
	}
	cases := []struct {
		name   string
		url    string
		uuid   string
		wanted string
	}{
		{
			name:   "newline in master URL injects an env line",
			url:    "https://m.example.com:8444\nGOPILOT_EVIL=1",
			uuid:   "11111111-2222-3333-4444-555555555555",
			wanted: "master_url",
		},
		{
			name:   "newline in server uuid injects an env line",
			url:    "https://m.example.com:8444",
			uuid:   "11111111-2222-3333-4444-555555555555\nGOPILOT_EVIL=1",
			wanted: "server_uuid",
		},
	}
	for _, tc := range cases {
		b := NewBootstrapperWithConfig(binPath, tc.url, "cHVi", "aa:bb", t.TempDir(), "sign-key-1")
		_, err := b.Bootstrap(hosts.SSHBootstrapParams{
			IP: "127.0.0.1", ServerUUID: tc.uuid, Password: "pw",
		})
		if err == nil || !strings.Contains(err.Error(), tc.wanted) {
			t.Errorf("%s: want error mentioning %q, got %v", tc.name, tc.wanted, err)
		}
	}
}
