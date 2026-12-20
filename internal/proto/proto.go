// Package proto defines the wire messages between the Master and the Agent.
//
// There are three message kinds:
//   - Command: Master -> Agent. A typed action with parameters, signed by the
//     Master's Ed25519 command-signing key, with a nonce and timestamp for
//     replay protection.
//   - Response: Agent -> Master. The result of a Command.
//   - Event: Agent -> Master. Asynchronous notifications (heartbeat, metrics,
//     deploy progress, cert-rotation request).
//
// Design notes (see docs/ARCHITECTURE.md section 3.4 and 7):
//   - Commands are Ed25519-signed, NOT encrypted with a second AES-GCM layer.
//     mTLS already provides confidentiality and integrity; the signature adds
//     application-level command integrity and a non-repudiation-free guarantee
//     that only the Master (holder of the signing key) could have issued the
//     command. Agents hold only the public key, so compromising an Agent does
//     not yield a signing capability.
//   - The nonce + timestamp protect against replay. The Agent persists nonces
//     to a local SQLite store so a restart does not reopen the replay window.
package proto

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// ReplayWindow is the maximum clock skew tolerated between Master and Agent.
// A command whose timestamp is more than this many seconds from the Agent's
// clock is rejected.
const ReplayWindow = 60 // seconds

// ActionKeyRotate is the command action the Master sends to announce a new
// command-signing key to connected Agents (signing-key rotation). The command
// params carry {"new_pub_b64": ..., "key_id": ...} and the command itself is
// SIGNED BY THE OLD KEY, which the Agents already trust, so accepting the
// rotation requires no prior shared state. On receipt the Agent adds the new
// key to its trusted set and persists it to
// <dataDir>/trusted-master-pubkeys.
const ActionKeyRotate = "key.rotate"

// KeyRotateParams are the params of a key.rotate command.
type KeyRotateParams struct {
	NewPubB64 string `json:"new_pub_b64"`
	KeyID     string `json:"key_id"`
}

// Command is a Master-to-Agent instruction.
type Command struct {
	ServerID  string         `json:"server_id"`  // target server UUID
	CommandID string         `json:"command_id"` // correlation ID for the Response
	Action    string         `json:"action"`     // typed action, e.g. "nginx.reload"
	Params    map[string]any `json:"params"`     // validated against the action's schema
	Nonce     string         `json:"nonce"`      // 128-bit random hex
	Timestamp int64          `json:"timestamp"`  // unix seconds
	KeyID     string         `json:"key_id"`     // which signing key (for rotation overlap)
	Signature []byte         `json:"signature"`  // Ed25519 over the canonical encoding
}

// Response is an Agent-to-Master reply to a Command.
type Response struct {
	CommandID string `json:"command_id"`
	OK        bool   `json:"ok"`
	Result    any    `json:"result,omitempty"`
	Error     string `json:"error,omitempty"`
}

// Event is an Agent-to-Master asynchronous notification.
type Event struct {
	ServerID string `json:"server_id"`
	Type     string `json:"type"` // heartbeat | metric | log | deploy.progress | cert.rotate
	Payload  any    `json:"payload,omitempty"`
}

// Sign computes the Ed25519 signature over the canonical encoding of the
// command (all fields EXCEPT Signature) and attaches it.
//
// The canonical encoding is JSON with sorted keys and no whitespace, so the
// same Command always produces the same bytes on both sides.
func (c *Command) Sign(priv ed25519.PrivateKey) error {
	if c.CommandID == "" {
		return errors.New("command: missing command_id")
	}
	if c.Action == "" {
		return errors.New("command: missing action")
	}
	if c.Nonce == "" {
		nonce, err := randomNonce()
		if err != nil {
			return fmt.Errorf("command: nonce: %w", err)
		}
		c.Nonce = nonce
	}
	if c.Timestamp == 0 {
		c.Timestamp = time.Now().Unix()
	}
	enc, err := c.canonicalBytes()
	if err != nil {
		return err
	}
	c.Signature = ed25519.Sign(priv, enc)
	return nil
}

// Verify checks the Ed25519 signature against the provided public key and
// validates the timestamp is within the replay window of "now".
//
// It does NOT check the nonce against a replay store; that is the caller's
// responsibility (the Agent persists nonces separately).
func (c *Command) Verify(pub ed25519.PublicKey, now int64) error {
	if len(c.Signature) == 0 {
		return errors.New("command: missing signature")
	}
	enc, err := c.canonicalBytes()
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, enc, c.Signature) {
		return errors.New("command: invalid signature")
	}
	// Timestamp check.
	diff := now - c.Timestamp
	if diff < 0 {
		diff = -diff
	}
	if diff > ReplayWindow {
		return fmt.Errorf("command: timestamp out of replay window (%ds)", diff)
	}
	return nil
}

// canonicalBytes returns the deterministic JSON encoding of the Command
// without the Signature field.
func (c *Command) canonicalBytes() ([]byte, error) {
	// Build a map excluding Signature so the encoding is stable.
	m := map[string]any{
		"server_id":  c.ServerID,
		"command_id": c.CommandID,
		"action":     c.Action,
		"params":     c.Params,
		"nonce":      c.Nonce,
		"timestamp":  c.Timestamp,
		"key_id":     c.KeyID,
	}
	return json.Marshal(m) // json.Marshal sorts map keys alphabetically
}

// randomNonce returns a 16-byte random hex string (128 bits).
func randomNonce() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// NewCommandID returns a fresh, unique command ID (hex UUID-like).
func NewCommandID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
