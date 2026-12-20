package agent

// keys.go: the Agent's trusted set of Master command-signing keys, with
// rotation support (R-rot2).
//
// Before rotation support the Agent pinned ONE Ed25519 public key (from
// --master-pubkey / GOPILOT_MASTER_PUBKEY, written into /etc/gopilot/agent.env
// by the SSH bootstrapper) and verified every command against it, ignoring the
// command's key_id. The master now rotates its signing key:
//
//   - The pinned key remains the initial trust anchor. When its key_id is
//     known (GOPILOT_MASTER_KEY_ID in the env file) it is registered under
//     that ID; otherwise it is registered as the "" (legacy) entry.
//   - On key.rotate the master pushes {"new_pub_b64", "key_id"}, SIGNED BY
//     THE OLD KEY, to every connected agent. The agent verifies that
//     signature, adds the new key under its ID, and persists the whole set
//     to <dataDir>/trusted-master-pubkeys (JSON list of {key_id, pub_b64})
//     so the rotation survives restarts without re-enrollment.
//   - Verification: a command's key_id is looked up in the set. Unknown
//     key IDs are rejected unless the signature verifies against the legacy
//     pinned anchor (which covers old masters that never set key_id, and
//     agents enrolled before key IDs were propagated). An attacker cannot
//     exploit the fallback: their signature still has to verify against the
//     real master key.

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"

	"github.com/mrmhthegreat/gopilot/internal/proto"
)

// trustedKeysFile is the persisted trusted-key list, JSON array of
// {"key_id": ..., "pub_b64": ...} entries. Written atomically on rotation.
const trustedKeysFile = "trusted-master-pubkeys"

// trustedKeyEntry is one persisted trusted key.
type trustedKeyEntry struct {
	KeyID  string `json:"key_id"`
	PubB64 string `json:"pub_b64"`
}

// TrustedKeys is the Agent's set of trusted master signing keys. It is safe
// for concurrent use.
type TrustedKeys struct {
	mu     sync.RWMutex
	keys   map[string]ed25519.PublicKey // key_id -> public key ("" = legacy pinned key)
	legacy ed25519.PublicKey            // the pinned/env anchor (may be nil in tests)
	path   string                       // <dataDir>/trusted-master-pubkeys
	log    *slog.Logger
}

// NewTrustedKeys builds the trusted set from three sources, merged:
//
//  1. The pinned key from --master-pubkey / GOPILOT_MASTER_PUBKEY (mandatory
//     for the real agent; nil is allowed for tests that only use persisted
//     keys). It is registered under pinnedID when non-empty, and always kept
//     as the legacy fallback anchor.
//  2. The persisted <dataDir>/trusted-master-pubkeys file (prior rotations).
//  3. Entries added at runtime via ApplyRotation (key.rotate commands).
func NewTrustedKeys(dataDir string, pinned ed25519.PublicKey, pinnedID string, log *slog.Logger) (*TrustedKeys, error) {
	if log == nil {
		log = slog.Default()
	}
	tk := &TrustedKeys{
		keys:   map[string]ed25519.PublicKey{},
		legacy: pinned,
		path:   filepath.Join(dataDir, trustedKeysFile),
		log:    log,
	}
	if pinnedID != "" {
		tk.keys[pinnedID] = pinned
	}
	// Import persisted rotations.
	entries, err := tk.loadFile()
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		pub, err := decodePubB64(e.PubB64)
		if err != nil {
			log.Warn("trusted keys: skipping invalid persisted entry", "key_id", e.KeyID, "err", err)
			continue
		}
		tk.keys[e.KeyID] = pub
	}
	if len(tk.keys) == 0 && pinned == nil {
		return nil, errors.New("agent: no trusted master signing keys (no pinned key, no persisted key file)")
	}
	return tk, nil
}

// Verify checks a command's signature against the trusted key matching
// cmd.KeyID (see the file comment for the legacy fallback semantics).
func (tk *TrustedKeys) Verify(c *proto.Command, now int64) error {
	tk.mu.RLock()
	defer tk.mu.RUnlock()
	pub, ok := tk.keys[c.KeyID]
	if !ok {
		if len(tk.legacy) == 0 {
			return fmt.Errorf("agent: unknown signing key id %q", c.KeyID)
		}
		// Legacy fallback: verify against the pinned anchor. Old masters
		// never set key_id; agents enrolled before key IDs propagated know
		// the current master key only under "". The signature must still
		// verify against the real master key, so this is safe.
		pub = tk.legacy
	}
	return c.Verify(pub, now)
}

// ApplyRotation adds (or replaces) a trusted key and persists the whole set.
// Called from the command loop on a verified key.rotate command.
func (tk *TrustedKeys) ApplyRotation(newPubB64, keyID string) error {
	pub, err := decodePubB64(newPubB64)
	if err != nil {
		return fmt.Errorf("agent: key.rotate: %w", err)
	}
	if keyID == "" {
		return errors.New("agent: key.rotate: missing key_id")
	}
	tk.mu.Lock()
	tk.keys[keyID] = pub
	tk.mu.Unlock()
	if err := tk.persist(); err != nil {
		return fmt.Errorf("agent: key.rotate: persist trusted keys: %w", err)
	}
	tk.log.Info("trusted master signing key added", "key_id", keyID)
	return nil
}

// KeyIDs returns the sorted-ish list of trusted key IDs (testing/inspection).
func (tk *TrustedKeys) KeyIDs() []string {
	tk.mu.RLock()
	defer tk.mu.RUnlock()
	out := make([]string, 0, len(tk.keys))
	for id := range tk.keys {
		out = append(out, id)
	}
	return out
}

// loadFile reads the persisted trusted-key entries. Missing file => empty.
func (tk *TrustedKeys) loadFile() ([]trustedKeyEntry, error) {
	b, err := os.ReadFile(tk.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("agent: read %s: %w", tk.path, err)
	}
	var entries []trustedKeyEntry
	if err := json.Unmarshal(b, &entries); err != nil {
		// A corrupt file must not brick the agent: the pinned env key still
		// works. Log and ignore the file.
		tk.log.Warn("trusted keys file is corrupt; ignoring it (pinned key still active)", "path", tk.path, "err", err)
		return nil, nil
	}
	return entries, nil
}

// persist atomically writes the trusted-key set (excluding the legacy ""
// entry, which is re-imported from the env on every start).
func (tk *TrustedKeys) persist() error {
	tk.mu.RLock()
	entries := make([]trustedKeyEntry, 0, len(tk.keys))
	for id, pub := range tk.keys {
		if id == "" {
			continue
		}
		entries = append(entries, trustedKeyEntry{KeyID: id, PubB64: base64.StdEncoding.EncodeToString(pub)})
	}
	tk.mu.RUnlock()
	b, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return err
	}
	// atomicReplaceFile lives in agent.go (R-rot cert rotation) and is reused
	// here so a crash never leaves a half-written trust file.
	return atomicReplaceFile(tk.path, b, 0600)
}

// decodePubB64 decodes a base64 Ed25519 public key (exactly 32 bytes).
func decodePubB64(b64 string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("bad base64 public key: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key must be exactly %d bytes (Ed25519), got %d", ed25519.PublicKeySize, len(raw))
	}
	return ed25519.PublicKey(raw), nil
}
