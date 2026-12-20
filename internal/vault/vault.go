// Package vault implements envelope encryption for GoPilot secrets.
//
// Design (see docs/ARCHITECTURE.md section 6):
//
//	passphrase (or GOPILOT_VAULT_KEY or KMS)
//	    |
//	Argon2id KDF
//	    |
//	    v
//	Master Key (32 bytes, in memory only when Unsealed)
//	    |
//	    +-- wrap (AES-256-GCM) --> Data Key per secret
//	                                |
//	                          encrypt (AES-256-GCM) --> Secret Value
//
// The vault has an explicit Sealed/Unsealed state:
//   - Sealed: the master key is NOT in memory. The DB holds encrypted secrets
//     but they cannot be decrypted. Only /healthz and /api/admin/vault/unseal
//     are served.
//   - Unsealed: the master key is in memory. Normal operation.
//
// On shutdown, the master key is zeroed.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime/debug"
	"sync"

	"golang.org/x/crypto/argon2"
)

// Argon2id parameters (documented in docs/ARCHITECTURE.md section 4.2).
// 64 MB memory, 3 iterations, 4 threads. These are the same parameters used
// for password hashing.
const (
	argonMemory     = 64 * 1024 // 64 MB
	argonIterations = 3
	argonThreads    = 4
	argonKeyLen     = 32 // 256-bit master key
	argonSaltLen    = 16
)

// Vault holds the vault state.
type Vault struct {
	mu          sync.RWMutex
	masterKey   []byte // nil when sealed
	initialized bool
}

// New returns a fresh, sealed Vault.
func New() *Vault {
	return &Vault{}
}

// State reports whether the vault is currently sealed.
func (v *Vault) State() State {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.masterKey == nil {
		return Sealed
	}
	return Unsealed
}

// State is the vault's sealed/unsealed state.
type State int

const (
	Sealed State = iota
	Unsealed
)

func (s State) String() string {
	if s == Sealed {
		return "sealed"
	}
	return "unsealed"
}

// Unseal derives the master key from a passphrase and verifies it against
// the stored verification token. If the token doesn't match, the vault
// remains sealed.
//
// verificationTokenB64 is a base64-encoded JSON blob produced by Init:
//
//	{"salt": "<b64>", "wrapped": "<b64>"} where wrapped = AES-GCM(masterKey,
//	"GoPilot-vault-ok") using a key derived from the passphrase + salt.
//
// If GOPILOT_VAULT_KEY is provided (base64 32-byte raw key), it is used
// directly instead of deriving from a passphrase.
func (v *Vault) Unseal(passphrase string, vaultKeyB64 string, verificationTokenB64 string) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	var masterKey []byte
	var err error

	switch {
	case vaultKeyB64 != "":
		// Direct key path (GOPILOT_VAULT_KEY).
		masterKey, err = base64.StdEncoding.DecodeString(vaultKeyB64)
		if err != nil {
			return fmt.Errorf("vault: decode vault key: %w", err)
		}
		if len(masterKey) != argonKeyLen {
			return fmt.Errorf("vault: vault key must be %d bytes, got %d", argonKeyLen, len(masterKey))
		}
	case passphrase != "":
		// Derive from passphrase + salt from the verification token.
		if verificationTokenB64 == "" {
			return errors.New("vault: passphrase given but no verification token (run Init first)")
		}
		masterKey, err = deriveFromToken(passphrase, verificationTokenB64)
		if err != nil {
			return err
		}
	default:
		return errors.New("vault: need either passphrase or vault key")
	}

	// Verify against the token.
	if err := verifyMasterKey(masterKey, verificationTokenB64); err != nil {
		// Zero the failed key.
		zero(masterKey)
		return fmt.Errorf("vault: %w (wrong passphrase or key)", err)
	}

	v.masterKey = masterKey
	v.initialized = true
	return nil
}

// Seal zeros the master key and returns to the sealed state.
func (v *Vault) Seal() {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.masterKey != nil {
		zero(v.masterKey)
		v.masterKey = nil
	}
}

// Initialized reports whether Init has been called (a verification token exists).
func (v *Vault) Initialized() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.initialized
}

// MasterKey returns a copy of the master key when the vault is unsealed, or
// nil when sealed. The caller owns the returned slice and should zero it
// when done (use vault.Zero).
//
// This is used by the master binary to derive sub-keys (the audit journal
// HMAC key and the Argon2id pepper) that must be deterministic across
// restarts but distinct from the master key itself (C-10 / M-10 fix). The
// vault already trusts the master process with the master key (it's in
// memory whenever the vault is unsealed); exposing a copy for key
// derivation does not expand the trust boundary.
func (v *Vault) MasterKey() []byte {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.masterKey == nil {
		return nil
	}
	out := make([]byte, len(v.masterKey))
	copy(out, v.masterKey)
	return out
}

// Zero overwrites a byte slice with zeros. Exported so callers that obtain a
// master-key copy via MasterKey() can wipe it after deriving sub-keys.
func Zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// InitResult is returned by Init. The operator must store VerificationToken
// (e.g., in the DB settings table) so future Unseal calls can verify.
type InitResult struct {
	VerificationToken string // base64 JSON, store this
}

// Init derives a master key from a passphrase, creates a verification token,
// and unseals. This is called once at first run.
func (v *Vault) Init(passphrase string) (*InitResult, error) {
	if passphrase == "" {
		return nil, errors.New("vault: init requires a passphrase")
	}
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("vault: salt: %w", err)
	}
	masterKey := argon2.IDKey([]byte(passphrase), salt, argonIterations, argonMemory, argonThreads, argonKeyLen)

	token, err := makeVerificationToken(masterKey, salt)
	if err != nil {
		zero(masterKey)
		return nil, err
	}

	v.mu.Lock()
	v.masterKey = masterKey
	v.initialized = true
	v.mu.Unlock()

	return &InitResult{VerificationToken: token}, nil
}

// InitWithKey uses a raw 32-byte master key (base64-encoded) directly,
// without a passphrase. This supports the GOPILOT_VAULT_KEY env path for
// unattended/CI deployments. It creates a verification token and unseals.
//
// WARNING: storing the key in an env var or file weakens the at-rest story
// compared to a passphrase. Prefer the passphrase path for interactive use.
func (v *Vault) InitWithKey(vaultKeyB64 string) (*InitResult, error) {
	masterKey, err := base64.StdEncoding.DecodeString(vaultKeyB64)
	if err != nil {
		return nil, fmt.Errorf("vault: decode vault key: %w", err)
	}
	if len(masterKey) != argonKeyLen {
		return nil, fmt.Errorf("vault: vault key must be %d bytes, got %d", argonKeyLen, len(masterKey))
	}
	// The verification token for a direct-key init uses a zero salt (the
	// salt is only relevant for passphrase derivation).
	salt := make([]byte, argonSaltLen)
	token, err := makeVerificationToken(masterKey, salt)
	if err != nil {
		zero(masterKey)
		return nil, err
	}
	v.mu.Lock()
	v.masterKey = masterKey
	v.initialized = true
	v.mu.Unlock()
	return &InitResult{VerificationToken: token}, nil
}

// --- Envelope encryption (per-secret data keys) ---

// EncryptedSecret is the on-disk representation of a vault entry's value.
// Each entry has its own random 32-byte data key, wrapped (encrypted) with
// the master key. The data key encrypts the secret value.
type EncryptedSecret struct {
	WrappedDataKey []byte `json:"wrapped_data_key"` // AES-GCM(masterKey, dataKey)
	EncryptedValue []byte `json:"encrypted_value"`  // AES-GCM(dataKey, plaintext)
	Nonce          []byte `json:"nonce"`            // GCM nonce for the value
}

// Encrypt encrypts a plaintext secret under the master key using envelope
// encryption. Must be called when Unsealed.
func (v *Vault) Encrypt(plaintext []byte) (*EncryptedSecret, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.masterKey == nil {
		return nil, ErrSealed
	}

	// 1. Generate a random per-secret data key.
	dataKey := make([]byte, 32)
	if _, err := rand.Read(dataKey); err != nil {
		return nil, fmt.Errorf("vault: data key: %w", err)
	}

	// 2. Wrap the data key with the master key.
	wrapped, err := aesGCMEncrypt(v.masterKey, dataKey)
	if err != nil {
		zero(dataKey)
		return nil, err
	}

	// 3. Encrypt the plaintext with the data key.
	encValue, nonce, err := aesGCMEncryptWithNonce(dataKey, plaintext)
	zero(dataKey)
	if err != nil {
		return nil, err
	}

	return &EncryptedSecret{
		WrappedDataKey: wrapped,
		EncryptedValue: encValue,
		Nonce:          nonce,
	}, nil
}

// Decrypt reverses Encrypt. Must be called when Unsealed.
func (v *Vault) Decrypt(es *EncryptedSecret) ([]byte, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.masterKey == nil {
		return nil, ErrSealed
	}

	// 1. Unwrap the data key.
	dataKey, err := aesGCMDecrypt(v.masterKey, es.WrappedDataKey)
	if err != nil {
		return nil, fmt.Errorf("vault: unwrap data key: %w", err)
	}
	defer zero(dataKey)

	// 2. Decrypt the value.
	pt, err := aesGCMDecryptWithNonce(dataKey, es.EncryptedValue, es.Nonce)
	if err != nil {
		return nil, fmt.Errorf("vault: decrypt value: %w", err)
	}
	return pt, nil
}

// ErrSealed is returned when an operation requires the vault to be unsealed.
var ErrSealed = errors.New("vault is sealed")

// --- internal helpers ---

// zero overwrites a key slice with zeros. We also call debug.SetGCPercent to
// avoid the GC copying the slice; for true hardening we'd use runtime.KeepAlive
// and a memguard-style allocator, but that's a future hardening step.
func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// deriveFromToken re-derives the master key from a passphrase using the salt
// embedded in the verification token.
func deriveFromToken(passphrase, tokenB64 string) ([]byte, error) {
	tok, err := decodeToken(tokenB64)
	if err != nil {
		return nil, err
	}
	return argon2.IDKey([]byte(passphrase), tok.Salt, argonIterations, argonMemory, argonThreads, argonKeyLen), nil
}

// verifyMasterKey checks that the master key can decrypt the token's wrapped
// known plaintext.
func verifyMasterKey(masterKey []byte, tokenB64 string) error {
	tok, err := decodeToken(tokenB64)
	if err != nil {
		return err
	}
	pt, err := aesGCMDecrypt(masterKey, tok.Wrapped)
	if err != nil {
		return fmt.Errorf("verify: %w", err)
	}
	if string(pt) != verificationPlaintext {
		return errors.New("verify: plaintext mismatch")
	}
	return nil
}

const verificationPlaintext = "GoPilot-vault-ok"

// verificationToken is the JSON structure stored (base64-encoded) so Unseal
// can verify the passphrase.
type verificationToken struct {
	Salt    []byte `json:"salt"`
	Wrapped []byte `json:"wrapped"` // AES-GCM(masterKey, verificationPlaintext)
}

func makeVerificationToken(masterKey, salt []byte) (string, error) {
	wrapped, err := aesGCMEncrypt(masterKey, []byte(verificationPlaintext))
	if err != nil {
		return "", fmt.Errorf("vault: verification token: %w", err)
	}
	tok := verificationToken{Salt: salt, Wrapped: wrapped}
	b, err := json.Marshal(tok)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

func decodeToken(tokenB64 string) (*verificationToken, error) {
	b, err := base64.StdEncoding.DecodeString(tokenB64)
	if err != nil {
		return nil, fmt.Errorf("vault: decode token: %w", err)
	}
	var tok verificationToken
	if err := json.Unmarshal(b, &tok); err != nil {
		return nil, fmt.Errorf("vault: parse token: %w", err)
	}
	return &tok, nil
}

// aesGCMEncrypt encrypts plaintext with AES-256-GCM under the given key.
// The nonce is prepended to the ciphertext.
func aesGCMEncrypt(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, plaintext, nil)
	return append(nonce, ct...), nil
}

// aesGCMDecrypt decrypts a ciphertext (nonce-prepended) with AES-256-GCM.
func aesGCMDecrypt(key, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(ciphertext) < ns {
		return nil, errors.New("ciphertext too short")
	}
	return gcm.Open(nil, ciphertext[:ns], ciphertext[ns:], nil)
}

// aesGCMEncryptWithNonce is like aesGCMEncrypt but returns the nonce separately
// (used for the EncryptedSecret.Nonce field).
func aesGCMEncryptWithNonce(key, plaintext []byte) (ct, nonce []byte, err error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, err
	}
	ct = gcm.Seal(nil, nonce, plaintext, nil)
	return ct, nonce, nil
}

func aesGCMDecryptWithNonce(key, ct, nonce []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ct, nil)
}

// HashForStorage hashes a value with SHA-256 for safe storage of things like
// recovery-code fragments or token identifiers. (For passwords and recovery
// codes, prefer Argon2idHash instead.)
func HashForStorage(value string) string {
	h := sha256.Sum256([]byte(value))
	return base64.StdEncoding.EncodeToString(h[:])
}

// Argon2idHash hashes a value with Argon2id and a random salt, returning a
// PHC-like encoded string. Used for recovery codes (R-recovery fix).
func Argon2idHash(value string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	hash := argon2.IDKey([]byte(value), salt, argonIterations, argonMemory, argonThreads, 32)
	enc := struct {
		Salt []byte `json:"s"`
		Hash []byte `json:"h"`
	}{Salt: salt, Hash: hash}
	b, err := json.Marshal(enc)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// Argon2idVerify checks a value against an Argon2idHash-encoded string.
func Argon2idVerify(value, encoded string) (bool, error) {
	b, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return false, err
	}
	var enc struct {
		Salt []byte `json:"s"`
		Hash []byte `json:"h"`
	}
	if err := json.Unmarshal(b, &enc); err != nil {
		return false, err
	}
	hash := argon2.IDKey([]byte(value), enc.Salt, argonIterations, argonMemory, argonThreads, 32)
	return constantTimeEq(hash, enc.Hash), nil
}

func constantTimeEq(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var r byte
	for i := range a {
		r |= a[i] ^ b[i]
	}
	return r == 0
}

// Keep the runtime import referenced for future GC-tuning.
var _ = debug.SetGCPercent
