package main

// helpers.go: small utilities for the master binary.

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"github.com/mrmhthegreat/gopilot/internal/agenthub"
	"github.com/mrmhthegreat/gopilot/internal/audit"
	"github.com/mrmhthegreat/gopilot/internal/auth"
	"github.com/mrmhthegreat/gopilot/internal/ca"
	"github.com/mrmhthegreat/gopilot/internal/proto"
	"github.com/mrmhthegreat/gopilot/internal/server"
	"github.com/mrmhthegreat/gopilot/internal/signing"
	"github.com/mrmhthegreat/gopilot/internal/vault"
)

// --- Master identity helpers ---

// certFingerprint returns the SHA-256 fingerprint (lowercase hex) of the
// certificate's raw DER bytes. Agents pin this value via
// GOPILOT_MASTER_FINGERPRINT so they can verify the master's TLS cert even
// though it is signed by the internal CA. Returns "" only if the cert
// cannot be parsed.
func certFingerprint(cert tls.Certificate) string {
	leaf := cert.Leaf
	if leaf == nil && len(cert.Certificate) > 0 {
		if parsed, err := x509.ParseCertificate(cert.Certificate[0]); err == nil {
			leaf = parsed
		}
	}
	if leaf == nil {
		return ""
	}
	sum := sha256.Sum256(leaf.Raw)
	return hex.EncodeToString(sum[:])
}

// certFingerprintPEM returns the SHA-256 (hex) of the FIRST certificate in
// a PEM bundle — used for the CA fingerprint (the pin agents now use).
func certFingerprintPEM(pemBytes []byte) (string, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return "", errors.New("no PEM certificate found")
	}
	der, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der.Raw)
	return hex.EncodeToString(sum[:]), nil
}

// storeSetting upserts a settings key/value row. Used for
// master_cert_fingerprint and master_signing_pubkey so the API can serve
// the master identity without handlers holding crypto material.
func storeSetting(database *sql.DB, key, value string) error {
	_, err := database.Exec(
		`INSERT OR REPLACE INTO settings (key, value, updated_at) VALUES (?, ?, ?)`,
		key, value, time.Now(),
	)
	return err
}

// hubCommandAdapter bridges the AgentHub to the nginx/ssl CommandSender
// interface. It looks up the server's UUID from the DB, builds a
// proto.Command, and sends it via the hub.
type hubCommandAdapter struct {
	hub *agenthub.Hub
	db  *sql.DB
}

func newCmdAdapter(hub *agenthub.Hub) *hubCommandAdapter {
	return &hubCommandAdapter{hub: hub, db: hub.DB()}
}

// The adapter also serves as the terminal WS handler's typed-command sender
// (server.AgentCommander): terminal.start/input/resize/kill ride the same
// signed + mTLS agent channel as every other action.
var _ server.AgentCommander = (*hubCommandAdapter)(nil)

// commandTimeout returns how long to wait for an Agent's reply. Builds,
// package installs and backups routinely take minutes; everything else should
// answer quickly.
func commandTimeout(action string, params map[string]any) time.Duration {
	switch action {
	case "git.clone", "pip.install", "npm.install", "npm.build", "cargo.build",
		"go.build", "composer.install", "docker.pull", "docker.build", "db.install":
		return 30 * time.Minute
	case "backup.create", "backup.restore", "backup.test-restore":
		return 60 * time.Minute
	case "file.extract", "file.git-pull", "docker.run", "docker.scan":
		return 10 * time.Minute
	case "ssl.issue", "ssl.renew", "security.fail2ban", "security.auto-updates", "security.ufw":
		return 5 * time.Minute
	case "keepalive.run":
		if minutes, ok := params["duration_minutes"].(int); ok && minutes > 0 {
			return time.Duration(minutes)*time.Minute + 2*time.Minute
		}
		return 32 * time.Minute
	default:
		return 30 * time.Second
	}
}

// SendCommand implements nginx.CommandSender and ssl.CommandSender.
func (a *hubCommandAdapter) SendCommand(serverID int64, action string, params map[string]any) (string, error) {
	var serverUUID string
	err := a.db.QueryRow(`SELECT uuid FROM servers WHERE id = ?`, serverID).Scan(&serverUUID)
	if err != nil {
		return "", fmt.Errorf("lookup server %d: %w", serverID, err)
	}
	cmd := &proto.Command{
		ServerID:  serverUUID,
		CommandID: proto.NewCommandID(),
		Action:    action,
		Params:    params,
	}
	resp, err := a.hub.Send(serverUUID, cmd, commandTimeout(action, params))
	if err != nil {
		return "", err
	}
	if !resp.OK {
		return "", errors.New(resp.Error)
	}
	out, _ := json.Marshal(resp.Result)
	return string(out), nil
}

// x509MarshalPKCS8 marshals any PKCS#8-capable private key (Ed25519 for
// JWT/signing keys, ECDSA for the CA and master TLS key) to PEM.
func x509MarshalPKCS8(key any) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshal private key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// maybePrintSetupToken checks if any admin exists. If not, it generates a
// one-time setup token, writes it to <data_dir>/setup-token (mode 0600), and
// prints ONLY the file path to stdout — never the token value itself.
//
// H-18 fix: the previous implementation echoed the literal token value in a
// curl command on stdout, which leaks it to shell history, terminal scroll-
// back, container logs, and any process supervisor capturing stdout. The
// operator is now instructed to `cat` the token file locally.
func maybePrintSetupToken(authSvc *auth.Service, database *sql.DB, dataDir string, logger *slog.Logger) error {
	adminExists, err := authSvc.AdminExists()
	if err != nil {
		return fmt.Errorf("check admin: %w", err)
	}
	if adminExists {
		return nil
	}
	token, err := authSvc.GenerateSetupToken()
	if err != nil {
		return fmt.Errorf("generate setup token: %w", err)
	}
	tokenPath := filepath.Join(dataDir, "setup-token")
	if err := os.WriteFile(tokenPath, []byte(token+"\n"), 0600); err != nil {
		return fmt.Errorf("write setup token file: %w", err)
	}
	// H-18 fix: do NOT print the token value. Only print the path and
	// instructions to read it locally.
	fmt.Printf("\n=== GoPilot first-run setup ===\n")
	fmt.Printf("A one-time setup token has been written to:\n  %s\n", tokenPath)
	fmt.Printf("(mode 0600, readable only by this user.)\n\n")
	fmt.Printf("Open the web UI (port 8443) and create the first admin with this token.\n")
	fmt.Printf("It is valid for 15 minutes. Restart the Master to get a new one.\n\n")
	logger.Info("first-run setup token generated", "path", tokenPath)
	return nil
}

// --- Command-signing keys with rotation (R-rot2) ---
//
// The single sign key in the master_keys blob is the FALLBACK for the
// initial key only. The live key set is the signing_keys TABLE (migration
// 000013): on startup, if the table is empty, the blob's sign key is imported
// as key_id "sign-key-1"; then every active row is vault-decrypted into a
// rotation-aware agenthub.CommandSigner. The NEWEST active key signs new
// commands; POST /api/admin/signing-keys/rotate (rotation_handlers.go)
// generates a new key, persists it, pushes key.rotate to live agents (signed
// by the old key), and flips the signer's newest pointer.

// loadOrCreateSigningKeys returns a rotation-aware CommandSigner backed by
// the signing_keys table. legacySignPriv is the sign key from the
// master_keys blob (loadOrCreateMasterKeys) and is only used to seed the
// table on the first start after migration 000013.
func loadOrCreateSigningKeys(v *vault.Vault, database *sql.DB, legacySignPriv ed25519.PrivateKey, logger *slog.Logger) (*agenthub.CommandSigner, error) {
	if err := signing.EnsureInitialKey(database, v, legacySignPriv, logger); err != nil {
		return nil, fmt.Errorf("ensure initial signing key: %w", err)
	}
	keys, err := signing.LoadActive(database, v)
	if err != nil {
		return nil, fmt.Errorf("load signing keys: %w", err)
	}
	if len(keys) == 0 {
		return nil, errors.New("no active command-signing keys")
	}
	signer := &agenthub.CommandSigner{}
	for _, k := range keys {
		signer.AddKey(k.Priv, k.KeyID, k.CreatedAt)
	}
	logger.Info("command-signing keys loaded", "count", len(keys), "newest_key_id", signer.NewestKeyID())
	return signer, nil
}

// --- Master keys persistence (CRYPTO-1/2/3 + C-01 fix) ---
//
// The CA private key, the JWT signing key, and the command-signing key used
// to be regenerated on every start. That broke: existing agent client certs
// (signed by the old CA), existing JWTs (issued by the old signing key), and
// any pending command signatures. They are now persisted to the settings
// table under key "master_keys_encrypted" as a vault-encrypted JSON blob.

// masterKeysBlob is the JSON structure persisted (vault-encrypted) in the
// settings table. All fields are base64-encoded:
//   - ca_priv:  PKCS#8 PEM-encoded CA Ed25519 private key
//   - ca_cert:  PEM-encoded self-signed CA certificate
//   - jwt_priv: raw Ed25519 private key (64 bytes)
//   - sign_priv: raw Ed25519 private key (64 bytes)
type masterKeysBlob struct {
	CAPriv   string `json:"ca_priv"`
	CACert   string `json:"ca_cert"`
	JWTPriv  string `json:"jwt_priv"`
	SignPriv string `json:"sign_priv"`
}

// loadOrCreateMasterKeys loads the CA, JWT, and command-signing keys from the
// vault-encrypted "master_keys_encrypted" settings entry. On first run (the
// entry is missing), it generates fresh keys, vault-encrypts them, stores the
// blob, and returns the freshly generated keys. On subsequent runs, the keys
// are decrypted and reconstructed so existing certs/tokens/signatures remain
// valid across restarts.
func loadOrCreateMasterKeys(v *vault.Vault, database *sql.DB, logger *slog.Logger) (*ca.CA, ed25519.PrivateKey, ed25519.PrivateKey, error) {
	var encJSON string
	err := database.QueryRow(`SELECT value FROM settings WHERE key = 'master_keys_encrypted'`).Scan(&encJSON)
	switch {
	case err == nil:
		// Existing entry: vault-decrypt and reconstruct.
		var es vault.EncryptedSecret
		if err := json.Unmarshal([]byte(encJSON), &es); err != nil {
			return nil, nil, nil, fmt.Errorf("parse master_keys envelope: %w", err)
		}
		pt, err := v.Decrypt(&es)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("decrypt master_keys: %w", err)
		}
		var blob masterKeysBlob
		if err := json.Unmarshal(pt, &blob); err != nil {
			return nil, nil, nil, fmt.Errorf("parse master_keys: %w", err)
		}
		caPrivPEM, err := base64.StdEncoding.DecodeString(blob.CAPriv)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("decode ca_priv: %w", err)
		}
		caCertPEM, err := base64.StdEncoding.DecodeString(blob.CACert)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("decode ca_cert: %w", err)
		}
		caInst, err := ca.NewFromPEM(caPrivPEM, caCertPEM)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("ca from pem: %w", err)
		}
		jwtRaw, err := base64.StdEncoding.DecodeString(blob.JWTPriv)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("decode jwt_priv: %w", err)
		}
		signRaw, err := base64.StdEncoding.DecodeString(blob.SignPriv)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("decode sign_priv: %w", err)
		}
		logger.Info("master keys loaded from vault (persisted)")
		return caInst, ed25519.PrivateKey(jwtRaw), ed25519.PrivateKey(signRaw), nil

	case errors.Is(err, sql.ErrNoRows):
		// First run: generate fresh keys and persist them.
		caInst, err := ca.New()
		if err != nil {
			return nil, nil, nil, fmt.Errorf("ca: %w", err)
		}
		_, jwtPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("jwt key: %w", err)
		}
		_, signPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("signing key: %w", err)
		}
		caPrivPEM, err := x509MarshalPKCS8(caInst.PrivateKey())
		if err != nil {
			return nil, nil, nil, fmt.Errorf("marshal ca key: %w", err)
		}
		blob := masterKeysBlob{
			CAPriv:   base64.StdEncoding.EncodeToString(caPrivPEM),
			CACert:   base64.StdEncoding.EncodeToString(caInst.CertPEM()),
			JWTPriv:  base64.StdEncoding.EncodeToString(jwtPriv),
			SignPriv: base64.StdEncoding.EncodeToString(signPriv),
		}
		pt, err := json.Marshal(blob)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("marshal master_keys: %w", err)
		}
		es, err := v.Encrypt(pt)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("encrypt master_keys: %w", err)
		}
		encJSONBytes, err := json.Marshal(es)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("encode master_keys envelope: %w", err)
		}
		_, err = database.Exec(
			`INSERT OR REPLACE INTO settings (key, value, updated_at) VALUES ('master_keys_encrypted', ?, ?)`,
			string(encJSONBytes), time.Now(),
		)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("store master_keys: %w", err)
		}
		logger.Info("master keys generated and persisted to vault (first run)")
		return caInst, jwtPriv, signPriv, nil

	default:
		return nil, nil, nil, fmt.Errorf("load master_keys: %w", err)
	}
}

// --- TOTP encryptor adapter (C-12 fix) ---

// vaultTOTPEncryptor adapts the vault's envelope encryption to the
// auth.totpEncryptor interface. The auth package expects an Encrypt that
// returns (ciphertext, nonce, wrappedKey) and a Decrypt that takes them back;
// the vault's Encrypt returns a struct with the same three fields, so the
// adapter is a thin shim.
type vaultTOTPEncryptor struct {
	v *vault.Vault
}

func newVaultTOTPEncryptor(v *vault.Vault) *vaultTOTPEncryptor {
	return &vaultTOTPEncryptor{v: v}
}

// Encrypt implements auth.totpEncryptor.
func (a *vaultTOTPEncryptor) Encrypt(plaintext []byte) (ct, nonce, wrappedKey []byte, err error) {
	es, err := a.v.Encrypt(plaintext)
	if err != nil {
		return nil, nil, nil, err
	}
	return es.EncryptedValue, es.Nonce, es.WrappedDataKey, nil
}

// Decrypt implements auth.totpEncryptor.
func (a *vaultTOTPEncryptor) Decrypt(ct, nonce, wrappedKey []byte) ([]byte, error) {
	es := &vault.EncryptedSecret{
		WrappedDataKey: wrappedKey,
		EncryptedValue: ct,
		Nonce:          nonce,
	}
	return a.v.Decrypt(es)
}

// vaultEnvCipher adapts the vault's envelope encryption to the
// deploy.EnvCipher interface (project env vars + deploy keys). The sealed
// string format is the same JSON envelope used for TOTP secrets and webhook
// secrets: {"ct": b64, "n": b64, "wk": b64}.
type vaultEnvCipher struct {
	v *vault.Vault
}

func newVaultEnvCipher(v *vault.Vault) *vaultEnvCipher {
	return &vaultEnvCipher{v: v}
}

// Seal implements deploy.EnvCipher.
func (a *vaultEnvCipher) Seal(plaintext string) (string, error) {
	es, err := a.v.Encrypt([]byte(plaintext))
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(map[string][]byte{"ct": es.EncryptedValue, "n": es.Nonce, "wk": es.WrappedDataKey})
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// Open implements deploy.EnvCipher.
func (a *vaultEnvCipher) Open(sealed string) (string, error) {
	var raw struct {
		Ct []byte `json:"ct"`
		N  []byte `json:"n"`
		Wk []byte `json:"wk"`
	}
	if err := json.Unmarshal([]byte(sealed), &raw); err != nil {
		return "", fmt.Errorf("parse envelope: %w", err)
	}
	pt, err := a.v.Decrypt(&vault.EncryptedSecret{
		WrappedDataKey: raw.Wk,
		EncryptedValue: raw.Ct,
		Nonce:          raw.N,
	})
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

// --- Sub-key derivation from the vault master key (C-10 / M-10 fix) ---
//
// The audit journal HMAC key and the Argon2id pepper must be deterministic
// across restarts (so old audit entries remain verifiable and old password
// hashes remain checkable) but distinct from the master key and from each
// other (domain separation). We use HKDF-Expand-Only (RFC 5869 §2.3) with
// the master key as the PRK: the master key is already a uniform 32-byte
// key, so the Extract step is unnecessary. Single-block expansion (L=32 <=
// 255) is one HMAC invocation.

// hkdfExpandSingle returns HKDF-Expand(prk, info, 32) as a single HMAC block.
func hkdfExpandSingle(prk []byte, info string) []byte {
	mac := hmac.New(sha256.New, prk)
	mac.Write([]byte(info))
	mac.Write([]byte{0x01}) // counter for the first (and only) block
	return mac.Sum(nil)
}

// deriveAuditHMACKey derives the audit journal's HMAC key from the vault
// master key. Domain-separated via the info string "audit-journal".
func deriveAuditHMACKey(masterKey []byte) []byte {
	return hkdfExpandSingle(masterKey, "audit-journal")
}

// derivePepper derives the Argon2id password pepper from the vault master
// key. Domain-separated via the info string "argon2id-pepper".
func derivePepper(masterKey []byte) []byte {
	return hkdfExpandSingle(masterKey, "argon2id-pepper")
}

// deriveAuthPepper fetches a copy of the vault master key, derives the
// Argon2id pepper, and zeroes the master-key copy. Returns nil if the vault
// is sealed (auth.New handles nil pepper by skipping the pepper step).
func deriveAuthPepper(v *vault.Vault) []byte {
	mk := v.MasterKey()
	if mk == nil {
		return nil
	}
	defer vault.Zero(mk)
	return derivePepper(mk)
}

// --- Audit journal (C-10 fix) ---

// dbAuditStorer is a database/sql-backed implementation of audit.Storer. It
// maps the audit.Entry struct onto the `audit_entries` table created in
// migration 000001_init.up.sql (columns: seq, prev_hash, hash, who, when_ts,
// what, server_id, source_ip, result). The table has append-only triggers
// that block UPDATE and DELETE.
type dbAuditStorer struct {
	db *sql.DB
}

func newDBAuditStorer(db *sql.DB) *dbAuditStorer {
	return &dbAuditStorer{db: db}
}

// AppendEntry implements audit.Storer.
func (s *dbAuditStorer) AppendEntry(e *audit.Entry) error {
	_, err := s.db.Exec(
		`INSERT INTO audit_entries (seq, prev_hash, hash, who, when_ts, what, server_id, source_ip, result)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.Seq, e.PrevHash, e.Hash, e.Who, e.When, e.What, e.ServerID, e.SourceIP, e.Result,
	)
	return err
}

// LastEntry implements audit.Storer. Returns (nil, nil) when the table is
// empty so the journal treats the next Record() as the chain genesis.
func (s *dbAuditStorer) LastEntry() (*audit.Entry, error) {
	var e audit.Entry
	var serverID sql.NullInt64
	err := s.db.QueryRow(
		`SELECT seq, prev_hash, hash, who, when_ts, what, server_id, source_ip, result
                 FROM audit_entries ORDER BY seq DESC LIMIT 1`,
	).Scan(&e.Seq, &e.PrevHash, &e.Hash, &e.Who, &e.When, &e.What, &serverID, &e.SourceIP, &e.Result)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if serverID.Valid {
		id := serverID.Int64
		e.ServerID = &id
	}
	return &e, nil
}

// AllEntries implements audit.Storer. Returns entries in ascending seq order
// for chain verification.
func (s *dbAuditStorer) AllEntries() ([]audit.Entry, error) {
	rows, err := s.db.Query(
		`SELECT seq, prev_hash, hash, who, when_ts, what, server_id, source_ip, result
                 FROM audit_entries ORDER BY seq ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []audit.Entry
	for rows.Next() {
		var e audit.Entry
		var serverID sql.NullInt64
		if err := rows.Scan(&e.Seq, &e.PrevHash, &e.Hash, &e.Who, &e.When, &e.What, &serverID, &e.SourceIP, &e.Result); err != nil {
			return nil, err
		}
		if serverID.Valid {
			id := serverID.Int64
			e.ServerID = &id
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// newAuditJournal constructs an audit.Journal backed by the database, with
// the HMAC key derived from the vault master key (C-10 fix). Returns an error
// if the vault is sealed (the master key is required for HMAC-key derivation;
// an unsealed-only journal is the correct behavior since sealed mode serves
// only /healthz and the unseal endpoint).
func newAuditJournal(database *sql.DB, v *vault.Vault) (*audit.Journal, error) {
	mk := v.MasterKey()
	if mk == nil {
		return nil, errors.New("vault sealed; cannot derive audit HMAC key")
	}
	defer vault.Zero(mk)
	hmacKey := deriveAuditHMACKey(mk)
	storer := newDBAuditStorer(database)
	return audit.New(storer, hmacKey), nil
}

var _ = big.NewInt
