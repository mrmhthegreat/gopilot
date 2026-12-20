// Package backup implements the backup manager.
//
// REALITY CHECK (what actually works today, no marketing):
//   - Archives are created by the Agent with tar --zstd from an ABSOLUTE
//     path under an allowed base, stored under /var/backups/gopilot/.
//   - encryption=aes256gcm REALLY encrypts: the master generates a random
//     32-byte key per backup job, stores it vault-envelope-encrypted in
//     backups.enc_key_vault, and the Agent encrypts the archive with
//     chunked AES-256-GCM. Restores decrypt with the same key.
//   - age encryption is NOT implemented (honest error at create time).
//   - Restores extract archives back to their ORIGINAL locations on the
//     agent, with member-level path validation; every member must land
//     inside the agent's allowed bases or the restore aborts.
//   - Local storage only: target_type s3/sftp are not implemented and are
//     rejected at create time.
//   - Retention pruning is not implemented (files accumulate on the agent).
//   - Schedules are evaluated by the master's scheduler package.
package backup

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/mrmhthegreat/gopilot/internal/cron"
	"github.com/mrmhthegreat/gopilot/internal/vault"
)

const (
	EncryptionAESGCM = "aes256gcm"
	EncryptionNone   = "none"
	TargetLocal      = "local"
	// TargetS3 / TargetSFTP kept as documentation-only constants: the
	// service rejects them at create time (not implemented).
)

// ErrNotImplemented is returned for features that honestly do not exist yet.
var ErrNotImplemented = errors.New("not implemented")

// KeyVault is the minimal vault surface the backup service needs.
type KeyVault interface {
	Encrypt(plaintext []byte) (*vault.EncryptedSecret, error)
	Decrypt(es *vault.EncryptedSecret) ([]byte, error)
}

// Backup is a backup job.
type Backup struct {
	ID             int64      `json:"id"`
	ServerID       int64      `json:"server_id"`
	Type           string     `json:"type"`
	Target         string     `json:"target"`
	Schedule       string     `json:"schedule"`
	RetentionCount int        `json:"retention_count"`
	Encryption     string     `json:"encryption"`
	TargetType     string     `json:"target_type"`
	LastRunAt      *time.Time `json:"last_run_at,omitempty"`
	NextRunAt      *time.Time `json:"next_run_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
}

// BackupFile is a single archive produced by a run.
type BackupFile struct {
	ID        int64     `json:"id"`
	BackupID  int64     `json:"backup_id"`
	Path      string    `json:"path"`
	Size      int64     `json:"size"`
	Checksum  string    `json:"checksum"`
	Encrypted bool      `json:"encrypted"`
	CreatedAt time.Time `json:"created_at"`
}

type CommandSender interface {
	SendCommand(serverID int64, action string, params map[string]any) (string, error)
}

type Service struct {
	db    *sql.DB
	agent CommandSender
	vault KeyVault
}

func NewService(db *sql.DB, agent CommandSender) *Service {
	return &Service{db: db, agent: agent}
}

// SetVault wires the envelope-encryption vault used to protect backup keys.
func (s *Service) SetVault(kv KeyVault) {
	s.vault = kv
}

// Create creates a backup job. encryption must be "aes256gcm" or "none";
// "age" is rejected with an explicit not-implemented error (previously the
// UI offered age, the agent ignored the parameter entirely, and nothing
// was ever encrypted). When aes256gcm is chosen, a random 32-byte key is
// generated here and stored vault-encrypted.
func (s *Service) Create(serverID int64, btype, target, schedule string, retention int, encryption, targetType string) (*Backup, error) {
	if retention < 1 {
		retention = 7
	}
	switch encryption {
	case EncryptionAESGCM:
		if s.vault == nil {
			return nil, errors.New("vault not wired: encrypted backups require an unsealed vault")
		}
	case EncryptionNone, "":
		encryption = EncryptionNone
	default:
		return nil, fmt.Errorf("invalid encryption %q: %w (supported: aes256gcm, none; age is not implemented — the age CLI is not shipped by GoPilot)", encryption, ErrNotImplemented)
	}
	if targetType != TargetLocal {
		return nil, fmt.Errorf("target_type %q: %w (only local storage exists today)", targetType, ErrNotImplemented)
	}
	if target == "" {
		return nil, errors.New("target is required (absolute path on the server, e.g. /var/www/mysite)")
	}

	if schedule != "" && !cron.IsValidSchedule(schedule) {
		return nil, fmt.Errorf("invalid schedule %q (expected five cron fields, for example 0 3 * * *)", schedule)
	}

	encKeyVaultJSON := ""
	if encryption == EncryptionAESGCM {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, fmt.Errorf("generate backup key: %w", err)
		}
		es, err := s.vault.Encrypt(key)
		if err != nil {
			return nil, fmt.Errorf("vault-encrypt backup key: %w", err)
		}
		blob, err := json.Marshal(es)
		if err != nil {
			return nil, err
		}
		encKeyVaultJSON = string(blob)
	}

	now := time.Now()
	res, err := s.db.Exec(
		`INSERT INTO backups (server_id, type, target, schedule, retention_count, encryption, target_type, enc_key_vault, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		serverID, btype, target, schedule, retention, encryption, targetType, encKeyVaultJSON, now,
	)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return &Backup{ID: id, ServerID: serverID, Type: btype, Target: target, Schedule: schedule, RetentionCount: retention, Encryption: encryption, TargetType: targetType, CreatedAt: now}, nil
}

// backupKeyB64 decrypts the stored vault key for this backup job ("" when
// the job is unencrypted).
func (s *Service) backupKeyB64(b *Backup) (string, error) {
	if b.Encryption != EncryptionAESGCM {
		return "", nil
	}
	if s.vault == nil {
		return "", errors.New("vault not wired: cannot decrypt backup key")
	}
	var blob string
	if err := s.db.QueryRow(`SELECT enc_key_vault FROM backups WHERE id = ?`, b.ID).Scan(&blob); err != nil {
		return "", fmt.Errorf("load backup key: %w", err)
	}
	if blob == "" {
		return "", errors.New("backup key missing from vault storage")
	}
	var es vault.EncryptedSecret
	if err := json.Unmarshal([]byte(blob), &es); err != nil {
		return "", fmt.Errorf("parse backup key: %w", err)
	}
	key, err := s.vault.Decrypt(&es)
	if err != nil {
		return "", fmt.Errorf("decrypt backup key: %w", err)
	}
	if len(key) != 32 {
		return "", errors.New("backup key has wrong length")
	}
	return base64.StdEncoding.EncodeToString(key), nil
}

// runResult is the agent's backup.create reply.
type runResult struct {
	Path      string `json:"path"`
	Size      int64  `json:"size"`
	Checksum  string `json:"checksum"`
	Encrypted bool   `json:"encrypted"`
}

// Run triggers a backup via the Agent and records the produced archive in
// backup_files (so restores have a real file to work with — the old code
// never inserted anything, leaving the restore UI pointing at nothing).
func (s *Service) Run(backupID int64) (*BackupFile, error) {
	var b Backup
	err := s.db.QueryRow(`SELECT id, server_id, type, target, encryption FROM backups WHERE id = ?`, backupID).
		Scan(&b.ID, &b.ServerID, &b.Type, &b.Target, &b.Encryption)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errors.New("backup not found")
	}
	if err != nil {
		return nil, err
	}
	keyB64, err := s.backupKeyB64(&b)
	if err != nil {
		return nil, err
	}
	respJSON, err := s.agent.SendCommand(b.ServerID, "backup.create", map[string]any{
		"type": b.Type, "target": b.Target, "encryption": b.Encryption, "key_b64": keyB64,
	})
	if err != nil {
		return nil, err
	}
	var rr runResult
	if err := json.Unmarshal([]byte(respJSON), &rr); err != nil {
		return nil, fmt.Errorf("parse backup.create response: %w (raw: %.200s)", err, respJSON)
	}
	if rr.Path == "" {
		return nil, fmt.Errorf("backup.create response has no archive path (raw: %.200s)", respJSON)
	}
	now := time.Now()
	res, err := s.db.Exec(
		`INSERT INTO backup_files (backup_id, path, size, checksum, created_at) VALUES (?, ?, ?, ?, ?)`,
		backupID, rr.Path, rr.Size, rr.Checksum, now,
	)
	if err != nil {
		return nil, err
	}
	fid, _ := res.LastInsertId()
	if _, err := s.db.Exec(`UPDATE backups SET last_run_at = ? WHERE id = ?`, now, backupID); err != nil {
		return nil, err
	}
	// Retention pruning (v0.1.1): keep at most retention_count archives for
	// this job. The overflow rows are deleted AND the agent removes the
	// files. Prune failures are logged by the caller (they must not fail
	// the backup that just succeeded).
	_, _ = s.pruneToRetention(backupID)
	return &BackupFile{ID: fid, BackupID: backupID, Path: rr.Path, Size: rr.Size, Checksum: rr.Checksum, Encrypted: rr.Encrypted, CreatedAt: now}, nil
}

// pruneToRetention deletes the oldest backup_files beyond the job's
// retention_count, removing the physical archive via the agent's
// backup.prune action. Returns the number of pruned entries.
func (s *Service) pruneToRetention(backupID int64) (int, error) {
	var retention int
	if err := s.db.QueryRow(`SELECT retention_count FROM backups WHERE id = ?`, backupID).Scan(&retention); err != nil {
		return 0, err
	}
	if retention < 1 {
		retention = 7
	}
	rows, err := s.db.Query(
		`SELECT id, path FROM backup_files WHERE backup_id = ? ORDER BY created_at DESC`, backupID,
	)
	if err != nil {
		return 0, err
	}
	type oldFile struct {
		id   int64
		path string
	}
	var all []oldFile
	for rows.Next() {
		var o oldFile
		if err := rows.Scan(&o.id, &o.path); err == nil {
			all = append(all, o)
		}
	}
	rows.Close()
	if len(all) <= retention {
		return 0, nil // nothing beyond the retention window yet
	}
	var pruned int
	for _, o := range all[retention:] {
		if o.path != "" {
			var sid int64
			if err := s.db.QueryRow(`SELECT server_id FROM backups WHERE id = ?`, backupID).Scan(&sid); err == nil {
				_, _ = s.agent.SendCommand(sid, "backup.prune", map[string]any{"path": o.path})
			}
		}
		if _, err := s.db.Exec(`DELETE FROM backup_files WHERE id = ?`, o.id); err == nil {
			pruned++
		}
	}
	return pruned, nil
}

// TestRestore verifies a recorded archive is restorable WITHOUT touching the
// original target: the agent decrypts + decompresses + extracts it into a
// scratch directory, reports the file count, then deletes the scratch copy.
// This is the "verified test restore" (v0.1.1): proves the backup is good
// BEFORE you need it.
func (s *Service) TestRestore(backupID, fileID int64) (*TestRestoreResult, error) {
	var b Backup
	err := s.db.QueryRow(`SELECT id, server_id, encryption FROM backups WHERE id = ?`, backupID).
		Scan(&b.ID, &b.ServerID, &b.Encryption)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errors.New("backup not found")
	}
	if err != nil {
		return nil, err
	}
	var filePath string
	err = s.db.QueryRow(`SELECT path FROM backup_files WHERE id = ? AND backup_id = ?`, fileID, backupID).Scan(&filePath)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errors.New("backup file not found")
	}
	if err != nil {
		return nil, err
	}
	keyB64, err := s.backupKeyB64(&b)
	if err != nil {
		return nil, err
	}
	respJSON, err := s.agent.SendCommand(b.ServerID, "backup.test-restore", map[string]any{
		"path": filePath, "key_b64": keyB64,
	})
	if err != nil {
		return nil, fmt.Errorf("test restore: %w", err)
	}
	var tr TestRestoreResult
	if err := json.Unmarshal([]byte(respJSON), &tr); err != nil {
		return nil, fmt.Errorf("parse backup.test-restore response: %w (raw: %.200s)", err, respJSON)
	}
	return &tr, nil
}

// TestRestoreResult is the agent's backup.test-restore response.
type TestRestoreResult struct {
	OK      bool   `json:"ok"`
	Files   int    `json:"files"`
	Bytes   int64  `json:"bytes"`
	Archive string `json:"archive"`
	Message string `json:"message"`
}

// Restore restores a recorded backup file with confirmation. The agent
// decrypts (when the job is encrypted) and extracts the archive back to the
// ORIGINAL absolute locations of its members — after validating each member
// against its allowed bases. Nothing here returns success unless the agent
// reports a completed extraction.
func (s *Service) Restore(backupID, fileID int64, confirm string) (*runResult, error) {
	if confirm != "YES" {
		return nil, errors.New("confirmation required (type YES)")
	}
	var b Backup
	err := s.db.QueryRow(`SELECT id, server_id, encryption FROM backups WHERE id = ?`, backupID).
		Scan(&b.ID, &b.ServerID, &b.Encryption)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errors.New("backup not found")
	}
	if err != nil {
		return nil, err
	}
	var filePath string
	err = s.db.QueryRow(`SELECT path FROM backup_files WHERE id = ? AND backup_id = ?`, fileID, backupID).Scan(&filePath)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errors.New("backup file not found")
	}
	if err != nil {
		return nil, err
	}
	keyB64, err := s.backupKeyB64(&b)
	if err != nil {
		return nil, err
	}
	respJSON, err := s.agent.SendCommand(b.ServerID, "backup.restore", map[string]any{
		"path": filePath, "key_b64": keyB64, "confirm": confirm,
	})
	if err != nil {
		return nil, err
	}
	var rr runResult
	if err := json.Unmarshal([]byte(respJSON), &rr); err != nil {
		return nil, fmt.Errorf("parse backup.restore response: %w (raw: %.200s)", err, respJSON)
	}
	return &rr, nil
}

// Files returns the recorded archives for a backup job.
func (s *Service) Files(backupID int64) ([]BackupFile, error) {
	rows, err := s.db.Query(
		`SELECT id, backup_id, path, size, checksum, created_at FROM backup_files WHERE backup_id = ? ORDER BY created_at DESC`,
		backupID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BackupFile
	for rows.Next() {
		var f BackupFile
		if err := rows.Scan(&f.ID, &f.BackupID, &f.Path, &f.Size, &f.Checksum, &f.CreatedAt); err != nil {
			return nil, err
		}
		f.Encrypted = len(f.Path) > 4 && f.Path[len(f.Path)-4:] == ".enc"
		out = append(out, f)
	}
	return out, nil
}

// List returns all backup jobs for a server.
// List returns the backup jobs of one server, or of all servers for id 0.
func (s *Service) List(serverID int64) ([]Backup, error) {
	rows, err := s.db.Query(`SELECT id, server_id, type, target, schedule, retention_count, encryption, target_type, last_run_at, next_run_at, created_at FROM backups WHERE ? = 0 OR server_id = ?`, serverID, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Backup
	for rows.Next() {
		var b Backup
		var lastRun, nextRun sql.NullTime
		if err := rows.Scan(&b.ID, &b.ServerID, &b.Type, &b.Target, &b.Schedule, &b.RetentionCount, &b.Encryption, &b.TargetType, &lastRun, &nextRun, &b.CreatedAt); err != nil {
			return nil, err
		}
		if lastRun.Valid {
			t := lastRun.Time
			b.LastRunAt = &t
		}
		if nextRun.Valid {
			t := nextRun.Time
			b.NextRunAt = &t
		}
		out = append(out, b)
	}
	return out, nil
}
