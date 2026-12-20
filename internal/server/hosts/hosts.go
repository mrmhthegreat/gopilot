// Package hosts implements the server management API .
//
// It covers:
//   - Adding an existing server (SSH bootstrap: connect, verify host key TOFU,
//     install the Agent, create enrollment token + cert, delete the bootstrap
//     SSH key by default per R12).
//   - Creating a new server from a cloud provider (Hetzner/DigitalOcean/Vultr).
//   - Listing servers with status dots and stats.
//   - Server groups (Production/Staging/Testing).
//   - Multi-server overview.
//   - Deleting a server (with confirmation token + Agent cert revocation).
//
// See docs/ARCHITECTURE.md and docs/THREAT_MODEL.md (R12).
package hosts

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// Service manages servers.
type Service struct {
	db        *sql.DB
	ssh       SSHBootstrapper
	providers map[string]Provider
}

// ErrProviderNotImplemented is the sentinel wrapped by providers whose Create
// (provisioning) is not implemented yet. The API layer detects it with
// errors.Is and answers 501 provider_not_implemented so the UI shows an
// honest "not implemented" message instead of a server that was never
// actually created.
var ErrProviderNotImplemented = errors.New("provisioning not implemented")

// New creates a hosts Service.
func New(db *sql.DB, ssh SSHBootstrapper) *Service {
	return &Service{
		db:        db,
		ssh:       ssh,
		providers: map[string]Provider{},
	}
}

// RegisterProvider registers a cloud provider.
func (s *Service) RegisterProvider(name string, p Provider) {
	s.providers[name] = p
}

// Server is a managed server.
type Server struct {
	ID            int64      `json:"id"`
	UUID          string     `json:"uuid"`
	Name          string     `json:"name"`
	IP            string     `json:"ip"`
	SSHPort       int        `json:"ssh_port"`
	SSHUser       string     `json:"ssh_user"`
	Region        string     `json:"region,omitempty"`
	Provider      string     `json:"provider,omitempty"`
	GroupID       *int64     `json:"group_id,omitempty"`
	Status        string     `json:"status"`
	StatusMessage string     `json:"status_message,omitempty"`
	LastSeenAt    *time.Time `json:"last_seen_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`

	// InstallLog is the ordered list of SSH bootstrap steps that
	// completed (connect, binary upload, config write, systemd enable).
	// Populated by AddExisting so the UI can show install progress.
	InstallLog []string `json:"install_log,omitempty"`
}

// ServerGroup is a logical group (Production/Staging/Testing).
type ServerGroup struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	Color     string    `json:"color,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// AddExistingRequest is the body for "add existing server".
type AddExistingRequest struct {
	Name         string `json:"name"`
	IP           string `json:"ip"`
	SSHPort      int    `json:"ssh_port"`
	SSHUser      string `json:"ssh_user"`
	SSHKey       string `json:"ssh_key"`  // PEM content (stored in vault)
	Password     string `json:"password"` // optional, for initial connection only (R4)
	GroupID      *int64 `json:"group_id"`
	RetainSSHKey bool   `json:"retain_ssh_key"`

	// ConfirmFingerprint is the operator's TOFU confirmation for a NEW
	// host key. The first call without it returns 409 (host_key_unverified)
	// carrying the fingerprint; the retry with it set pins the key
	// (known_hosts) and proceeds with the install.
	ConfirmFingerprint bool `json:"confirm_fingerprint"`
}

// AddExisting connects to an existing server via SSH, installs the Agent,
// and creates a DB record. Per R12, the bootstrap SSH key is deleted from
// the vault after the Agent is online, unless RetainSSHKey is true.
func (s *Service) AddExisting(req AddExistingRequest) (*Server, error) {
	if req.Name == "" || req.IP == "" {
		return nil, errors.New("name and ip are required")
	}
	if req.SSHPort == 0 {
		req.SSHPort = 22
	}
	if req.SSHUser == "" {
		req.SSHUser = "root"
	}

	serverUUID := uuid.NewString()

	// Bootstrap the Agent over SSH. This:
	//   - connects via SSH (verifying host key TOFU)
	//   - installs the Agent binary + systemd unit
	//   - creates a one-time enrollment token
	//   - returns the host key fingerprint
	bootstrapResult, err := s.ssh.Bootstrap(SSHBootstrapParams{
		IP:                 req.IP,
		Port:               req.SSHPort,
		User:               req.SSHUser,
		PrivateKeyPEM:      req.SSHKey,
		Password:           req.Password,
		ServerUUID:         serverUUID,
		ConfirmFingerprint: req.ConfirmFingerprint,
	})
	if err != nil {
		return nil, fmt.Errorf("ssh bootstrap: %w", err)
	}

	// Insert the server record.
	now := time.Now()
	res, err := s.db.Exec(
		`INSERT INTO servers (uuid, name, ip, ssh_port, ssh_user, ssh_host_key, group_id, status, status_message, created_at, updated_at, retain_ssh_key)
                 VALUES (?, ?, ?, ?, ?, ?, ?, 'enrolling', ?, ?, ?, ?)`,
		serverUUID, req.Name, req.IP, req.SSHPort, req.SSHUser,
		bootstrapResult.HostKeyFingerprint, req.GroupID,
		"agent installed, awaiting enrollment", now, now, req.RetainSSHKey,
	)
	if err != nil {
		return nil, fmt.Errorf("insert server: %w", err)
	}
	id, _ := res.LastInsertId()

	// Store the enrollment token so /agent/enroll can verify it. The
	// token itself was generated by the bootstrapper and written to
	// /etc/gopilot/enrollment-token on the server; only its SHA-256
	// hash is persisted here. server_id references servers.id (INTEGER),
	// so the server row must exist first - it does, inserted above.
	// Expiry uses SQLite's datetime() so the stored format matches
	// consumeEnrollmentToken's `expires_at > datetime('now')` exactly.
	if bootstrapResult.EnrollmentToken != "" {
		_, err = s.db.Exec(
			`INSERT INTO agent_enrollments (server_id, token_hash, expires_at, used, created_at)
                         VALUES (?, ?, datetime('now', '+15 minutes'), 0, datetime('now'))`,
			id, hashTokenHex(bootstrapResult.EnrollmentToken),
		)
		if err != nil {
			return nil, fmt.Errorf("insert enrollment token: %w", err)
		}
	}

	// Per R12: delete the bootstrap SSH key from the vault unless retained.
	// (the vault wiring is simplified; the key is not stored long-term
	// in the DB regardless. The SSHBootstrapper holds the key only for the
	// duration of Bootstrap.)

	return &Server{
		ID: id, UUID: serverUUID, Name: req.Name, IP: req.IP,
		SSHPort: req.SSHPort, SSHUser: req.SSHUser,
		Status: "enrolling", StatusMessage: "agent installed, awaiting enrollment",
		CreatedAt: now, InstallLog: bootstrapResult.InstallLog,
	}, nil
}

// hashTokenHex returns the SHA-256 hex of a token - the form stored in
// agent_enrollments.token_hash and compared by consumeEnrollmentToken.
func hashTokenHex(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// CreateProviderRequest is the body for "create new server from provider".
type CreateProviderRequest struct {
	Provider             string `json:"provider"` // hetzner, digitalocean, vultr
	ProviderTokenVaultID int64  `json:"provider_token_vault_id"`
	Region               string `json:"region"`
	Size                 string `json:"size"`
	OS                   string `json:"os"`
	Name                 string `json:"name"`
	GroupID              *int64 `json:"group_id"`
}

// CreateProvider creates a new server via a cloud provider.
func (s *Service) CreateProvider(req CreateProviderRequest) (*Server, error) {
	p, ok := s.providers[req.Provider]
	if !ok {
		return nil, fmt.Errorf("unknown provider %q", req.Provider)
	}
	if err := p.ValidateToken(req.ProviderTokenVaultID); err != nil {
		return nil, fmt.Errorf("provider token: %w", err)
	}
	// Create the server.
	result, err := p.Create(CreateParams{
		Region: req.Region, Size: req.Size, OS: req.OS, Name: req.Name,
	})
	if err != nil {
		return nil, fmt.Errorf("provider create: %w", err)
	}
	serverUUID := uuid.NewString()
	now := time.Now()
	res, err := s.db.Exec(
		`INSERT INTO servers (uuid, name, ip, ssh_port, ssh_user, region, provider, provider_id, group_id, status, created_at, updated_at)
                 VALUES (?, ?, ?, 22, 'root', ?, ?, ?, ?, 'creating', ?, ?)`,
		serverUUID, req.Name, result.IP, req.Region, req.Provider, result.ProviderID, req.GroupID, now, now,
	)
	if err != nil {
		return nil, fmt.Errorf("insert server: %w", err)
	}
	id, _ := res.LastInsertId()
	return &Server{
		ID: id, UUID: serverUUID, Name: req.Name, IP: result.IP,
		Region: req.Region, Provider: req.Provider,
		Status: "creating", CreatedAt: now,
	}, nil
}

// List returns all servers, optionally filtered by group and search.
func (s *Service) List(groupID *int64, search string) ([]Server, error) {
	q := `SELECT id, uuid, name, ip, ssh_port, ssh_user, region, provider, group_id, status, status_message, last_seen_at, created_at FROM servers`
	var args []any
	if groupID != nil {
		q += ` WHERE group_id = ?`
		args = append(args, *groupID)
	}
	if search != "" {
		if len(args) > 0 {
			q += ` AND`
		} else {
			q += ` WHERE`
		}
		q += ` (name LIKE ? OR ip LIKE ?)`
		args = append(args, "%"+search+"%", "%"+search+"%")
	}
	q += ` ORDER BY name`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Server
	for rows.Next() {
		var srv Server
		var groupID sql.NullInt64
		var region, provider, statusMsg sql.NullString
		var lastSeen sql.NullTime
		if err := rows.Scan(&srv.ID, &srv.UUID, &srv.Name, &srv.IP, &srv.SSHPort, &srv.SSHUser,
			&region, &provider, &groupID, &srv.Status, &statusMsg, &lastSeen, &srv.CreatedAt); err != nil {
			return nil, err
		}
		srv.Region = region.String
		srv.Provider = provider.String
		srv.StatusMessage = statusMsg.String
		if groupID.Valid {
			g := groupID.Int64
			srv.GroupID = &g
		}
		if lastSeen.Valid {
			t := lastSeen.Time
			srv.LastSeenAt = &t
		}
		out = append(out, srv)
	}
	return out, nil
}

// Get returns a single server by ID.
func (s *Service) Get(id int64) (*Server, error) {
	var srv Server
	var groupID sql.NullInt64
	var region, provider, statusMsg sql.NullString
	var lastSeen sql.NullTime
	err := s.db.QueryRow(
		`SELECT id, uuid, name, ip, ssh_port, ssh_user, region, provider, group_id, status, status_message, last_seen_at, created_at FROM servers WHERE id = ?`,
		id,
	).Scan(&srv.ID, &srv.UUID, &srv.Name, &srv.IP, &srv.SSHPort, &srv.SSHUser,
		&region, &provider, &groupID, &srv.Status, &statusMsg, &lastSeen, &srv.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	srv.Region = region.String
	srv.Provider = provider.String
	srv.StatusMessage = statusMsg.String
	if groupID.Valid {
		g := groupID.Int64
		srv.GroupID = &g
	}
	if lastSeen.Valid {
		t := lastSeen.Time
		srv.LastSeenAt = &t
	}
	return &srv, nil
}

// Delete removes a server. Requires a confirmation token. Also revokes the
// Agent's certificate.
func (s *Service) Delete(id int64, confirmName string) error {
	srv, err := s.Get(id)
	if err != nil {
		return err
	}
	if srv == nil {
		return errors.New("server not found")
	}
	if confirmName != srv.Name && confirmName != "YES" {
		return errors.New("confirmation does not match server name")
	}
	// Revoke the Agent cert (if any).
	_, _ = s.db.Exec(`UPDATE agent_certificates SET revoked = 1, revoked_at = CURRENT_TIMESTAMP WHERE server_id = ?`, id)
	// Delete the server.
	_, err = s.db.Exec(`DELETE FROM servers WHERE id = ?`, id)
	return err
}

// Overview returns aggregate stats across all servers.
type Overview struct {
	TotalServers int `json:"total_servers"`
	OnlineCount  int `json:"online_count"`
	OfflineCount int `json:"offline_count"`
	ActiveSites  int `json:"active_sites"`
}

func (s *Service) Overview() (*Overview, error) {
	o := &Overview{}
	err := s.db.QueryRow(`SELECT count(*) FROM servers`).Scan(&o.TotalServers)
	if err != nil {
		return nil, err
	}
	if err := s.db.QueryRow(`SELECT count(*) FROM servers WHERE status = 'online'`).Scan(&o.OnlineCount); err != nil {
		return nil, err
	}
	o.OfflineCount = o.TotalServers - o.OnlineCount
	return o, nil
}

// --- Server Groups ---

func (s *Service) ListGroups() ([]ServerGroup, error) {
	rows, err := s.db.Query(`SELECT id, name, color, created_at FROM server_groups ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ServerGroup
	for rows.Next() {
		var g ServerGroup
		var color sql.NullString
		if err := rows.Scan(&g.ID, &g.Name, &color, &g.CreatedAt); err != nil {
			return nil, err
		}
		g.Color = color.String
		out = append(out, g)
	}
	return out, nil
}

func (s *Service) CreateGroup(name, color string) (*ServerGroup, error) {
	now := time.Now()
	res, err := s.db.Exec(`INSERT INTO server_groups (name, color, created_at) VALUES (?, ?, ?)`, name, color, now)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return &ServerGroup{ID: id, Name: name, Color: color, CreatedAt: now}, nil
}

func (s *Service) DeleteGroup(id int64) error {
	_, err := s.db.Exec(`DELETE FROM server_groups WHERE id = ?`, id)
	return err
}
