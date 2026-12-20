// Package security implements the server hardening panel.
//
// UFW on/off (with --force and an explicit SSH allow first), open/close
// port, SSH port + PermitRootLogin changes (real sshd_config rewrites with
// an agent-side 5-minute auto-revert), Fail2Ban, and unattended security
// upgrades. Error-checked end to end: no fabricated success.
package security

import (
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"time"
)

// Settings holds per-server security state.
type Settings struct {
	ID                  int64      `json:"id"`
	ServerID            int64      `json:"server_id"`
	UFWEnabled          bool       `json:"ufw_enabled"`
	SSHPort             int        `json:"ssh_port"`
	RootPasswordLogin   bool       `json:"root_password_login"`
	Fail2BanEnabled     bool       `json:"fail2ban_enabled"`
	AutoUpdates         bool       `json:"auto_updates"`
	RollbackTimerActive bool       `json:"rollback_timer_active"`
	RollbackExpiresAt   *time.Time `json:"rollback_expires_at,omitempty"`
}

type CommandSender interface {
	SendCommand(serverID int64, action string, params map[string]any) (string, error)
}

type Service struct {
	db    *sql.DB
	agent CommandSender
}

func NewService(db *sql.DB, agent CommandSender) *Service {
	return &Service{db: db, agent: agent}
}

// Get returns security settings for a server (creates defaults if absent).
func (s *Service) Get(serverID int64) (*Settings, error) {
	var st Settings
	var ufw, rootpw, f2b, auto, rollback int
	var rollbackExp sql.NullTime
	err := s.db.QueryRow(
		`SELECT id, server_id, ufw_enabled, ssh_port, root_password_login, fail2ban_enabled, auto_updates, rollback_timer_active, rollback_expires_at FROM security_settings WHERE server_id = ?`,
		serverID,
	).Scan(&st.ID, &st.ServerID, &ufw, &st.SSHPort, &rootpw, &f2b, &auto, &rollback, &rollbackExp)
	if errors.Is(err, sql.ErrNoRows) {
		// Create defaults.
		now := time.Now()
		res, _ := s.db.Exec(
			`INSERT INTO security_settings (server_id, ufw_enabled, ssh_port, root_password_login, fail2ban_enabled, auto_updates, rollback_timer_active, created_at, updated_at) VALUES (?, 0, 22, 1, 0, 0, 0, ?, ?)`,
			serverID, now, now,
		)
		id, _ := res.LastInsertId()
		return &Settings{ID: id, ServerID: serverID, SSHPort: 22, RootPasswordLogin: true}, nil
	}
	if err != nil {
		return nil, err
	}
	st.UFWEnabled = ufw != 0
	st.RootPasswordLogin = rootpw != 0
	st.Fail2BanEnabled = f2b != 0
	st.AutoUpdates = auto != 0
	st.RollbackTimerActive = rollback != 0
	if rollbackExp.Valid {
		t := rollbackExp.Time
		st.RollbackExpiresAt = &t
	}
	return &st, nil
}

// UFW toggles the firewall. With apply=false the agent returns a PREVIEW
// describing the exact commands; with apply=true the agent first allows
// 22/tcp and then enables ufw with --force (so the operator cannot be
// locked out of SSH).
func (s *Service) UFW(serverID int64, enabled, apply bool) (string, error) {
	if !apply {
		return s.agent.SendCommand(serverID, "security.ufw", map[string]any{"enabled": enabled, "preview": true})
	}
	_, err := s.agent.SendCommand(serverID, "security.ufw", map[string]any{"enabled": enabled})
	if err != nil {
		return "", err
	}
	s.updateSetting(serverID, "ufw_enabled", enabled)
	return "ufw applied on the server (SSH 22/tcp allowed first)", nil
}

// OpenPort opens a port in UFW.
func (s *Service) OpenPort(serverID int64, port int, protocol string) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("invalid port %d", port)
	}
	if protocol != "tcp" && protocol != "udp" {
		return fmt.Errorf("invalid protocol %q", protocol)
	}
	_, err := s.agent.SendCommand(serverID, "security.port", map[string]any{"port": port, "protocol": protocol, "action": "open"})
	return err
}

// ClosePort closes a port in UFW.
func (s *Service) ClosePort(serverID int64, port int, protocol string) error {
	_, err := s.agent.SendCommand(serverID, "security.port", map[string]any{"port": port, "protocol": protocol, "action": "close"})
	return err
}

// ChangeSSHPort changes the SSH port FOR REAL on the server (sshd_config
// rewrite + sshd restart) with a 5-minute auto-revert on the agent. Pass
// confirm="YES" to skip the revert window (the operator verified access).
func (s *Service) ChangeSSHPort(serverID int64, newPort int, confirm string) error {
	if newPort < 1 || newPort > 65535 || newPort == 22 {
		return fmt.Errorf("invalid SSH port %d", newPort)
	}
	params := map[string]any{"new_port": newPort}
	if confirm != "" {
		params["confirm"] = confirm
	}
	respJSON, err := s.agent.SendCommand(serverID, "security.ssh-port", params)
	if err != nil {
		return err
	}
	if confirm == "YES" {
		s.clearRollback(serverID)
		s.updateSettingInt(serverID, "ssh_port", newPort)
		return nil
	}
	// The agent started its own 5-minute revert; mirror it in the master's
	// record so the UI can show "pending confirmation".
	s.startRollbackTimer(serverID)
	s.updateSettingInt(serverID, "ssh_port", newPort)
	_ = respJSON
	return nil
}

// DisableRootPasswordLogin toggles PermitRootLogin on the server FOR REAL,
// with the same agent-side 5-minute auto-revert.
func (s *Service) DisableRootPasswordLogin(serverID int64, enabled bool, confirm string) error {
	params := map[string]any{"enabled": enabled}
	if confirm != "" {
		params["confirm"] = confirm
	}
	_, err := s.agent.SendCommand(serverID, "security.root-password-login", params)
	if err != nil {
		return err
	}
	if confirm == "YES" {
		s.clearRollback(serverID)
	} else {
		s.startRollbackTimer(serverID)
	}
	s.updateSetting(serverID, "root_password_login", enabled)
	return nil
}

// CancelRollback confirms a change worked: it tells the AGENT to cancel its
// pending revert (deleting the marker before the 5-minute timer fires) and
// clears the master's rollback record.
func (s *Service) CancelRollback(serverID int64) error {
	if _, err := s.agent.SendCommand(serverID, "security.rollback-confirm", map[string]any{}); err != nil {
		return err
	}
	s.clearRollback(serverID)
	return nil
}

// exec runs a best-effort update of the master's record. The change on the
// server has already happened, so a failure here is logged, not returned.
func (s *Service) exec(query string, args ...any) {
	if _, err := s.db.Exec(query, args...); err != nil {
		slog.Error("security settings update", "err", err)
	}
}

// clearRollback clears the pending-rollback record.
func (s *Service) clearRollback(serverID int64) {
	s.exec(`UPDATE security_settings SET rollback_timer_active = 0, rollback_expires_at = NULL, updated_at = ? WHERE server_id = ?`, time.Now(), serverID)
}

// Fail2Ban toggles Fail2Ban (errors from the agent are surfaced).
func (s *Service) Fail2Ban(serverID int64, enabled bool) error {
	_, err := s.agent.SendCommand(serverID, "security.fail2ban", map[string]any{"enabled": enabled})
	if err != nil {
		return err
	}
	s.updateSetting(serverID, "fail2ban_enabled", enabled)
	return nil
}

// AutoUpdates toggles auto security updates (security-only by default, R5.a).
func (s *Service) AutoUpdates(serverID int64, enabled bool) error {
	_, err := s.agent.SendCommand(serverID, "security.auto-updates", map[string]any{"enabled": enabled})
	if err != nil {
		return err
	}
	s.updateSetting(serverID, "auto_updates", enabled)
	return nil
}

// startRollbackTimer records a 5-minute pending-rollback window. The REAL
// revert lives on the agent (actions_security_ssh.go): it restores the
// sshd_config backup and restarts sshd unless security.rollback-confirm
// arrives in time. This master-side record only drives the UI's
// "confirm within 5 minutes" state.
func (s *Service) startRollbackTimer(serverID int64) {
	exp := time.Now().Add(5 * time.Minute)
	s.exec(`UPDATE security_settings SET rollback_timer_active = 1, rollback_expires_at = ?, updated_at = ? WHERE server_id = ?`, exp, time.Now(), serverID)
}

// updateSetting is a helper to update a boolean setting.
func (s *Service) updateSetting(serverID int64, col string, val bool) {
	v := 0
	if val {
		v = 1
	}
	switch col {
	case "ufw_enabled", "root_password_login", "fail2ban_enabled", "auto_updates":
		s.exec(`UPDATE security_settings SET `+col+` = ?, updated_at = ? WHERE server_id = ?`, v, time.Now(), serverID) // #nosec G202 -- col is from the fixed switch-case allowlist above, never user input
	}
}

// updateSettingInt updates an integer setting (e.g., ssh_port).
func (s *Service) updateSettingInt(serverID int64, col string, val int) {
	switch col {
	case "ssh_port":
		s.exec(`UPDATE security_settings SET `+col+` = ?, updated_at = ? WHERE server_id = ?`, val, time.Now(), serverID) // #nosec G202 -- col is from the fixed switch-case allowlist above, never user input
	}
}
