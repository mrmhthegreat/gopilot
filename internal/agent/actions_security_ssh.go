package agent

// actions_security_ssh.go: real /etc/ssh/sshd_config changes with an
// automatic 5-minute rollback.
//
// The old security.ssh-port / security.root-password-login handlers
// returned {"ok": true, "rollback_at": "5min"} WITHOUT touching sshd_config
// — a fabricated success with a rollback promise that didn't exist. This
// file implements the real thing:
//
//   1. Back up /etc/ssh/sshd_config to <path>.gopilot-bak-<timestamp>.
//   2. Rewrite the target directive (first active occurrence replaced;
//      duplicate directives commented out — sshd honors only the first).
//   3. Write a pending-revert marker BEFORE restarting sshd, so a change
//      that somehow kills the agent still leaves a trail.
//   4. Restart sshd ("ssh" then "sshd" service names). On failure the
//      backup is restored and the change reports an error.
//   5. Arm a 5-minute time.AfterFunc: if security.rollback-confirm has not
//      arrived (which deletes the marker), the backup is copied back and
//      sshd restarted again — a lost SSH connection can no longer lock the
//      operator out permanently.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	sshdConfigPath = "/etc/ssh/sshd_config"
	// sshPendingMarkerPath holds the JSON marker describing the pending
	// change. Its existence means "revert at the recorded deadline".
	sshPendingMarkerPath = "/var/lib/gopilot/ssh-pending-revert.json"
	sshRollbackWindow    = 5 * time.Minute
)

// sshPendingChange is the JSON marker for a pending revert.
type sshPendingChange struct {
	BackupPath string    `json:"backup_path"`
	Directive  string    `json:"directive"`
	Value      string    `json:"value"`
	ExpiresAt  time.Time `json:"expires_at"`
}

var (
	sshRollbackMu    sync.Mutex
	sshRollbackTimer *time.Timer
)

// applySSHConfigChange rewrites one sshd_config directive, restarts sshd,
// and arms the rollback timer unless alreadyConfirmed is true (the operator
// re-issued the change with confirm=YES, e.g. after verifying access).
func applySSHConfigChange(ctx context.Context, directive, value string, alreadyConfirmed bool) (time.Time, error) {
	sshRollbackMu.Lock()
	defer sshRollbackMu.Unlock()

	deadline := time.Now().Add(sshRollbackWindow)

	raw, err := os.ReadFile(sshdConfigPath)
	if err != nil {
		return time.Time{}, fmt.Errorf("read %s: %w", sshdConfigPath, err)
	}
	// Backup.
	if err := os.MkdirAll(filepath.Dir(sshdConfigPath), 0755); err != nil {
		return time.Time{}, err
	}
	backupPath := fmt.Sprintf("%s.gopilot-bak-%s", sshdConfigPath, time.Now().UTC().Format("20060102-150405"))
	// The file may contain sensitive content; keep root-only perms.
	if err := os.WriteFile(backupPath, raw, 0600); err != nil { // #nosec G703 -- fixed /etc/ssh paths; the only variable component is the validated port/setting value, never the path
		return time.Time{}, fmt.Errorf("backup %s: %w", sshdConfigPath, err)
	}

	lines := strings.Split(string(raw), "\n")
	replaced := false
	dirRe := regexp.MustCompile(`(?i)^[ \t]*(?:#[ \t]*)?` + regexp.QuoteMeta(directive) + `([ \t]+|$)`)
	for i, line := range lines {
		if dirRe.MatchString(line) {
			if !replaced {
				lines[i] = directive + " " + value
				replaced = true
			} else {
				// sshd only honors the FIRST occurrence; comment the rest out.
				lines[i] = "# gopilot: duplicate disabled: " + line
			}
		}
	}
	if !replaced {
		lines = append(lines, directive+" "+value)
	}
	newContent := strings.Join(lines, "\n")

	// Marker FIRST (so an agent crash after restart still leaves the backup
	// discoverable), then the config, then the restart.
	marker, _ := json.Marshal(sshPendingChange{
		BackupPath: backupPath,
		Directive:  directive,
		Value:      value,
		ExpiresAt:  deadline,
	})
	if err := os.MkdirAll(filepath.Dir(sshPendingMarkerPath), 0700); err != nil {
		return time.Time{}, err
	}
	if err := os.WriteFile(sshPendingMarkerPath, marker, 0600); err != nil {
		return time.Time{}, fmt.Errorf("write revert marker: %w", err)
	}
	if err := os.WriteFile(sshdConfigPath, []byte(newContent), 0644); err != nil {
		_ = os.Remove(sshPendingMarkerPath)
		return time.Time{}, fmt.Errorf("write %s: %w", sshdConfigPath, err)
	}

	// Restart sshd. On Debian/Ubuntu the unit is "ssh", on RHEL "sshd".
	restartOut, restartErr := runCommand(ctx, "systemctl", "restart", "ssh")
	if restartErr != nil {
		restartOut2, restartErr2 := runCommand(ctx, "systemctl", "restart", "sshd")
		if restartErr2 != nil {
			// Roll back immediately: the new config broke sshd.
			_ = os.WriteFile(sshdConfigPath, raw, 0644)
			_ = os.Remove(sshPendingMarkerPath)
			_, _ = runCommand(ctx, "systemctl", "restart", "ssh")
			_, _ = runCommand(ctx, "systemctl", "restart", "sshd")
			return time.Time{}, fmt.Errorf("restart sshd failed (%s / %s); config rolled back: %s", restartOut, restartOut2, restartErr2)
		}
	}

	if alreadyConfirmed {
		_ = os.Remove(sshPendingMarkerPath)
		return deadline, nil
	}

	// Arm the auto-revert.
	if sshRollbackTimer != nil {
		sshRollbackTimer.Stop()
	}
	sshRollbackTimer = time.AfterFunc(sshRollbackWindow, func() {
		sshRollbackMu.Lock()
		defer sshRollbackMu.Unlock()
		if _, err := os.Stat(sshPendingMarkerPath); err != nil {
			return // confirmed in the meantime (or already reverted)
		}
		runRollback(context.Background(), sshPendingMarkerPath)
	})
	return deadline, nil
}

// confirmSSHConfigChange cancels the pending revert (operator confirmed the
// change works). Returns whether a pending change existed.
func confirmSSHConfigChange() (bool, error) {
	sshRollbackMu.Lock()
	defer sshRollbackMu.Unlock()
	if _, err := os.Stat(sshPendingMarkerPath); err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if err := os.Remove(sshPendingMarkerPath); err != nil {
		return true, err
	}
	if sshRollbackTimer != nil {
		sshRollbackTimer.Stop()
		sshRollbackTimer = nil
	}
	return true, nil
}

// runRollback restores the backup described by the marker and restarts
// sshd. Caller must hold sshRollbackMu.
func runRollback(ctx context.Context, markerPath string) {
	raw, err := os.ReadFile(markerPath)
	if err != nil {
		return
	}
	var m sshPendingChange
	if err := json.Unmarshal(raw, &m); err != nil {
		return
	}
	backup, err := os.ReadFile(m.BackupPath)
	if err != nil {
		return // backup gone; nothing we can do automatically
	}
	if err := os.WriteFile(sshdConfigPath, backup, 0644); err != nil {
		return
	}
	_, _ = runCommand(ctx, "systemctl", "restart", "ssh")
	_, _ = runCommand(ctx, "systemctl", "restart", "sshd")
	_ = os.Remove(markerPath)
}
