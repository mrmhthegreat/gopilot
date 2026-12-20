// Package keepalive implements the optional Keep-Alive Check .
//
// Design (see docs/ARCHITECTURE.md and docs/THREAT_MODEL.md R8):
//
//   - One toggle per server: "[ ] Enable Keep-Alive Check", default OFF.
//   - When ON, the Agent runs a lightweight job every N hours (default 2)
//     for a user-set number of minutes (default 10, max 30), with random
//     jitter.
//   - Job steps:
//     1. System health check
//     2. Disk check
//     3. Log rotation check
//     4. CPU duty-cycle load across all cores targeting 25-30% TOTAL CPU
//     (never 100%)
//   - Safety:
//   - Run at nice 19 or under a cgroup CPU quota
//   - Skip the job if real load is already above the target
//   - Hard maximum runtime (max 30 min)
//   - Stop immediately if the user disables the toggle or the Agent
//     shuts down
//   - Log "Keep-Alive check completed at [time]" with start and end times,
//     and record it in the audit journal.
//   - When OFF, nothing extra runs. Only normal monitoring continues.
//
// HONEST NOTICE (R8): "This is a workaround, not an official Oracle feature.
// Rules can change. Use at your own risk. Upgrading to Pay-As-You-Go (staying
// within Always-Free limits) is Oracle's supported way to avoid reclamation."
package keepalive

import (
	"database/sql"
	"errors"
	"fmt"
	"math/rand"
	"time"
)

// Constants — safety limits.
const (
	MinIntervalHours   = 1
	MaxIntervalHours   = 24
	MinDurationMinutes = 1
	MaxDurationMinutes = 30 // hard maximum
	MinTargetCPU       = 25
	MaxTargetCPU       = 30
)

// Settings holds the keep-alive config for a server.
type Settings struct {
	ID              int64      `json:"id"`
	ServerID        int64      `json:"server_id"`
	Enabled         bool       `json:"enabled"`
	IntervalHours   int        `json:"interval_hours"`
	DurationMinutes int        `json:"duration_minutes"`
	TargetCPUPct    int        `json:"target_cpu_pct"`
	LastRunAt       *time.Time `json:"last_run_at,omitempty"`
	LastRunDuration *int       `json:"last_run_duration,omitempty"` // seconds
}

// CommandSender sends typed actions to the Agent.
type CommandSender interface {
	SendCommand(serverID int64, action string, params map[string]any) (string, error)
}

// Service manages keep-alive settings.
type Service struct {
	db    *sql.DB
	agent CommandSender
}

// NewService creates a keepalive Service.
func NewService(db *sql.DB, agent CommandSender) *Service {
	return &Service{db: db, agent: agent}
}

// Get returns keep-alive settings for a server (creates defaults if absent).
// Default: OFF, interval 2h, duration 10min, target 25% CPU.
func (s *Service) Get(serverID int64) (*Settings, error) {
	var st Settings
	var enabled int
	var lastRun sql.NullTime
	var lastDur sql.NullInt64
	err := s.db.QueryRow(
		`SELECT id, server_id, enabled, interval_hours, duration_minutes, target_cpu_pct, last_run_at, last_run_duration FROM keepalive_settings WHERE server_id = ?`,
		serverID,
	).Scan(&st.ID, &st.ServerID, &enabled, &st.IntervalHours, &st.DurationMinutes, &st.TargetCPUPct, &lastRun, &lastDur)
	if errors.Is(err, sql.ErrNoRows) {
		// Return defaults without inserting (the toggle is OFF by default).
		return &Settings{ServerID: serverID, Enabled: false, IntervalHours: 2, DurationMinutes: 10, TargetCPUPct: 25}, nil
	}
	if err != nil {
		return nil, err
	}
	st.Enabled = enabled != 0
	if lastRun.Valid {
		t := lastRun.Time
		st.LastRunAt = &t
	}
	if lastDur.Valid {
		d := int(lastDur.Int64)
		st.LastRunDuration = &d
	}
	return &st, nil
}

// Save updates keep-alive settings. Validates all fields against the safety
// limits.
func (s *Service) Save(serverID int64, enabled bool, intervalHours, durationMinutes, targetCPU int) (*Settings, error) {
	if err := validateSettings(intervalHours, durationMinutes, targetCPU); err != nil {
		return nil, err
	}
	e := 0
	if enabled {
		e = 1
	}
	now := time.Now()
	_, err := s.db.Exec(
		`INSERT INTO keepalive_settings (server_id, enabled, interval_hours, duration_minutes, target_cpu_pct, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(server_id) DO UPDATE SET enabled = excluded.enabled, interval_hours = excluded.interval_hours, duration_minutes = excluded.duration_minutes, target_cpu_pct = excluded.target_cpu_pct, updated_at = CURRENT_TIMESTAMP`,
		serverID, e, intervalHours, durationMinutes, targetCPU, now, now,
	)
	if err != nil {
		return nil, err
	}
	return s.Get(serverID)
}

// validateSettings checks all fields against the safety limits.
func validateSettings(intervalHours, durationMinutes, targetCPU int) error {
	if intervalHours < MinIntervalHours || intervalHours > MaxIntervalHours {
		return fmt.Errorf("interval_hours must be %d-%d, got %d", MinIntervalHours, MaxIntervalHours, intervalHours)
	}
	if durationMinutes < MinDurationMinutes || durationMinutes > MaxDurationMinutes {
		return fmt.Errorf("duration_minutes must be %d-%d (hard max %d), got %d", MinDurationMinutes, MaxDurationMinutes, MaxDurationMinutes, durationMinutes)
	}
	if targetCPU < MinTargetCPU || targetCPU > MaxTargetCPU {
		return fmt.Errorf("target_cpu_pct must be %d-%d, got %d", MinTargetCPU, MaxTargetCPU, targetCPU)
	}
	return nil
}

// RunNow triggers a keep-alive job immediately via the Agent. The Agent:
//  1. Checks if real load is already above the target — if so, skips.
//  2. Runs at nice 19 (or under a cgroup CPU quota).
//  3. Runs the job steps: health check, disk check, log rotation check,
//     CPU duty-cycle load targeting 25-30% TOTAL CPU.
//  4. Enforces the hard maximum runtime.
//  5. Stops immediately if the toggle is disabled or the Agent shuts down.
//  6. Logs "Keep-Alive check completed at [time]" and records an audit entry.
//
// The function records the run in the DB (last_run_at, last_run_duration).
func (s *Service) RunNow(serverID int64) error {
	st, err := s.Get(serverID)
	if err != nil {
		return err
	}
	if !st.Enabled {
		return errors.New("keep-alive is disabled")
	}

	start := time.Now()
	_, err = s.agent.SendCommand(serverID, "keepalive.run", map[string]any{
		"duration_minutes": st.DurationMinutes,
		"target_cpu_pct":   st.TargetCPUPct,
	})
	duration := int(time.Since(start).Seconds())

	// Record the run regardless of success/failure.
	now := time.Now()
	_, recErr := s.db.Exec(
		`UPDATE keepalive_settings SET last_run_at = ?, last_run_duration = ?, updated_at = ? WHERE server_id = ?`,
		now, duration, now, serverID,
	)

	if err != nil {
		return fmt.Errorf("keepalive.run: %w", err)
	}
	if recErr != nil {
		return fmt.Errorf("record keep-alive run: %w", recErr)
	}
	return nil
}

// ShouldRun returns true if the keep-alive job should run now, based on the
// interval and last run time. Adds random jitter (up to 10% of the interval)
// to avoid predictability.
func (s *Service) ShouldRun(serverID int64, now time.Time) (bool, error) {
	st, err := s.Get(serverID)
	if err != nil {
		return false, err
	}
	if !st.Enabled {
		return false, nil
	}
	if st.LastRunAt == nil {
		return true, nil // never run
	}
	interval := time.Duration(st.IntervalHours) * time.Hour
	// Jitter: add up to 10% of the interval.
	jitter := time.Duration(rand.Int63n(int64(interval) / 10)) // #nosec G404 -- scheduling jitter only, not a security value
	nextRun := st.LastRunAt.Add(interval + jitter)
	return now.After(nextRun), nil
}

// Notice returns the honest UI notice about Oracle Always Free reclamation.
const Notice = "This is a workaround, not an official Oracle feature. Rules can change. Use at your own risk. Upgrading to Pay-As-You-Go (staying within Always-Free limits) is Oracle's supported way to avoid reclamation."
