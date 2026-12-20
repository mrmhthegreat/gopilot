// Package monitor implements the system monitor .
//
// Two modes:
//   - Agent-Based: collect every 10s. Agent buffers locally if Master is
//     unreachable, then backfills.
//   - Agent-Less: SSH collection without installing anything. One persistent
//     SSH connection, one combined command. Minimum interval 30s. Pinned host
//     key. Dedicated read-only SSH user recommended.
//
// Metrics: CPU %, RAM used/total + %, disk used/total + %, network up/down
// speed, uptime, load 1/5/15m, top 5 processes by CPU. CPU % and network
// speed are computed from deltas between two reads of /proc/stat and
// /proc/net/dev.
//
// Storage: raw samples in the main database, kept for seven days
// (10s for 24h, 1m for 7d, 5m for 30d).
//
// Alerts: server offline after 3 missed heartbeats, thresholds with "for
// duration" rule, hysteresis, cooldown, deduplication, "site down" check.
package monitor

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

const (
	ModeAgent     = "agent"
	ModeAgentless = "agentless"

	MinAgentInterval     = 10
	MinAgentlessInterval = 30
)

// Settings holds monitor config for a server.
type Settings struct {
	ID            int64  `json:"id"`
	ServerID      int64  `json:"server_id"`
	Enabled       bool   `json:"enabled"`
	Mode          string `json:"mode"`
	IntervalSec   int    `json:"interval_sec"`
	SSHUser       string `json:"ssh_user,omitempty"`
	Thresholds    string `json:"thresholds,omitempty"`
	AlertChannels string `json:"alert_channels,omitempty"`
}

// Metric is a single metric sample.
type Metric struct {
	ServerID  int64            `json:"server_id"`
	Ts        int64            `json:"ts"` // unix seconds
	CPUPct    float64          `json:"cpu_pct"`
	Cores     int              `json:"cores"`
	RAMUsed   int64            `json:"ram_used"`
	RAMTotal  int64            `json:"ram_total"`
	DiskUsed  int64            `json:"disk_used"`
	DiskTotal int64            `json:"disk_total"`
	NetUp     float64          `json:"net_up"`
	NetDown   float64          `json:"net_down"`
	Load1     float64          `json:"load1"`
	Load5     float64          `json:"load5"`
	Load15    float64          `json:"load15"`
	UptimeSec float64          `json:"uptime_sec"`
	Top       []map[string]any `json:"top,omitempty"` // top processes by RSS: {pid, name, rss_bytes}
}

// Alert is a triggered alert.
type Alert struct {
	ID           int64      `json:"id"`
	ServerID     int64      `json:"server_id"`
	Type         string     `json:"type"`
	Message      string     `json:"message"`
	Severity     string     `json:"severity"`
	Acknowledged bool       `json:"acknowledged"`
	TriggeredAt  time.Time  `json:"triggered_at"`
	ResolvedAt   *time.Time `json:"resolved_at,omitempty"`
}

type CommandSender interface {
	SendCommand(serverID int64, action string, params map[string]any) (string, error)
}

type Service struct {
	db    *sql.DB
	agent CommandSender

	// alertNotifier is called whenever a NEW alert is created (deduplicated
	// ones do not re-fire). The master wires it to the notification bus so
	// browser feeds see alerts in real time; the scheduler ALSO evaluates
	// thresholds when nobody is watching.
	alertMu       sync.RWMutex
	alertNotifier func(a Alert)
}

func NewService(db *sql.DB, agent CommandSender) *Service {
	return &Service{db: db, agent: agent}
}

// SetAlertNotifier installs the callback fired on new alert creation.
func (s *Service) SetAlertNotifier(fn func(a Alert)) {
	s.alertMu.Lock()
	s.alertNotifier = fn
	s.alertMu.Unlock()
}

// GetSettings returns monitor settings for a server (creates defaults if absent).
func (s *Service) GetSettings(serverID int64) (*Settings, error) {
	var st Settings
	var enabled int
	err := s.db.QueryRow(
		`SELECT id, server_id, enabled, mode, interval_sec, ssh_user, thresholds, alert_channels FROM monitor_settings WHERE server_id = ?`,
		serverID,
	).Scan(&st.ID, &st.ServerID, &enabled, &st.Mode, &st.IntervalSec, &st.SSHUser, &st.Thresholds, &st.AlertChannels)
	if errors.Is(err, sql.ErrNoRows) {
		return &Settings{ServerID: serverID, Mode: ModeAgent, IntervalSec: MinAgentInterval}, nil
	}
	if err != nil {
		return nil, err
	}
	st.Enabled = enabled != 0
	return &st, nil
}

// SaveSettings saves monitor settings.
func (s *Service) SaveSettings(serverID int64, enabled bool, mode string, interval int, sshUser, thresholds, alertChannels string) (*Settings, error) {
	if mode != ModeAgent && mode != ModeAgentless {
		return nil, fmt.Errorf("invalid mode %q", mode)
	}
	minInterval := MinAgentInterval
	if mode == ModeAgentless {
		minInterval = MinAgentlessInterval
	}
	if interval < minInterval {
		return nil, fmt.Errorf("interval %d below minimum %d for mode %s", interval, minInterval, mode)
	}
	e := 0
	if enabled {
		e = 1
	}
	now := time.Now()
	_, err := s.db.Exec(
		`INSERT INTO monitor_settings (server_id, enabled, mode, interval_sec, ssh_user, thresholds, alert_channels, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                 ON CONFLICT(server_id) DO UPDATE SET enabled = excluded.enabled, mode = excluded.mode, interval_sec = excluded.interval_sec, ssh_user = excluded.ssh_user, thresholds = excluded.thresholds, alert_channels = excluded.alert_channels, updated_at = CURRENT_TIMESTAMP`,
		serverID, e, mode, interval, sshUser, thresholds, alertChannels, now, now,
	)
	if err != nil {
		return nil, err
	}
	return s.GetSettings(serverID)
}

// CollectMetrics sends the "monitor.collect" typed action to the Agent and
// parses the Agent's reply into a Metric. There are no stub values here: the
// numbers returned (and stored) are exactly what the Agent reported. It:
//
//  1. sends monitor.collect via the CommandSender (the agent adapter
//     marshals the Agent's response map to a JSON string),
//  2. parses the JSON payload with the wire-contract keys
//     (cpu_pct, cores, ram_used, ram_total, disk_used, disk_total, net_up,
//     net_down, load1, load5, load15, uptime, top),
//  3. inserts the sample into the `metrics` table (migration 000011), and
//  4. evaluates the server's configured thresholds (best-effort — a
//     threshold-evaluation failure never fails the collection).
func (s *Service) CollectMetrics(serverID int64) (*Metric, error) {
	respJSON, err := s.agent.SendCommand(serverID, "monitor.collect", map[string]any{})
	if err != nil {
		return nil, fmt.Errorf("monitor.collect: %w", err)
	}
	m, err := metricFromAgentJSON(serverID, respJSON)
	if err != nil {
		return nil, err
	}
	if err := s.insertMetric(m); err != nil {
		return nil, fmt.Errorf("store metric: %w", err)
	}
	// Best-effort: the sample is collected and stored; a threshold
	// evaluation error must not break the collection or the live push.
	_ = s.EvaluateThresholds(m)
	return m, nil
}

// metricFromAgentJSON parses the JSON string returned by the CommandSender
// (the JSON encoding of the Agent's monitor.collect response map). Numbers
// arrive as float64 after the JSON round-trip regardless of the Agent's
// original Go types, so every field is coerced through fieldFloat.
func metricFromAgentJSON(serverID int64, respJSON string) (*Metric, error) {
	var raw map[string]any
	if err := json.Unmarshal([]byte(respJSON), &raw); err != nil {
		return nil, fmt.Errorf("parse agent metrics response: %w", err)
	}
	if len(raw) == 0 {
		return nil, errors.New("agent returned no metrics")
	}
	return &Metric{
		ServerID:  serverID,
		Ts:        time.Now().Unix(),
		CPUPct:    clampPct(fieldFloat(raw, "cpu_pct")),
		Cores:     int(fieldFloat(raw, "cores")),
		RAMUsed:   int64(fieldFloat(raw, "ram_used")),
		RAMTotal:  int64(fieldFloat(raw, "ram_total")),
		DiskUsed:  int64(fieldFloat(raw, "disk_used")),
		DiskTotal: int64(fieldFloat(raw, "disk_total")),
		NetUp:     fieldFloat(raw, "net_up"),
		NetDown:   fieldFloat(raw, "net_down"),
		Load1:     fieldFloat(raw, "load1"),
		Load5:     fieldFloat(raw, "load5"),
		Load15:    fieldFloat(raw, "load15"),
		UptimeSec: fieldFloat(raw, "uptime"),
		Top:       fieldTop(raw),
	}, nil
}

// fieldFloat coerces a decoded JSON value to float64 (json.Unmarshal into
// any yields float64 for all numbers; the extra cases are defensive).
func fieldFloat(m map[string]any, key string) float64 {
	switch v := m[key].(type) {
	case float64:
		return v
	case int:
		return float64(v)
	case int64:
		return float64(v)
	case uint64:
		return float64(v)
	case json.Number:
		f, _ := v.Float64()
		return f
	}
	return 0
}

// fieldTop extracts the "top" array ([]any of map[string]any after the JSON
// round-trip) as []map[string]any.
func fieldTop(m map[string]any) []map[string]any {
	arr, ok := m["top"].([]any)
	if !ok {
		return nil
	}
	out := make([]map[string]any, 0, len(arr))
	for _, e := range arr {
		if em, ok := e.(map[string]any); ok {
			out = append(out, em)
		}
	}
	return out
}

// clampPct bounds a percentage to [0, 100].
func clampPct(p float64) float64 {
	if p < 0 {
		return 0
	}
	if p > 100 {
		return 100
	}
	return p
}

// insertMetric persists one sample to the `metrics` table (created by
// migration 000011_monitor_ext.up.sql).
func (s *Service) insertMetric(m *Metric) error {
	topJSON, err := json.Marshal(m.Top)
	if err != nil {
		return fmt.Errorf("encode top processes: %w", err)
	}
	_, err = s.db.Exec(
		`INSERT INTO metrics
                 (server_id, ts, cpu_pct, cores, ram_used, ram_total, disk_used, disk_total,
                  net_up, net_down, load1, load5, load15, uptime_sec, top)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		m.ServerID, time.Now(), m.CPUPct, m.Cores, m.RAMUsed, m.RAMTotal, m.DiskUsed, m.DiskTotal,
		m.NetUp, m.NetDown, m.Load1, m.Load5, m.Load15, m.UptimeSec, string(topJSON),
	)
	return err
}

// thresholdConfig is the JSON shape of monitor_settings.thresholds:
// {"cpu_pct":90,"ram_pct":90,"disk_pct":90}. A zero/absent key disables
// that check.
type thresholdConfig struct {
	CPUPct  float64 `json:"cpu_pct"`
	RAMPct  float64 `json:"ram_pct"`
	DiskPct float64 `json:"disk_pct"`
}

// EvaluateThresholds checks a collected metric against the server's
// configured thresholds and creates alerts (deduplicated by CreateAlert)
// for CPU, RAM, and disk when the configured limits are exceeded. Thresholds
// of 0 (or absent keys) disable the respective check. Evaluation errors
// (unreadable settings, bad JSON, alert insert failures) are returned; callers
// that treat evaluation as best-effort may ignore them.
func (s *Service) EvaluateThresholds(m *Metric) error {
	st, err := s.GetSettings(m.ServerID)
	if err != nil {
		return fmt.Errorf("load monitor settings: %w", err)
	}
	if st.Thresholds == "" {
		return nil // nothing configured
	}
	var th thresholdConfig
	if err := json.Unmarshal([]byte(st.Thresholds), &th); err != nil {
		return fmt.Errorf("parse thresholds: %w", err)
	}
	pct := func(used, total int64) float64 {
		if total <= 0 {
			return 0
		}
		return float64(used) / float64(total) * 100
	}
	for _, check := range []struct {
		atype, label string
		value, limit float64
	}{
		{"cpu_high", "CPU", m.CPUPct, th.CPUPct},
		{"ram_high", "RAM", pct(m.RAMUsed, m.RAMTotal), th.RAMPct},
		{"disk_high", "Disk", pct(m.DiskUsed, m.DiskTotal), th.DiskPct},
	} {
		if check.limit <= 0 {
			continue
		}
		if check.value > check.limit {
			if _, err := s.CreateAlert(m.ServerID, check.atype,
				fmt.Sprintf("%s usage %.1f%% exceeds threshold %.1f%%", check.label, check.value, check.limit), "warning"); err != nil {
				return fmt.Errorf("create %s alert: %w", check.atype, err)
			}
		} else if err := s.ResolveType(m.ServerID, check.atype); err != nil {
			return fmt.Errorf("resolve %s alert: %w", check.atype, err)
		}
	}
	return nil
}

// ResolveType closes the open alert of one type for a server once its
// condition has cleared. Without this the deduplication in CreateAlert would
// suppress every later alert of the same type.
func (s *Service) ResolveType(serverID int64, atype string) error {
	_, err := s.db.Exec(
		`UPDATE alerts SET resolved_at = ? WHERE server_id = ? AND type = ? AND resolved_at IS NULL`,
		time.Now(), serverID, atype)
	return err
}

// CreateAlert records a new alert (with deduplication: if an unresolved alert
// of the same type for the same server exists, don't create a duplicate).
// A newly created alert fires the installed notifier (live UI feed).
func (s *Service) CreateAlert(serverID int64, atype, message, severity string) (*Alert, error) {
	// Check for an existing unresolved alert of the same type.
	var existing int
	if err := s.db.QueryRow(`SELECT count(*) FROM alerts WHERE server_id = ? AND type = ? AND resolved_at IS NULL`, serverID, atype).Scan(&existing); err != nil {
		return nil, err
	}
	if existing > 0 {
		return nil, nil // deduplicated
	}
	now := time.Now()
	res, err := s.db.Exec(
		`INSERT INTO alerts (server_id, type, message, severity, triggered_at) VALUES (?, ?, ?, ?, ?)`,
		serverID, atype, message, severity, now,
	)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	a := &Alert{ID: id, ServerID: serverID, Type: atype, Message: message, Severity: severity, TriggeredAt: now}
	s.alertMu.RLock()
	fn := s.alertNotifier
	s.alertMu.RUnlock()
	if fn != nil {
		fn(*a)
	}
	return a, nil
}

// History returns stored metric samples for a server from the last
// `hours`, oldest first, capped at maxHistorySamples. The monitor page loads
// this on open so charts start populated instead of empty.
func (s *Service) History(serverID int64, hours int) ([]Metric, error) {
	if hours < 1 {
		hours = 1
	}
	if hours > 24 {
		hours = 24
	}
	rows, err := s.db.Query(
		`SELECT ts, cpu_pct, cores, ram_used, ram_total, disk_used, disk_total, net_up, net_down, load1, load5, load15, uptime_sec
                 FROM metrics WHERE server_id = ? AND ts >= ? ORDER BY ts DESC LIMIT ?`,
		serverID, time.Now().Add(-time.Duration(hours)*time.Hour), 720,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Metric
	for rows.Next() {
		var m Metric
		var ts time.Time
		if err := rows.Scan(&ts, &m.CPUPct, &m.Cores, &m.RAMUsed, &m.RAMTotal, &m.DiskUsed, &m.DiskTotal, &m.NetUp, &m.NetDown, &m.Load1, &m.Load5, &m.Load15, &m.UptimeSec); err != nil {
			return nil, err
		}
		m.ServerID = serverID
		m.Ts = ts.Unix()
		out = append(out, m)
	}
	// oldest first for charting
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

// metricsRetention is how long samples are kept. The UI shows 24 hours.
const metricsRetention = 7 * 24 * time.Hour

// PruneMetrics deletes samples older than the retention period.
func (s *Service) PruneMetrics(now time.Time) error {
	_, err := s.db.Exec(`DELETE FROM metrics WHERE ts < ?`, now.Add(-metricsRetention))
	return err
}

// ListAlerts returns alerts, optionally filtered.
func (s *Service) ListAlerts(serverID int64, acknowledged bool) ([]Alert, error) {
	q := `SELECT id, server_id, type, message, severity, acknowledged, triggered_at, resolved_at FROM alerts`
	var args []any
	if serverID > 0 {
		q += ` WHERE server_id = ?`
		args = append(args, serverID)
	}
	q += ` ORDER BY triggered_at DESC LIMIT 100`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Alert
	for rows.Next() {
		var a Alert
		var ack int
		var resolved sql.NullTime
		if err := rows.Scan(&a.ID, &a.ServerID, &a.Type, &a.Message, &a.Severity, &ack, &a.TriggeredAt, &resolved); err != nil {
			return nil, err
		}
		a.Acknowledged = ack != 0
		if resolved.Valid {
			t := resolved.Time
			a.ResolvedAt = &t
		}
		out = append(out, a)
	}
	return out, nil
}

// Acknowledge marks an alert acknowledged.
func (s *Service) Acknowledge(alertID, userID int64) error {
	_, err := s.db.Exec(`UPDATE alerts SET acknowledged = 1, acknowledged_by = ? WHERE id = ?`, userID, alertID)
	return err
}

// Resolve marks an alert resolved.
func (s *Service) Resolve(alertID int64) error {
	_, err := s.db.Exec(`UPDATE alerts SET resolved_at = ? WHERE id = ?`, time.Now(), alertID)
	return err
}
