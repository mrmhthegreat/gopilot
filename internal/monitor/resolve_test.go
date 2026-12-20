package monitor

import (
	"testing"
	"time"
)

// Once usage drops below the limit the alert closes, so the next spike alerts
// again instead of being treated as a duplicate.
func TestThresholdAlertFiresAgainAfterRecovery(t *testing.T) {
	s := testService(t, nil)
	if _, err := s.db.Exec(`INSERT INTO monitor_settings (server_id, enabled, mode, interval_sec, ssh_user, alert_channels, thresholds, created_at, updated_at) VALUES (1, 1, 'agent', 10, '', '', '{"cpu_pct":90}', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	for _, cpu := range []float64{95, 97, 20, 96} { // spike, still high, recovered, spike
		if err := s.EvaluateThresholds(&Metric{ServerID: 1, CPUPct: cpu}); err != nil {
			t.Fatal(err)
		}
	}
	alerts, err := s.ListAlerts(1, false)
	if err != nil {
		t.Fatal(err)
	}
	open := 0
	for _, a := range alerts {
		if a.ResolvedAt == nil {
			open++
		}
	}
	if len(alerts) != 2 || open != 1 {
		t.Errorf("got %d alerts, %d open; want 2 alerts, 1 open", len(alerts), open)
	}
}

func TestPruneMetricsKeepsRecentSamples(t *testing.T) {
	s := testService(t, nil)
	now := time.Now()
	for _, age := range []time.Duration{time.Hour, 6 * 24 * time.Hour, 8 * 24 * time.Hour} {
		if _, err := s.db.Exec(`INSERT INTO metrics (server_id, ts, cpu_pct) VALUES (1, ?, 1)`, now.Add(-age)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.PruneMetrics(now); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM metrics`).Scan(&n); err != nil || n != 2 {
		t.Errorf("kept %d samples (err %v), want 2", n, err)
	}
}
