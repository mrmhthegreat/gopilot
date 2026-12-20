package monitor

// monitor_test.go: tests for the real CollectMetrics path — the Agent's
// monitor.collect response is parsed (not ignored), the sample is stored in
// the metrics table (migration 000011), and thresholds produce alerts.

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

// mockAgent is a fake CommandSender returning a canned response string, the
// same shape the real adapter produces (json.Marshal of the Agent's response
// map — see hubCommandAdapter.SendCommand in cmd/master/helpers.go).
type mockAgent struct {
	resp string
	err  error

	lastServerID int64
	lastAction   string
	lastParams   map[string]any
}

func (m *mockAgent) SendCommand(serverID int64, action string, params map[string]any) (string, error) {
	m.lastServerID = serverID
	m.lastAction = action
	m.lastParams = params
	if m.err != nil {
		return "", m.err
	}
	return m.resp, nil
}

func applyMigration(t *testing.T, db *sql.DB, path string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if _, err := db.Exec(string(b)); err != nil {
		t.Fatalf("apply %s: %v", path, err)
	}
}

// dsnSeq gives each testService call its own private in-memory database
// (modernc sqlite: same URI name + cache=shared = same DB, so unique names
// isolate tests that apply the same migrations repeatedly).
var dsnSeq int64

func testService(t *testing.T, agent CommandSender) *Service {
	t.Helper()
	dsn := fmt.Sprintf("file:monitor_test_%d?mode=memory&cache=shared", atomic.AddInt64(&dsnSeq, 1))
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	for _, path := range []string{
		"../db/migrations/000001_init.up.sql",
		"../db/migrations/000002_servers.up.sql",
		"../db/migrations/000007_monitor.up.sql",
		"../db/migrations/000011_monitor_ext.up.sql",
	} {
		applyMigration(t, db, path)
	}
	db.Exec(`INSERT INTO servers (uuid, name, ip, status) VALUES ('srv-1', 'test', '10.0.0.1', 'online')`)
	return NewService(db, agent)
}

// cannedAgentJSON builds the JSON string the CommandSender would return for
// a real agent run: the marshal of the monitor.collect response map.
func cannedAgentJSON() string {
	agentMap := map[string]any{
		"cpu_pct":    42.5,
		"cores":      4,
		"ram_used":   uint64(4212860 * 1024),
		"ram_total":  uint64(16325660 * 1024),
		"disk_used":  uint64(5 * 1024 * 1024 * 1024),
		"disk_total": uint64(20 * 1024 * 1024 * 1024),
		"net_up":     10.5,
		"net_down":   2048.25,
		"load1":      0.36,
		"load5":      0.45,
		"load15":     0.31,
		"uptime":     8166.83,
		"top": []map[string]any{
			{"pid": 102, "name": "postgres", "rss_bytes": uint64(9000 * 1024)},
			{"pid": 101, "name": "nginx", "rss_bytes": uint64(5000 * 1024)},
		},
	}
	b, err := json.Marshal(agentMap)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// TestCollectMetrics_ParsesAgentResponse verifies the agent's reply is
// actually parsed into the Metric (no stub constants anywhere).
func TestCollectMetrics_ParsesAgentResponse(t *testing.T) {
	agent := &mockAgent{resp: cannedAgentJSON()}
	s := testService(t, agent)

	m, err := s.CollectMetrics(1)
	if err != nil {
		t.Fatalf("CollectMetrics: %v", err)
	}

	// The command actually went out to the (fake) agent.
	if agent.lastAction != "monitor.collect" {
		t.Errorf("sent action %q, want monitor.collect", agent.lastAction)
	}
	if agent.lastServerID != 1 {
		t.Errorf("sent to server %d, want 1", agent.lastServerID)
	}

	// Parsed fields must equal the agent's values, not constants.
	if m.ServerID != 1 {
		t.Errorf("ServerID = %d, want 1", m.ServerID)
	}
	now := time.Now().Unix()
	if m.Ts < now-10 || m.Ts > now+10 {
		t.Errorf("Ts = %d, want ~%d", m.Ts, now)
	}
	if m.CPUPct != 42.5 {
		t.Errorf("CPUPct = %v, want 42.5", m.CPUPct)
	}
	if m.Cores != 4 {
		t.Errorf("Cores = %d, want 4", m.Cores)
	}
	if m.RAMUsed != 4212860*1024 {
		t.Errorf("RAMUsed = %d, want %d", m.RAMUsed, 4212860*1024)
	}
	if m.RAMTotal != 16325660*1024 {
		t.Errorf("RAMTotal = %d, want %d", m.RAMTotal, 16325660*1024)
	}
	if m.DiskUsed != 5*1024*1024*1024 {
		t.Errorf("DiskUsed = %d, want %d", m.DiskUsed, 5*1024*1024*1024)
	}
	if m.DiskTotal != 20*1024*1024*1024 {
		t.Errorf("DiskTotal = %d, want %d", m.DiskTotal, 20*1024*1024*1024)
	}
	if m.NetUp != 10.5 {
		t.Errorf("NetUp = %v, want 10.5", m.NetUp)
	}
	if m.NetDown != 2048.25 {
		t.Errorf("NetDown = %v, want 2048.25", m.NetDown)
	}
	if m.Load1 != 0.36 || m.Load5 != 0.45 || m.Load15 != 0.31 {
		t.Errorf("loads = %v %v %v, want 0.36 0.45 0.31", m.Load1, m.Load5, m.Load15)
	}
	if m.UptimeSec != 8166.83 {
		t.Errorf("UptimeSec = %v, want 8166.83", m.UptimeSec)
	}
	if len(m.Top) != 2 {
		t.Fatalf("len(Top) = %d, want 2", len(m.Top))
	}
	// pid and rss_bytes come back as float64 after the JSON round-trip.
	if m.Top[0]["name"] != "postgres" || m.Top[0]["rss_bytes"] != float64(9000*1024) {
		t.Errorf("Top[0] = %v, want postgres with rss %d", m.Top[0], 9000*1024)
	}
}

// TestCollectMetrics_InsertsDBRow verifies the sample is persisted in the
// metrics table with all columns.
func TestCollectMetrics_InsertsDBRow(t *testing.T) {
	agent := &mockAgent{resp: cannedAgentJSON()}
	s := testService(t, agent)

	if _, err := s.CollectMetrics(1); err != nil {
		t.Fatalf("CollectMetrics: %v", err)
	}

	var serverID int64
	var cpuPct float64
	var cores int
	var ramUsed, ramTotal, diskUsed, diskTotal int64
	var netUp, netDown, load1, load5, load15, uptimeSec float64
	var top string
	var ts time.Time
	err := s.db.QueryRow(
		`SELECT server_id, ts, cpu_pct, cores, ram_used, ram_total, disk_used, disk_total,
                        net_up, net_down, load1, load5, load15, uptime_sec, top
                 FROM metrics`).Scan(
		&serverID, &ts, &cpuPct, &cores, &ramUsed, &ramTotal, &diskUsed, &diskTotal,
		&netUp, &netDown, &load1, &load5, &load15, &uptimeSec, &top,
	)
	if err != nil {
		t.Fatalf("select metrics row: %v", err)
	}
	if serverID != 1 {
		t.Errorf("row server_id = %d, want 1", serverID)
	}
	if cpuPct != 42.5 || cores != 4 {
		t.Errorf("row cpu = %v cores = %d, want 42.5 / 4", cpuPct, cores)
	}
	if ramUsed != 4212860*1024 || ramTotal != 16325660*1024 {
		t.Errorf("row ram = %d/%d", ramUsed, ramTotal)
	}
	if diskUsed != 5*1024*1024*1024 || diskTotal != 20*1024*1024*1024 {
		t.Errorf("row disk = %d/%d", diskUsed, diskTotal)
	}
	if netUp != 10.5 || netDown != 2048.25 {
		t.Errorf("row net = %v/%v", netUp, netDown)
	}
	if load1 != 0.36 || load5 != 0.45 || load15 != 0.31 {
		t.Errorf("row loads = %v %v %v", load1, load5, load15)
	}
	if uptimeSec != 8166.83 {
		t.Errorf("row uptime_sec = %v", uptimeSec)
	}
	if !strings.Contains(top, "postgres") || !strings.Contains(top, "rss_bytes") {
		t.Errorf("row top = %q, want JSON containing the process list", top)
	}
	// Second collection inserts a second row (samples accumulate).
	if _, err := s.CollectMetrics(1); err != nil {
		t.Fatalf("second CollectMetrics: %v", err)
	}
	var count int
	s.db.QueryRow(`SELECT count(*) FROM metrics`).Scan(&count)
	if count != 2 {
		t.Errorf("metrics rows = %d, want 2", count)
	}
}

// TestCollectMetrics_SenderError verifies agent errors propagate.
func TestCollectMetrics_SenderError(t *testing.T) {
	agent := &mockAgent{err: errors.New("agent for srv-1 is not connected")}
	s := testService(t, agent)
	if _, err := s.CollectMetrics(1); err == nil {
		t.Fatal("CollectMetrics should fail when the agent is unreachable")
	} else if !strings.Contains(err.Error(), "monitor.collect") {
		t.Errorf("error should mention the action: %v", err)
	}
	// And nothing was stored.
	var count int
	s.db.QueryRow(`SELECT count(*) FROM metrics`).Scan(&count)
	if count != 0 {
		t.Errorf("failed collection stored %d rows, want 0", count)
	}
}

// TestCollectMetrics_BadResponse verifies malformed replies fail loudly
// rather than falling back to fabricated numbers.
func TestCollectMetrics_BadResponse(t *testing.T) {
	for name, resp := range map[string]string{
		"not json":   "{cpu_pct",
		"not an obj": `["cpu_pct"]`,
		"empty":      "",
		"empty obj":  `{}`,
	} {
		s := testService(t, &mockAgent{resp: resp})
		if _, err := s.CollectMetrics(1); err == nil {
			t.Errorf("%s: CollectMetrics should fail, got nil error", name)
		}
	}
}

// TestCollectMetrics_ClampsCPU verifies a bogus >100% value is clamped.
func TestCollectMetrics_ClampsCPU(t *testing.T) {
	s := testService(t, &mockAgent{resp: `{"cpu_pct": 250, "cores": 2}`})
	m, err := s.CollectMetrics(1)
	if err != nil {
		t.Fatalf("CollectMetrics: %v", err)
	}
	if m.CPUPct != 100 {
		t.Errorf("CPUPct = %v, want clamped to 100", m.CPUPct)
	}
	if m.Cores != 2 {
		t.Errorf("Cores = %d, want 2", m.Cores)
	}
}

// TestEvaluateThresholds_CreatesAlerts verifies thresholds in
// monitor_settings.thresholds produce alerts for exceeded CPU/RAM/disk.
func TestEvaluateThresholds_CreatesAlerts(t *testing.T) {
	s := testService(t, &mockAgent{})
	// Enabled monitoring with 90% thresholds for all three resource types.
	if _, err := s.SaveSettings(1, true, ModeAgent, 10, "", `{"cpu_pct":90,"ram_pct":90,"disk_pct":90}`, ""); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}

	// cpu 95%, ram 100%, disk 100% — all exceed.
	m := &Metric{
		ServerID: 1, Ts: time.Now().Unix(),
		CPUPct: 95, Cores: 4,
		RAMUsed: 100, RAMTotal: 100,
		DiskUsed: 100, DiskTotal: 100,
	}
	if err := s.EvaluateThresholds(m); err != nil {
		t.Fatalf("EvaluateThresholds: %v", err)
	}
	alerts, err := s.ListAlerts(1, false)
	if err != nil {
		t.Fatalf("ListAlerts: %v", err)
	}
	got := map[string]bool{}
	for _, a := range alerts {
		got[a.Type] = true
	}
	for _, want := range []string{"cpu_high", "ram_high", "disk_high"} {
		if !got[want] {
			t.Errorf("missing %s alert; got %v", want, got)
		}
	}

	// Re-evaluating the same breach must NOT duplicate alerts (CreateAlert
	// dedups unresolved alerts of the same type).
	if err := s.EvaluateThresholds(m); err != nil {
		t.Fatalf("second EvaluateThresholds: %v", err)
	}
	alerts2, _ := s.ListAlerts(1, false)
	if len(alerts2) != len(alerts) {
		t.Errorf("alert count after re-evaluation = %d, want %d (deduplicated)", len(alerts2), len(alerts))
	}
}

// TestEvaluateThresholds_BelowThreshold verifies no alerts when values are
// under the configured limits.
func TestEvaluateThresholds_BelowThreshold(t *testing.T) {
	s := testService(t, &mockAgent{})
	if _, err := s.SaveSettings(1, true, ModeAgent, 10, "", `{"cpu_pct":90,"ram_pct":90,"disk_pct":90}`, ""); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}
	m := &Metric{ServerID: 1, Ts: time.Now().Unix(), CPUPct: 10, RAMUsed: 20, RAMTotal: 100, DiskUsed: 30, DiskTotal: 100}
	if err := s.EvaluateThresholds(m); err != nil {
		t.Fatalf("EvaluateThresholds: %v", err)
	}
	alerts, _ := s.ListAlerts(1, false)
	if len(alerts) != 0 {
		t.Errorf("got %d alerts, want 0", len(alerts))
	}
}

// TestEvaluateThresholds_DisabledKeys verifies zero/absent thresholds skip
// their check.
func TestEvaluateThresholds_DisabledKeys(t *testing.T) {
	s := testService(t, &mockAgent{})
	// Only CPU is configured; RAM/disk at 100% must not alert.
	if _, err := s.SaveSettings(1, true, ModeAgent, 10, "", `{"cpu_pct":50}`, ""); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}
	m := &Metric{ServerID: 1, Ts: time.Now().Unix(), CPUPct: 10, RAMUsed: 100, RAMTotal: 100, DiskUsed: 100, DiskTotal: 100}
	if err := s.EvaluateThresholds(m); err != nil {
		t.Fatalf("EvaluateThresholds: %v", err)
	}
	alerts, _ := s.ListAlerts(1, false)
	if len(alerts) != 0 {
		t.Errorf("got %d alerts, want 0 (only cpu threshold set, cpu is fine)", len(alerts))
	}
}

// TestEvaluateThresholds_NoSettings verifies evaluation is a no-op when no
// settings row exists (defaults have empty thresholds).
func TestEvaluateThresholds_NoSettings(t *testing.T) {
	s := testService(t, &mockAgent{})
	m := &Metric{ServerID: 1, Ts: time.Now().Unix(), CPUPct: 100, RAMUsed: 100, RAMTotal: 100, DiskUsed: 100, DiskTotal: 100}
	if err := s.EvaluateThresholds(m); err != nil {
		t.Fatalf("EvaluateThresholds with no settings: %v", err)
	}
	alerts, _ := s.ListAlerts(1, false)
	if len(alerts) != 0 {
		t.Errorf("got %d alerts, want 0", len(alerts))
	}
}

// TestCollectMetrics_RunsThresholds verifies CollectMetrics ties collection
// and threshold evaluation together end to end.
func TestCollectMetrics_RunsThresholds(t *testing.T) {
	highCPU := map[string]any{
		"cpu_pct": 99.9, "cores": 4,
		"ram_used": uint64(10), "ram_total": uint64(10),
		"disk_used": uint64(10), "disk_total": uint64(10),
		"net_up": 0.0, "net_down": 0.0,
		"load1": 0.1, "load5": 0.1, "load15": 0.1,
		"uptime": 100.0,
	}
	b, _ := json.Marshal(highCPU)
	s := testService(t, &mockAgent{resp: string(b)})
	if _, err := s.SaveSettings(1, true, ModeAgent, 10, "", `{"cpu_pct":90}`, ""); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}
	if _, err := s.CollectMetrics(1); err != nil {
		t.Fatalf("CollectMetrics: %v", err)
	}
	alerts, _ := s.ListAlerts(1, false)
	found := false
	for _, a := range alerts {
		if a.Type == "cpu_high" {
			found = true
			if !strings.Contains(a.Message, "99.9") {
				t.Errorf("alert message %q should contain the real CPU value", a.Message)
			}
		}
	}
	if !found {
		t.Error("expected a cpu_high alert from the collected sample")
	}
	// The sample was still stored.
	var count int
	s.db.QueryRow(`SELECT count(*) FROM metrics`).Scan(&count)
	if count != 1 {
		t.Errorf("metrics rows = %d, want 1", count)
	}
}
