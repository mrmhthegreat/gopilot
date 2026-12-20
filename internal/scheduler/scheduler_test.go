package scheduler

// scheduler_test.go: integration tests for the background engine. These
// prove the automation is REAL: cron jobs fire, backup schedules run,
// keep-alive sweeps call RunNow, stale servers go offline, and honest
// "skipped" statuses are recorded for unimplemented job types.

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/mhmhthegreat/gopilot/internal/backup"
	"github.com/mhmhthegreat/gopilot/internal/cron"
	"github.com/mhmhthegreat/gopilot/internal/keepalive"
	"github.com/mhmhthegreat/gopilot/internal/monitor"
	"github.com/mhmhthegreat/gopilot/internal/notify"
	"github.com/mhmhthegreat/gopilot/internal/ssl"
	_ "modernc.org/sqlite"
)

// recordingAgent is a CommandSender that records every command and replies
// with canned JSON per action.
type recordingAgent struct {
	mu       sync.Mutex
	commands []struct {
		serverID int64
		action   string
		params   map[string]any
	}
}

func (a *recordingAgent) SendCommand(serverID int64, action string, params map[string]any) (string, error) {
	a.mu.Lock()
	a.commands = append(a.commands, struct {
		serverID int64
		action   string
		params   map[string]any
	}{serverID, action, params})
	a.mu.Unlock()
	switch action {
	case "backup.create":
		return `{"path":"/var/backups/gopilot/site-20260318-090000.tar.zst","size":1024,"checksum":"abc","encrypted":false}`, nil
	case "keepalive.run":
		return `{"ok":true}`, nil
	case "health.check":
		return `{"ok":true,"status":200}`, nil
	case "monitor.collect":
		return `{"cpu_pct":7.5,"cores":2,"ram_used":1,"ram_total":2,"disk_used":3,"disk_total":4,"net_up":1,"net_down":1,"load1":0.1,"load5":0.1,"load15":0.1,"uptime":100}`, nil
	default:
		return "{}", nil
	}
}

func (a *recordingAgent) count(action string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for _, c := range a.commands {
		if c.action == action {
			n++
		}
	}
	return n
}

// waitFor polls cond until it holds or the deadline expires (the scheduler
// fires jobs in goroutines; tests must give them a moment).
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

var schedulerMigrations = []string{
	"../db/migrations/000001_init.up.sql",
	"../db/migrations/000002_servers.up.sql",
	"../db/migrations/000003_nginx_ssl.up.sql",
	"../db/migrations/000006_db_files_backup_cron_security.up.sql",
	"../db/migrations/000007_monitor.up.sql",
	"../db/migrations/000008_keepalive.up.sql",
	"../db/migrations/000011_monitor_ext.up.sql",
	"../db/migrations/000014_backup_keys.up.sql",
}

func newSchedulerEnv(t *testing.T) (*Scheduler, *recordingAgent, *sql.DB, *notify.Bus) {
	t.Helper()
	db, err := sql.Open("sqlite", fmt.Sprintf("file:sched_%s?mode=memory&cache=shared", t.Name()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	for _, path := range schedulerMigrations {
		b, err := os.ReadFile(filepath.Clean(path))
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if _, err := db.Exec(string(b)); err != nil {
			t.Fatalf("apply %s: %v", path, err)
		}
	}
	// One server, online, seen just now.
	if _, err := db.Exec(`INSERT INTO servers (uuid, name, ip, status, last_seen_at) VALUES ('srv-a', 'web-01', '10.0.0.1', 'online', ?)`, time.Now()); err != nil {
		t.Fatal(err)
	}
	agent := &recordingAgent{}
	bus := notify.NewBus()
	cronSvc := cron.NewService(db, agent)
	backupSvc := backup.NewService(db, agent)
	kaSvc := keepalive.NewService(db, agent)
	monSvc := monitor.NewService(db, agent)
	sslSvc := ssl.NewService(db, agent)
	monSvc.SetAlertNotifier(func(a monitor.Alert) {
		bus.Publish(notify.Event{Type: notify.EventAlertCreated, ServerID: a.ServerID, Message: a.Message, Severity: a.Severity})
	})
	s := New(Deps{
		DB:        db,
		Bus:       bus,
		Cron:      cronSvc,
		Backup:    backupSvc,
		Keepalive: kaSvc,
		Monitor:   monSvc,
		SSL:       sslSvc,
		Agent:     agent,
	})
	return s, agent, db, bus
}

func TestScheduler_FiresCronJobs(t *testing.T) {
	s, agent, db, bus := newSchedulerEnv(t)
	events, cancel := bus.Subscribe(64)
	defer cancel()

	// A health_check job due every minute.
	if _, err := db.Exec(`INSERT INTO cron_jobs (server_id, name, schedule, job_type, params, enabled, created_at) VALUES (1, 'health', '* * * * *', 'health_check', '{"url":"http://127.0.0.1:8080/health"}', 1, ?)`, time.Now()); err != nil {
		t.Fatal(err)
	}
	// An honestly-skipped job type.
	if _, err := db.Exec(`INSERT INTO cron_jobs (server_id, name, schedule, job_type, params, enabled, created_at) VALUES (1, 'dump', '* * * * *', 'db_dump', '', 1, ?)`, time.Now()); err != nil {
		t.Fatal(err)
	}

	ctx := t.Context()
	s.scheduleOnce(ctx)

	// health_check fired (in a goroutine).
	waitFor(t, "health.check to fire", func() bool { return agent.count("health.check") == 1 })
	// db_dump got an honest skipped status. Both rows are updated in
	// goroutines, so poll until BOTH last_run_at values are set (the
	// original test read the row immediately, which flaked under -race).
	waitFor(t, "both cron rows to record a run", func() bool {
		var n int
		db.QueryRow(`SELECT count(*) FROM cron_jobs WHERE last_run_at IS NOT NULL AND last_status IS NOT NULL`).Scan(&n)
		return n == 2
	})
	var status string
	if err := db.QueryRow(`SELECT last_status FROM cron_jobs WHERE name = 'dump'`).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status == "" || status == "success" {
		t.Fatalf("db_dump must be honestly skipped, got last_status %q", status)
	}
	// last_run_at set for both.
	var n int
	db.QueryRow(`SELECT count(*) FROM cron_jobs WHERE last_run_at IS NOT NULL`).Scan(&n)
	if n != 2 {
		t.Fatalf("last_run_at set for %d jobs, want 2", n)
	}

	// Double-fire protection: re-running in the same minute must not refire.
	s.scheduleOnce(ctx)
	time.Sleep(200 * time.Millisecond)
	if got := agent.count("health.check"); got != 1 {
		t.Fatalf("same-minute double fire detected: health.check fired %d times, want 1", got)
	}

	// The run was published to the live bus.
	seenEvent := false
	select {
	case evt := <-events:
		if evt.Type == notify.EventCronRan {
			seenEvent = true
		}
	default:
	}
	if !seenEvent {
		t.Error("cron run event was not published on the bus")
	}
}

func TestScheduler_RunsBackupSchedules(t *testing.T) {
	s, agent, db, _ := newSchedulerEnv(t)

	// A backup job with an every-minute schedule.
	if _, err := db.Exec(`INSERT INTO backups (server_id, type, target, schedule, retention_count, encryption, target_type, enc_key_vault, created_at) VALUES (1, 'site', '/var/www/site', '* * * * *', 7, 'none', 'local', '', ?)`, time.Now()); err != nil {
		t.Fatal(err)
	}
	s.scheduleOnce(t.Context())

	waitFor(t, "backup.create to fire", func() bool { return agent.count("backup.create") == 1 })
	// The produced archive was recorded in backup_files.
	var path string
	var size int64
	if err := db.QueryRow(`SELECT path, size FROM backup_files ORDER BY id DESC LIMIT 1`).Scan(&path, &size); err != nil {
		t.Fatalf("backup file row missing: %v", err)
	}
	if path == "" || size != 1024 {
		t.Fatalf("recorded backup file = %q/%d, want the agent's real response", path, size)
	}
	// Same-minute double-fire protection.
	s.scheduleOnce(t.Context())
	time.Sleep(200 * time.Millisecond)
	if got := agent.count("backup.create"); got != 1 {
		t.Fatalf("backup double-fired in the same minute: %d", got)
	}
}

func TestScheduler_KeepaliveSweep(t *testing.T) {
	s, agent, db, _ := newSchedulerEnv(t)

	// Enable keep-alive for server 1 (never run: ShouldRun -> true).
	if _, err := db.Exec(`INSERT INTO keepalive_settings (server_id, enabled, interval_hours, duration_minutes, target_cpu_pct, created_at, updated_at) VALUES (1, 1, 2, 10, 25, ?, ?)`, time.Now(), time.Now()); err != nil {
		t.Fatal(err)
	}
	s.sweepOnce(t.Context())
	waitFor(t, "keepalive.run to fire", func() bool { return agent.count("keepalive.run") == 1 })
	// Last-run recorded.
	var lastRun sql.NullTime
	if err := db.QueryRow(`SELECT last_run_at FROM keepalive_settings WHERE server_id = 1`).Scan(&lastRun); err != nil {
		t.Fatal(err)
	}
	if !lastRun.Valid {
		t.Fatal("keepalive run was not recorded")
	}
}

func TestScheduler_OfflineSweep(t *testing.T) {
	s, agent, db, bus := newSchedulerEnv(t)
	events, cancel := bus.Subscribe(64)
	defer cancel()

	// Make the server stale (last seen 5 minutes ago).
	if _, err := db.Exec(`UPDATE servers SET last_seen_at = ? WHERE id = 1`, time.Now().Add(-5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	s.sweepOnce(t.Context())

	var status, msg string
	if err := db.QueryRow(`SELECT status, status_message FROM servers WHERE id = 1`).Scan(&status, &msg); err != nil {
		t.Fatal(err)
	}
	if status != "offline" {
		t.Fatalf("stale server status = %q, want offline", status)
	}
	if msg == "" {
		t.Error("offline status_message should explain the reason")
	}
	// A server_offline alert was raised.
	var atype string
	if err := db.QueryRow(`SELECT type FROM alerts WHERE server_id = 1 ORDER BY id DESC LIMIT 1`).Scan(&atype); err != nil {
		t.Fatalf("no alert raised for the offline server: %v", err)
	}
	if atype != "server_offline" {
		t.Fatalf("alert type = %q, want server_offline", atype)
	}
	// And published live.
	sawLive := false
	for {
		select {
		case evt := <-events:
			if evt.Type == notify.EventServerOffline || evt.Type == notify.EventAlertCreated {
				sawLive = true
			}
			continue
		default:
		}
		break
	}
	if !sawLive {
		t.Error("offline transition was not published on the bus")
	}

	// Idempotent: a second sweep must not create a second alert (dedup).
	s.sweepOnce(t.Context())
	var count int
	db.QueryRow(`SELECT count(*) FROM alerts WHERE server_id = 1 AND type = 'server_offline' AND resolved_at IS NULL`).Scan(&count)
	if count != 1 {
		t.Fatalf("server_offline alert count = %d, want 1 (dedup)", count)
	}
	_ = agent
}

func TestScheduler_MonitorSweep_CollectsAndPersists(t *testing.T) {
	s, agent, db, _ := newSchedulerEnv(t)

	// Enable monitoring at the 10s floor.
	if _, err := db.Exec(`INSERT INTO monitor_settings (server_id, enabled, mode, interval_sec, created_at, updated_at) VALUES (1, 1, 'agent', 10, ?, ?)`, time.Now(), time.Now()); err != nil {
		t.Fatal(err)
	}
	// Set high thresholds so no alert fires from the canned sample.
	if _, err := db.Exec(`UPDATE monitor_settings SET thresholds = '{"cpu_pct":90,"ram_pct":90,"disk_pct":90}' WHERE server_id = 1`); err != nil {
		t.Fatal(err)
	}
	s.sweepOnce(t.Context())
	waitFor(t, "monitor.collect to fire", func() bool { return agent.count("monitor.collect") == 1 })
	// The metric was persisted (real sample, not constants). Collection
	// AND persistence happen inside the sweep goroutine, so poll for the
	// row instead of reading it immediately (flaked under -race).
	var cpu float64
	waitFor(t, "the collected metric to be persisted", func() bool {
		return db.QueryRow(`SELECT cpu_pct FROM metrics WHERE server_id = 1 ORDER BY ts DESC LIMIT 1`).Scan(&cpu) == nil
	})
	if cpu != 7.5 {
		t.Fatalf("stored cpu = %v, want 7.5 (the agent's real value)", cpu)
	}
	// No threshold was exceeded -> no alert.
	var n int
	db.QueryRow(`SELECT count(*) FROM alerts WHERE server_id = 1`).Scan(&n)
	if n != 0 {
		t.Fatalf("unexpected alerts: %d", n)
	}
}

// TestScheduler_SSLAutoRenew proves the SSL loop renews certificates that
// are due and auto_renew=1 (this was completely missing before).
func TestScheduler_SSLAutoRenew(t *testing.T) {
	s, agent, db, bus := newSchedulerEnv(t)
	events, cancel := bus.Subscribe(64)
	defer cancel()

	// Cert expiring in 10 days with auto-renew on.
	if _, err := db.Exec(`INSERT INTO ssl_certificates (server_id, domain, provider, cert_path, key_path, expires_at, auto_renew, created_at)
		VALUES (1, 'example.com', 'letsencrypt', '/etc/letsencrypt/live/example.com/fullchain.pem', '/etc/letsencrypt/live/example.com/privkey.pem', ?, 1, ?)`,
		time.Now().Add(10*24*time.Hour), time.Now()); err != nil {
		t.Fatal(err)
	}
	// A far-future cert that must NOT be touched.
	if _, err := db.Exec(`INSERT INTO ssl_certificates (server_id, domain, provider, cert_path, key_path, expires_at, auto_renew, created_at)
		VALUES (1, 'far.com', 'letsencrypt', '/x', '/y', ?, 1, ?)`,
		time.Now().Add(80*24*time.Hour), time.Now()); err != nil {
		t.Fatal(err)
	}
	s.sslCheckOnce(t.Context())

	if got := agent.count("ssl.renew"); got != 1 {
		t.Fatalf("ssl.renew fired %d times, want exactly 1 (only the expiring cert)", got)
	}
	var renewedAt sql.NullTime
	if err := db.QueryRow(`SELECT last_renewed_at FROM ssl_certificates WHERE domain = 'example.com'`).Scan(&renewedAt); err != nil {
		t.Fatal(err)
	}
	if !renewedAt.Valid {
		t.Fatal("renewal was not recorded")
	}
	select {
	case evt := <-events:
		if evt.Type != notify.EventSSLRenewed {
			t.Errorf("expected ssl.renewed event, got %q", evt.Type)
		}
	default:
		t.Error("ssl renewal was not published on the bus")
	}
	_ = json.Marshal
}
