// Package scheduler runs GoPilot's background automation on the master.
//
// Before this package existed, main.go CONSTRUCTED the cron, keepalive,
// monitor, backup and ssl services but never started any loop: cron jobs
// never ran, keepalive's ShouldRun had zero callers, backup schedules
// never fired, SSL auto-renew did not exist, and monitoring only collected
// while a browser page was open. This scheduler is the missing engine:
//
//   - every 30s: schedule evaluation for cron jobs and backup schedules
//     (5-field cron matching, double-fire protection within the same
//     minute) and the keepalive / monitor / offline sweeps;
//   - every 6h: SSL auto-renew for certificates with auto_renew=1 that are
//     within the renewal window.
//
// Everything publishes on the notify bus so the UI's live feed reflects
// automation as it happens, and significant actions are recorded in the
// hash-chained audit journal.
package scheduler

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"runtime/debug"
	"sync"
	"time"

	"github.com/mrmhthegreat/gopilot/internal/audit"
	"github.com/mrmhthegreat/gopilot/internal/auth"
	"github.com/mrmhthegreat/gopilot/internal/backup"
	"github.com/mrmhthegreat/gopilot/internal/cron"
	"github.com/mrmhthegreat/gopilot/internal/deploy"
	"github.com/mrmhthegreat/gopilot/internal/keepalive"
	"github.com/mrmhthegreat/gopilot/internal/monitor"
	"github.com/mrmhthegreat/gopilot/internal/notify"
	"github.com/mrmhthegreat/gopilot/internal/ssl"
)

// CommandSender sends typed actions to Agents (the hub adapter).
type CommandSender interface {
	SendCommand(serverID int64, action string, params map[string]any) (string, error)
}

// Deps are the services the scheduler drives.
type Deps struct {
	DB        *sql.DB
	Log       *slog.Logger
	Bus       *notify.Bus
	Audit     *audit.Journal
	Cron      *cron.Service
	Backup    *backup.Service
	Keepalive *keepalive.Service
	Monitor   *monitor.Service
	SSL       *ssl.Service
	Deploy    *deploy.Service
	Agent     CommandSender // health_check cron jobs

	// Auth enables the maintenance purge of expired refresh tokens
	// (AUTH-EXP companion fix: rows older than the 7-day lifetime are
	// deleted daily so the table cannot grow without bound).
	Auth *auth.Service

	// Notify is the alert channel (email + Slack + Telegram). Alerts fire
	// even when nobody is watching the UI.
	Notify *notify.Service
}

// Scheduler is the background engine.
type Scheduler struct {
	deps Deps
	iv   struct {
		sweep    time.Duration // keepalive + monitor + offline sweep
		schedule time.Duration // cron + backup schedules
		sslCheck time.Duration // ssl auto-renew
	}

	mu          sync.Mutex
	kaInFlight  map[int64]bool // keepalive runs in flight
	monLast     map[int64]time.Time
	monInFlight map[int64]bool
	lastCron    map[int64]int64 // cron job -> last fired minute-key
	lastBackup  map[int64]int64 // backup job -> last fired minute-key

	// purgeNext is when the daily refresh-token purge may run again
	// (v0.1.3: moved from a package-level global into the Scheduler, and the
	// time is only advanced on SUCCESS so a failed purge retries on the
	// next sweep instead of silently sleeping for 24h).
	purgeNext time.Time
	// metricsPrunedAt is when old metric samples were last deleted.
	metricsPrunedAt time.Time
}

// minuteKey returns a monotonically increasing "minute number" for the
// double-fire protection (independent of timezone weirdness).
func minuteKey(t time.Time) int64 {
	return t.Unix() / 60
}

// New builds a Scheduler.
func New(d Deps) *Scheduler {
	return &Scheduler{
		deps: d,
		iv: struct {
			sweep    time.Duration
			schedule time.Duration
			sslCheck time.Duration
		}{30 * time.Second, 30 * time.Second, 6 * time.Hour},
		kaInFlight:  make(map[int64]bool),
		monLast:     make(map[int64]time.Time),
		monInFlight: make(map[int64]bool),
		lastCron:    make(map[int64]int64),
		lastBackup:  make(map[int64]int64),
	}
}

// SetIntervals overrides the loop intervals (tests only).
func (s *Scheduler) SetIntervals(sweep, schedule, sslCheck time.Duration) {
	s.iv.sweep, s.iv.schedule, s.iv.sslCheck = sweep, schedule, sslCheck
}

// safeGo runs fn in a background goroutine with panic recovery. Job bodies
// call into service code the scheduler does not control (backup runs,
// deploys, agent commands, alert delivery); a panic there must kill ONE job,
// never the whole master process — before this wrapper any panic inside a
// job goroutine crashed the process outright. The panic is logged with a
// stack trace and recorded in the audit journal.
func (s *Scheduler) safeGo(what string, fn func()) {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				if s.deps.Log != nil {
					s.deps.Log.Error("scheduler: PANIC recovered",
						"what", what, "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
				}
				s.record(fmt.Sprintf("scheduler panic recovered in %s: %v", what, r), 0, "error")
			}
		}()
		fn()
	}()
}

// Run blocks until ctx is cancelled, driving all the loops. It is designed
// to be called in its own goroutine from main().
func (s *Scheduler) Run(ctx context.Context) {
	if s.deps.Log != nil {
		s.deps.Log.Info("scheduler started", "sweep", s.iv.sweep.String(), "schedule", s.iv.schedule.String(), "ssl", s.iv.sslCheck.String())
	}

	sweepT := time.NewTicker(s.iv.sweep)
	schedT := time.NewTicker(s.iv.schedule)
	sslT := time.NewTicker(s.iv.sslCheck)
	defer func() {
		sweepT.Stop()
		schedT.Stop()
		sslT.Stop()
	}()

	// Run each loop once at startup (so a freshly started master collects
	// and sweeps immediately), then on the tickers.
	s.sweepOnce(ctx)
	s.scheduleOnce(ctx)
	s.sslCheckOnce(ctx)

	for {
		select {
		case <-ctx.Done():
			if s.deps.Log != nil {
				s.deps.Log.Info("scheduler stopped")
			}
			return
		case <-sweepT.C:
			s.sweepOnce(ctx)
		case <-schedT.C:
			s.scheduleOnce(ctx)
		case <-sslT.C:
			s.sslCheckOnce(ctx)
		}
	}
}

// --- name/event helpers ---

// alertFor publishes an alert to the live bus AND pushes it through the
// configured external channels (email / Slack / Telegram).
func (s *Scheduler) alertFor(evtType string, serverID int64, severity, serverName, message string) {
	s.publish(evtType, serverID, severity, message)
	if s.deps.Notify != nil {
		s.safeGo("notify alert", func() {
			s.deps.Notify.NotifyAlert(serverName, message)
		})
	}
}

// purgeRefreshTokens deletes expired refresh-token rows at most once per day.
// v0.1.3 (review round 4): the next-run time is only advanced on SUCCESS, so
// a failed purge is genuinely retried on the next sweep — the old code
// stamped the time before the attempt, so one failure silently slept for a
// full day. The state also moved from a package-level global into the
// Scheduler so instances (including tests) no longer share it.
func (s *Scheduler) purgeRefreshTokens() {
	if s.deps.Auth == nil {
		return
	}
	s.mu.Lock()
	if !s.purgeNext.IsZero() && time.Now().Before(s.purgeNext) {
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	n, err := s.deps.Auth.PurgeExpiredRefreshTokens()
	if err != nil {
		s.logErr("refresh token purge", err)
		return
	}
	s.mu.Lock()
	s.purgeNext = time.Now().Add(24 * time.Hour)
	s.mu.Unlock()
	if n > 0 && s.deps.Log != nil {
		s.deps.Log.Info("purged expired refresh tokens", "count", n)
	}
}

func (s *Scheduler) serverName(id int64) string {
	if s.deps.DB == nil {
		return ""
	}
	var name string
	if err := s.deps.DB.QueryRow(`SELECT name FROM servers WHERE id = ?`, id).Scan(&name); err != nil {
		return ""
	}
	return name
}

func (s *Scheduler) publish(evtType string, serverID int64, severity, message string) {
	if s.deps.Bus == nil {
		return
	}
	s.deps.Bus.Publish(notify.Event{
		Type:       evtType,
		ServerID:   serverID,
		ServerName: s.serverName(serverID),
		Severity:   severity,
		Message:    message,
	})
}

func (s *Scheduler) record(what string, serverID int64, result string) {
	if s.deps.Audit == nil {
		return
	}
	var sid *int64
	if serverID > 0 {
		sid = &serverID
	}
	if _, err := s.deps.Audit.Record("scheduler", what, sid, "", result); err != nil && s.deps.Log != nil {
		s.deps.Log.Error("scheduler audit record", "err", err, "what", what)
	}
}

// --- sweep loop: keepalive, monitor collection, offline detection ---

func (s *Scheduler) sweepOnce(ctx context.Context) {
	// AUTH-EXP maintenance: purge refresh-token rows past their lifetime
	// once a day (guarded so the cheap DELETE only runs when due).
	s.purgeRefreshTokens()
	s.pruneMetrics()
	s.keepaliveSweep(ctx)
	s.monitorSweep(ctx)
	s.offlineSweep(ctx)
}

// pruneMetrics deletes old metric samples once an hour, so the database does
// not grow without bound. It only runs on the sweep loop: no lock needed.
func (s *Scheduler) pruneMetrics() {
	now := time.Now()
	if s.deps.Monitor == nil || now.Sub(s.metricsPrunedAt) < time.Hour {
		return
	}
	if err := s.deps.Monitor.PruneMetrics(now); err != nil {
		s.logErr("prune metrics", err)
		return
	}
	s.metricsPrunedAt = now
}

// keepaliveSweep runs the Keep-Alive Check for every server whose settings
// say it is due (interval + jitter). This is the piece that made
// keepalive.ShouldRun more than dead code.
func (s *Scheduler) keepaliveSweep(ctx context.Context) {
	if s.deps.Keepalive == nil || s.deps.DB == nil {
		return
	}
	rows, err := s.deps.DB.Query(`SELECT server_id FROM keepalive_settings WHERE enabled = 1`)
	if err != nil {
		s.logErr("keepalive sweep", err)
		return
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()

	now := time.Now()
	for _, id := range ids {
		due, err := s.deps.Keepalive.ShouldRun(id, now)
		if err != nil || !due {
			continue
		}
		s.mu.Lock()
		if s.kaInFlight[id] {
			s.mu.Unlock()
			continue
		}
		s.kaInFlight[id] = true
		s.mu.Unlock()
		sid := id
		s.safeGo(fmt.Sprintf("keepalive run (server %d)", sid), func() {
			defer func() {
				s.mu.Lock()
				delete(s.kaInFlight, sid)
				s.mu.Unlock()
			}()
			if err := s.deps.Keepalive.RunNow(sid); err != nil {
				s.logErr(fmt.Sprintf("keepalive run (server %d)", sid), err)
				s.record(fmt.Sprintf("keep-alive run FAILED for server %q", s.serverName(sid)), sid, "error")
				s.publish(notify.EventKeepaliveRan, sid, "warning", fmt.Sprintf("Keep-alive run failed: %v", err))
				return
			}
			s.record("keep-alive check completed", sid, "success")
			s.publish(notify.EventKeepaliveRan, sid, "info", "Keep-alive check completed")
		})
	}
}

// monitorSweep collects metrics for every server with monitoring enabled,
// at each server's configured interval — so alerts fire even when nobody
// has the page open.
func (s *Scheduler) monitorSweep(ctx context.Context) {
	if s.deps.Monitor == nil || s.deps.DB == nil {
		return
	}
	rows, err := s.deps.DB.Query(`SELECT server_id, interval_sec FROM monitor_settings WHERE enabled = 1`)
	if err != nil {
		s.logErr("monitor sweep", err)
		return
	}
	type job struct {
		id       int64
		interval int
	}
	var jobs []job
	for rows.Next() {
		var j job
		if err := rows.Scan(&j.id, &j.interval); err == nil {
			if j.interval < monitor.MinAgentInterval {
				j.interval = monitor.MinAgentInterval
			}
			jobs = append(jobs, j)
		}
	}
	rows.Close()

	now := time.Now()
	for _, j := range jobs {
		s.mu.Lock()
		last := s.monLast[j.id]
		if now.Sub(last) < time.Duration(j.interval)*time.Second || s.monInFlight[j.id] {
			s.mu.Unlock()
			continue
		}
		s.monInFlight[j.id] = true
		s.mu.Unlock()
		sid := j.id
		s.safeGo(fmt.Sprintf("metric collection (server %d)", sid), func() {
			defer func() {
				s.mu.Lock()
				delete(s.monInFlight, sid)
				s.mu.Unlock()
			}()
			if _, err := s.deps.Monitor.CollectMetrics(sid); err != nil {
				// Agents are often offline; the offline sweep is the louder
				// signal for that. Skip logging to avoid noise storms.
				return
			}
			s.mu.Lock()
			s.monLast[sid] = time.Now()
			s.mu.Unlock()
		})
	}
}

// offlineSweep flips servers that have not sent a heartbeat recently to
// offline and raises a server_offline alert. (Without this, a dead server
// stayed "online" in the UI forever.)
func (s *Scheduler) offlineSweep(ctx context.Context) {
	if s.deps.DB == nil {
		return
	}
	staleAfter := 90 * time.Second
	deadline := time.Now().Add(-staleAfter)
	rows, err := s.deps.DB.Query(
		`SELECT id, name FROM servers WHERE status = 'online' AND (last_seen_at IS NULL OR last_seen_at < ?)`,
		deadline,
	)
	if err != nil {
		s.logErr("offline sweep query", err)
		return
	}
	type staleServer struct {
		id   int64
		name string
	}
	var stales []staleServer
	for rows.Next() {
		var st staleServer
		if err := rows.Scan(&st.id, &st.name); err == nil {
			stales = append(stales, st)
		}
	}
	rows.Close()
	for _, st := range stales {
		if _, err := s.deps.DB.Exec(
			`UPDATE servers SET status = 'offline', status_message = 'missed heartbeats', updated_at = ? WHERE id = ?`,
			time.Now(), st.id,
		); err != nil {
			s.logErr("offline sweep update", err)
			continue
		}
		if s.deps.Monitor != nil {
			if _, err := s.deps.Monitor.CreateAlert(st.id, "server_offline",
				fmt.Sprintf("Server %q missed 3+ heartbeats and was marked offline", st.name), "critical"); err != nil {
				s.logErr("offline alert", err)
			}
		}
		s.record(fmt.Sprintf("server %q marked OFFLINE (missed heartbeats)", st.name), st.id, "error")
		s.alertFor(notify.EventServerOffline, st.id, "critical", st.name, fmt.Sprintf("Server %q is offline (missed heartbeats)", st.name))
	}
}

// --- schedule loop: cron jobs + backup schedules ---

func (s *Scheduler) scheduleOnce(ctx context.Context) {
	s.cronSweep(ctx)
	s.backupSweep(ctx)
}

// cronSweep runs enabled cron_jobs whose 5-field schedule fires in the
// current minute (with double-fire protection) through the real services.
func (s *Scheduler) cronSweep(ctx context.Context) {
	if s.deps.Cron == nil {
		return
	}
	now := time.Now().UTC().Truncate(time.Minute)
	jobs, err := s.deps.Cron.DueJobs(now)
	if err != nil {
		s.logErr("cron due jobs", err)
		return
	}
	key := minuteKey(now)
	for _, j := range jobs {
		if j.LastRun != nil && !j.LastRun.UTC().Before(now) {
			continue // already fired this minute
		}
		s.mu.Lock()
		if s.lastCron[j.ID] == key {
			s.mu.Unlock()
			continue
		}
		s.lastCron[j.ID] = key
		s.mu.Unlock()
		job := j
		s.safeGo("cron job "+job.Name, func() { s.runCronJob(ctx, job) })
	}
}

// runCronJob executes one allowlisted cron job and records its outcome.
func (s *Scheduler) runCronJob(ctx context.Context, j cron.DueJob) {
	status := s.executeJob(ctx, j.ServerID, j.JobType, j.Params)
	if err := s.deps.Cron.MarkRun(j.ID, status); err != nil {
		s.logErr("cron mark run", err)
	}
	severity := "info"
	result := "success"
	if len(status) >= 6 && status[:6] == "failed" {
		severity = "warning"
		// v0.1.3: a failed run must be audited as an error — it used to be
		// recorded with result "success" because only the free-text message
		// carried the failure.
		result = "error"
	}
	s.record(fmt.Sprintf("cron job %q (%s) -> %s", j.Name, j.JobType, status), j.ServerID, result)
	s.publish(notify.EventCronRan, j.ServerID, severity, fmt.Sprintf("Cron job %q: %s", j.Name, status))
}

// executeJob maps an allowlisted job type to the real service calls.
// Unmapped/unconfigured types result in an honest "skipped" status that is
// visible in the cron UI — never a fake success.
func (s *Scheduler) executeJob(ctx context.Context, serverID int64, jobType, paramsJSON string) string {
	var params map[string]any
	if paramsJSON != "" {
		if err := json.Unmarshal([]byte(paramsJSON), &params); err != nil {
			return "failed: bad params JSON"
		}
	}
	paramInt := func(key string) int64 {
		v, _ := params[key].(float64)
		return int64(v)
	}
	paramStr := func(key string) string {
		v, _ := params[key].(string)
		return v
	}
	switch jobType {
	case "backup":
		if s.deps.Backup == nil {
			return "skipped: backup service not wired"
		}
		id := paramInt("backup_id")
		if id <= 0 {
			return "skipped: backup_id param required (e.g. {\"backup_id\": 3})"
		}
		if _, err := s.deps.Backup.Run(id); err != nil {
			return "failed: " + err.Error()
		}
		s.publish(notify.EventBackupCompleted, serverID, "info", fmt.Sprintf("Scheduled backup %d completed", id))
		return "success"
	case "deploy":
		if s.deps.Deploy == nil {
			return "skipped: deploy service not wired"
		}
		pid := paramInt("project_id")
		if pid <= 0 {
			return "skipped: project_id param required (e.g. {\"project_id\": 5})"
		}
		if _, err := s.deps.Deploy.Deploy(pid, "scheduler", ""); err != nil {
			return "failed: " + err.Error()
		}
		s.publish(notify.EventDeployStatus, serverID, "info", fmt.Sprintf("Scheduled deploy of project %d finished", pid))
		return "success"
	case "ssl_renew":
		if s.deps.SSL == nil {
			return "skipped: ssl service not wired"
		}
		if domain := paramStr("domain"); domain != "" {
			if err := s.renewDomain(serverID, domain); err != nil {
				return "failed: " + err.Error()
			}
			return "success"
		}
		// No domain given: renew everything on this server that is due.
		certs, err := s.deps.SSL.Expiring(30 * 24 * time.Hour)
		if err != nil {
			return "failed: " + err.Error()
		}
		n := 0
		for _, c := range certs {
			if c.ServerID != serverID || !c.AutoRenew {
				continue
			}
			if err := s.renewCert(c.ID); err != nil {
				return fmt.Sprintf("failed: renew %s: %v", c.Domain, err)
			}
			n++
		}
		return fmt.Sprintf("success: %d certificate(s) renewed", n)
	case "health_check":
		if s.deps.Agent == nil {
			return "skipped: agent command sender not wired"
		}
		url := paramStr("url")
		if url == "" {
			return "skipped: url param required"
		}
		reply, err := s.deps.Agent.SendCommand(serverID, "health.check", map[string]any{"url": url})
		if err != nil {
			return "failed: " + err.Error()
		}
		// The Agent reports an unhealthy URL as ok=false in a normal reply.
		var res struct {
			OK     *bool  `json:"ok"`
			Status int    `json:"status"`
			Error  string `json:"error"`
		}
		if json.Unmarshal([]byte(reply), &res) == nil && res.OK != nil && !*res.OK {
			if res.Error != "" {
				return "failed: " + res.Error
			}
			return fmt.Sprintf("failed: HTTP %d", res.Status)
		}
		return "success"
	case "db_dump", "log_rotate":
		return "skipped: job type not implemented yet (no fake success)"
	default:
		return "skipped: unknown job type"
	}
}

// backupSweep runs backup job schedules (the `schedule` column is a 5-field
// cron expression; empty values never fire).
func (s *Scheduler) backupSweep(ctx context.Context) {
	if s.deps.Backup == nil || s.deps.DB == nil {
		return
	}
	rows, err := s.deps.DB.Query(`SELECT id, server_id, schedule FROM backups WHERE schedule IS NOT NULL AND schedule != ''`)
	if err != nil {
		s.logErr("backup schedule query", err)
		return
	}
	type due struct {
		id       int64
		serverID int64
		schedule string
	}
	var all []due
	for rows.Next() {
		var d due
		if err := rows.Scan(&d.id, &d.serverID, &d.schedule); err == nil {
			all = append(all, d)
		}
	}
	rows.Close()
	now := time.Now().UTC().Truncate(time.Minute)
	key := minuteKey(now)
	for _, d := range all {
		if !cron.IsValidSchedule(d.schedule) || !cron.Matches(d.schedule, now) {
			continue
		}
		s.mu.Lock()
		if s.lastBackup[d.id] == key {
			s.mu.Unlock()
			continue
		}
		s.lastBackup[d.id] = key
		s.mu.Unlock()
		bjob := d
		s.safeGo(fmt.Sprintf("scheduled backup %d", bjob.id), func() {
			if _, err := s.deps.Backup.Run(bjob.id); err != nil {
				s.logErr(fmt.Sprintf("scheduled backup %d", bjob.id), err)
				s.record(fmt.Sprintf("scheduled backup %d FAILED", bjob.id), bjob.serverID, "error")
				s.publish(notify.EventBackupCompleted, bjob.serverID, "warning", fmt.Sprintf("Scheduled backup failed: %v", err))
				return
			}
			s.record(fmt.Sprintf("scheduled backup %d completed", bjob.id), bjob.serverID, "success")
			s.publish(notify.EventBackupCompleted, bjob.serverID, "info", "Scheduled backup completed")
		})
	}
}

// --- SSL auto-renew loop ---

// sslCheckOnce renews certificates with auto_renew=1 inside the renewal
// window. Certbot itself only renews when <30 days remain, so calling renew
// for certificates expiring within 30 days is safe; the ssl service updates
// expires_at only on success.
func (s *Scheduler) sslCheckOnce(ctx context.Context) {
	if s.deps.SSL == nil {
		return
	}
	certs, err := s.deps.SSL.Expiring(30 * 24 * time.Hour)
	if err != nil {
		s.logErr("ssl expiring query", err)
		return
	}
	for _, c := range certs {
		if !c.AutoRenew {
			continue
		}
		if err := s.renewCert(c.ID); err != nil {
			s.record(fmt.Sprintf("ssl auto-renew FAILED for %s: %v", c.Domain, err), c.ServerID, "error")
			s.alertFor(notify.EventSSLRenewFailed, c.ServerID, "warning", s.serverName(c.ServerID), fmt.Sprintf("SSL renewal for %s failed: %v", c.Domain, err))
			continue
		}
		s.record(fmt.Sprintf("ssl auto-renewed %s", c.Domain), c.ServerID, "success")
		s.publish(notify.EventSSLRenewed, c.ServerID, "info", fmt.Sprintf("SSL certificate for %s renewed", c.Domain))
	}
}

// renewCert renews one certificate by id.
func (s *Scheduler) renewCert(certID int64) error {
	return s.deps.SSL.Renew(certID)
}

// renewDomain finds the server's certificate for a domain and renews it.
func (s *Scheduler) renewDomain(serverID int64, domain string) error {
	certs, err := s.deps.SSL.List(serverID)
	if err != nil {
		return err
	}
	for _, c := range certs {
		if c.Domain == domain {
			return s.renewCert(c.ID)
		}
	}
	return fmt.Errorf("no certificate for domain %q on this server", domain)
}

func (s *Scheduler) logErr(what string, err error) {
	if s.deps.Log != nil && err != nil {
		s.deps.Log.Error("scheduler: "+what, "err", err)
	}
}
