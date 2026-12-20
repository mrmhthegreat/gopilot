package scheduler

// fix_round4_test.go: regression tests for the v0.1.3 review-round fixes in
// the scheduler: panic recovery in job goroutines, the refresh-token purge
// that retries on failure instead of sleeping 24 hours, and honest audit
// results for failed cron jobs.

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mrmhthegreat/gopilot/internal/audit"
	"github.com/mrmhthegreat/gopilot/internal/auth"
	"github.com/mrmhthegreat/gopilot/internal/notify"
	_ "modernc.org/sqlite"
)

// logSink is an slog handler that records every message for assertions.
type logSink struct {
	mu       sync.Mutex
	messages []string
}

func (l *logSink) Enabled(_ context.Context, _ slog.Level) bool { return true }

func (l *logSink) Handle(_ context.Context, rec slog.Record) error {
	l.mu.Lock()
	l.messages = append(l.messages, rec.Message)
	l.mu.Unlock()
	return nil
}

func (l *logSink) WithAttrs([]slog.Attr) slog.Handler { return l }
func (l *logSink) WithGroup(string) slog.Handler      { return l }

func (l *logSink) count(what string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, m := range l.messages {
		if strings.Contains(m, what) {
			n++
		}
	}
	return n
}

// TestScheduler_JobPanicRecovered: a panicking job body must be recovered,
// logged and audited — before the safeGo wrapper, any panic in a job
// goroutine crashed the whole master process.
func TestScheduler_JobPanicRecovered(t *testing.T) {
	sink := &logSink{}
	s := New(Deps{Log: slog.New(sink), Bus: notify.NewBus()})
	ran := make(chan struct{})
	s.safeGo("test job", func() {
		defer close(ran)
		panic("boom: deliberate test panic")
	})
	<-ran
	waitFor(t, "the panic to be recovered and logged", func() bool {
		return sink.count("PANIC recovered") == 1
	})
}

// newPurgeDB opens a throwaway sqlite DB with the init migration applied
// (refresh_tokens lives in 000001).
func newPurgeDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", fmt.Sprintf("file:purge_%s?mode=memory&cache=shared", t.Name()))
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Clean("../db/migrations/000001_init.up.sql"))
	if err != nil {
		t.Fatalf("read init migration: %v", err)
	}
	if _, err := db.Exec(string(b)); err != nil {
		t.Fatalf("apply init migration: %v", err)
	}
	return db
}

// TestScheduler_PurgeRetriesAfterFailure: a failed purge must run again on
// the NEXT sweep — the old code stamped the time before the attempt, so one
// failure silently slept for a full day.
func TestScheduler_PurgeRetriesAfterFailure(t *testing.T) {
	sink := &logSink{}
	db := newPurgeDB(t)
	db.Close() // every query now fails: the purge must still be retried
	s := New(Deps{Auth: auth.New(db, nil, nil), Log: slog.New(sink)})

	s.purgeRefreshTokens() // fails
	waitFor(t, "the first failed purge to be logged", func() bool {
		return sink.count("refresh token purge") == 1
	})
	s.mu.Lock()
	next := s.purgeNext
	s.mu.Unlock()
	if !next.IsZero() {
		t.Fatalf("a FAILED purge must not advance the next-run time, got %s", next)
	}

	s.purgeRefreshTokens() // retried on the next sweep, not after 24h
	waitFor(t, "the second purge attempt to be logged", func() bool {
		return sink.count("refresh token purge") == 2
	})
}

// TestScheduler_PurgeSuccessWaits24h: after a successful purge the next one
// waits a full day — an immediate second call must not re-run the DELETE.
func TestScheduler_PurgeSuccessWaits24h(t *testing.T) {
	sink := &logSink{}
	db := newPurgeDB(t)
	t.Cleanup(func() { db.Close() })
	s := New(Deps{Auth: auth.New(db, nil, nil), Log: slog.New(sink)})

	s.purgeRefreshTokens() // succeeds (0 rows)
	s.mu.Lock()
	next := s.purgeNext
	s.mu.Unlock()
	if next.IsZero() || time.Until(next) < 23*time.Hour {
		t.Fatalf("after a successful purge the next run must be ~24h away, got %s", next)
	}

	s.purgeRefreshTokens() // must be skipped, not rescheduled
	s.mu.Lock()
	next2 := s.purgeNext
	s.mu.Unlock()
	if !next2.Equal(next) {
		t.Fatalf("a skipped purge must not move the next-run time: %s -> %s", next, next2)
	}
}

// TestScheduler_FailedCronRunAuditedAsError: a failed cron job must be
// recorded in the audit journal with result "error" — it used to be recorded
// as "success" with the failure buried in the message text.
func TestScheduler_FailedCronRunAuditedAsError(t *testing.T) {
	s, _, db, _ := newSchedulerEnv(t)
	store := audit.NewMemoryStore()
	s.deps.Audit = audit.New(store, []byte("round4-test-hmac-key"))

	// job_type backup with invalid params JSON -> "failed: bad params JSON".
	if _, err := db.Exec(`INSERT INTO cron_jobs (server_id, name, schedule, job_type, params, enabled, created_at)
                VALUES (1, 'broken', '* * * * *', 'backup', '{invalid json', 1, ?)`, time.Now()); err != nil {
		t.Fatal(err)
	}
	s.scheduleOnce(context.Background())
	waitFor(t, "the failed cron run to be audited as an error", func() bool {
		entries, _ := store.AllEntries()
		for _, e := range entries {
			if strings.Contains(e.What, `cron job "broken"`) && e.Result == "error" {
				return true
			}
		}
		return false
	})
}
