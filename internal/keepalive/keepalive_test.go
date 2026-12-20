package keepalive

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

type mockAgent struct {
	resp string
	err  error
}

func (m *mockAgent) SendCommand(serverID int64, action string, params map[string]any) (string, error) {
	if m.err != nil {
		return "", m.err
	}
	return m.resp, nil
}

func testService(t *testing.T) *Service {
	db, err := sql.Open("sqlite", "file::memory:?cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	// Apply migrations.
	for _, path := range []string{
		"../db/migrations/000001_init.up.sql",
		"../db/migrations/000002_servers.up.sql",
		"../db/migrations/000008_keepalive.up.sql",
	} {
		b, err := os.ReadFile(filepath.Clean(path))
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if _, err := db.Exec(string(b)); err != nil {
			t.Fatalf("apply %s: %v", path, err)
		}
	}
	db.Exec(`INSERT INTO servers (uuid, name, ip, status) VALUES ('srv-1', 'test', '10.0.0.1', 'online')`)
	return NewService(db, &mockAgent{resp: "ok"})
}

// TestGet_Defaults verifies the default settings (OFF, 2h, 10min, 25% CPU).
func TestGet_Defaults(t *testing.T) {
	s := testService(t)
	st, err := s.Get(1)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if st.Enabled {
		t.Error("keep-alive should be OFF by default")
	}
	if st.IntervalHours != 2 {
		t.Errorf("interval = %d, want 2", st.IntervalHours)
	}
	if st.DurationMinutes != 10 {
		t.Errorf("duration = %d, want 10", st.DurationMinutes)
	}
	if st.TargetCPUPct != 25 {
		t.Errorf("target_cpu = %d, want 25", st.TargetCPUPct)
	}
}

// TestSave_ValidatesInterval verifies interval bounds.
func TestSave_ValidatesInterval(t *testing.T) {
	s := testService(t)
	for _, h := range []int{0, 25, 100} {
		_, err := s.Save(1, true, h, 10, 25)
		if err == nil {
			t.Errorf("interval %d should be rejected", h)
		}
	}
}

// TestSave_ValidatesDuration verifies duration bounds (max 30 = hard limit).
func TestSave_ValidatesDuration(t *testing.T) {
	s := testService(t)
	for _, d := range []int{0, 31, 60} {
		_, err := s.Save(1, true, 2, d, 25)
		if err == nil {
			t.Errorf("duration %d should be rejected (max %d)", d, MaxDurationMinutes)
		}
	}
	// Valid durations.
	for _, d := range []int{1, 10, 30} {
		_, err := s.Save(1, true, 2, d, 25)
		if err != nil {
			t.Errorf("duration %d should be valid: %v", d, err)
		}
	}
}

// TestSave_ValidatesTargetCPU verifies CPU target is 25-30%.
func TestSave_ValidatesTargetCPU(t *testing.T) {
	s := testService(t)
	for _, c := range []int{0, 20, 31, 50, 100} {
		_, err := s.Save(1, true, 2, 10, c)
		if err == nil {
			t.Errorf("target_cpu %d should be rejected (must be 25-30)", c)
		}
	}
	for _, c := range []int{25, 27, 30} {
		_, err := s.Save(1, true, 2, 10, c)
		if err != nil {
			t.Errorf("target_cpu %d should be valid: %v", c, err)
		}
	}
}

// TestRunNow_Disabled verifies RunNow fails when disabled.
func TestRunNow_Disabled(t *testing.T) {
	s := testService(t)
	err := s.RunNow(1)
	if err == nil {
		t.Fatal("RunNow should fail when disabled")
	}
}

// TestRunNow_Enabled verifies RunNow sends the typed action when enabled.
func TestRunNow_Enabled(t *testing.T) {
	s := testService(t)
	s.Save(1, true, 2, 10, 25)
	if err := s.RunNow(1); err != nil {
		t.Fatalf("RunNow: %v", err)
	}
	// Verify last_run_at was recorded.
	st, _ := s.Get(1)
	if st.LastRunAt == nil {
		t.Error("last_run_at should be set after RunNow")
	}
	if st.LastRunDuration == nil {
		t.Error("last_run_duration should be set")
	}
}

// TestShouldRun_Disabled verifies ShouldRun returns false when disabled.
func TestShouldRun_Disabled(t *testing.T) {
	s := testService(t)
	run, err := s.ShouldRun(1, time.Now())
	if err != nil {
		t.Fatalf("ShouldRun: %v", err)
	}
	if run {
		t.Error("should not run when disabled")
	}
}

// TestShouldRun_NeverRun verifies ShouldRun returns true when never run.
func TestShouldRun_NeverRun(t *testing.T) {
	s := testService(t)
	s.Save(1, true, 2, 10, 25)
	run, _ := s.ShouldRun(1, time.Now())
	if !run {
		t.Error("should run when never run before")
	}
}

// TestShouldRun_RecentlyRun verifies ShouldRun returns false when recently run.
func TestShouldRun_RecentlyRun(t *testing.T) {
	s := testService(t)
	s.Save(1, true, 2, 10, 25)
	s.RunNow(1) // sets last_run_at to now
	run, _ := s.ShouldRun(1, time.Now())
	if run {
		t.Error("should not run immediately after a run")
	}
}

// TestShouldRun_AfterInterval verifies ShouldRun returns true after the interval.
func TestShouldRun_AfterInterval(t *testing.T) {
	s := testService(t)
	s.Save(1, true, 2, 10, 25)
	s.RunNow(1)
	// Simulate time 3 hours later (past the 2h interval + jitter).
	future := time.Now().Add(3 * time.Hour)
	run, _ := s.ShouldRun(1, future)
	if !run {
		t.Error("should run after the interval has passed")
	}
}

// TestNotice verifies the notice text mentions Oracle and the supported path.
func TestNotice(t *testing.T) {
	if Notice == "" {
		t.Fatal("Notice should not be empty")
	}
	// Must mention it's a workaround, not official, and Pay-As-You-Go.
	for _, s := range []string{"workaround", "Oracle", "Pay-As-You-Go", "own risk"} {
		if !contains(Notice, s) {
			t.Errorf("Notice should mention %q", s)
		}
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
