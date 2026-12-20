package cron

// scheduler_test.go: unit tests for the 5-field cron matcher used by the
// master's scheduler (internal/scheduler). A wrong matcher either never
// fires jobs or fires them every sweep — both are automation bugs.

import (
	"testing"
	"time"
)

// at builds a time from "2006-01-02 15:04" in UTC for readable cases.
func at(s string) time.Time {
	t, err := time.Parse("2006-01-02 15:04", s)
	if err != nil {
		panic(err)
	}
	return t
}

func TestMatchesBasic(t *testing.T) {
	cases := []struct {
		expr string
		tm   time.Time
		want bool
	}{
		// Every minute.
		{"* * * * *", at("2026-03-18 09:31"), true},
		// Exactly 3:00 every day.
		{"0 3 * * *", at("2026-03-18 03:00"), true},
		{"0 3 * * *", at("2026-03-18 03:01"), false},
		{"0 3 * * *", at("2026-03-18 02:59"), false},
		// Lists.
		{"0,30 * * * *", at("2026-03-18 09:30"), true},
		{"0,30 * * * *", at("2026-03-18 09:00"), true},
		{"0,30 * * * *", at("2026-03-18 09:15"), false},
		// Ranges.
		{"0 9-17 * * *", at("2026-03-18 12:00"), true},
		{"0 9-17 * * *", at("2026-03-18 18:00"), false},
		// Steps.
		{"*/15 * * * *", at("2026-03-18 09:45"), true},
		{"*/15 * * * *", at("2026-03-18 09:50"), false},
		{"0 */6 * * *", at("2026-03-18 12:00"), true},
		{"0 */6 * * *", at("2026-03-18 09:00"), false},
		// Range with step.
		{"10-50/10 * * * *", at("2026-03-18 09:30"), true},
		{"10-50/10 * * * *", at("2026-03-18 09:35"), false},
		// Day of week: 2026-03-18 is a Wednesday (3).
		{"0 9 * * 1-5", at("2026-03-18 09:00"), true},  // weekday
		{"0 9 * * 0,6", at("2026-03-18 09:00"), false}, // weekend only
		{"0 9 * * 0,6", at("2026-03-21 09:00"), true},  // Saturday (2026-03-21)
		// Sunday as 0 and as 7.
		{"0 9 * * 7", at("2026-03-22 09:00"), true}, // Sunday
		{"0 9 * * 0", at("2026-03-22 09:00"), true}, // Sunday
		// Day of month.
		{"0 0 1 * *", at("2026-03-01 00:00"), true},
		{"0 0 1 * *", at("2026-03-02 00:00"), false},
		// Vixie-cron DOM/DOW rule: both restricted -> OR.
		{"0 9 18 * 3", at("2026-03-18 09:00"), true},  // 18th AND Wednesday: both
		{"0 9 19 * 3", at("2026-03-19 09:00"), true},  // Thursday the 19th: DOM matches (OR)
		{"0 9 19 * 1", at("2026-03-19 09:00"), true},  // Thursday the 19th: DOM matches (OR)
		{"0 9 20 * 1", at("2026-03-19 09:00"), false}, // neither DOM (20) nor DOW (Monday)
		// Malformed expressions never fire.
		{"not a cron", at("2026-03-18 09:00"), false},
		{"* * * *", at("2026-03-18 09:00"), false},
		{"99 * * * *", at("2026-03-18 09:00"), false},
		{"*/0 * * * *", at("2026-03-18 09:00"), false},
	}
	for _, tc := range cases {
		if got := Matches(tc.expr, tc.tm); got != tc.want {
			t.Errorf("Matches(%q, %s) = %v, want %v", tc.expr, tc.tm.Format("2006-01-02 15:04"), got, tc.want)
		}
	}
}

func TestIsValidSchedule(t *testing.T) {
	good := []string{"* * * * *", "0 3 * * *", "*/5 * * 1-12 1-5", "0,30 9-17 * * 1-5"}
	for _, g := range good {
		if !IsValidSchedule(g) {
			t.Errorf("IsValidSchedule(%q) should be true", g)
		}
	}
	bad := []string{"", "* * * *", "* * * * * *", "60 * * * *", "* 24 * * *", "a * * * *", "*/0 * * * *"}
	for _, b := range bad {
		if IsValidSchedule(b) {
			t.Errorf("IsValidSchedule(%q) should be false", b)
		}
	}
}

// TestMatchesDoubleFireWindow guards the minute-truncation contract: the
// scheduler evaluates with UTC-truncated minutes, and the same expression
// must match the whole minute and not the next.
func TestMatchesDoubleFireWindow(t *testing.T) {
	base := at("2026-03-18 09:30")
	for _, sec := range []int{0, 15, 45} {
		tm := base.Add(time.Duration(sec) * time.Second)
		if !Matches("30 * * * *", tm.UTC().Truncate(time.Minute)) {
			t.Errorf("expression must match at second %d after truncation", sec)
		}
	}
	if Matches("30 * * * *", base.Add(time.Minute).UTC().Truncate(time.Minute)) {
		t.Error("expression must not match the next minute")
	}
}
