package cron

import "testing"

func TestCreateAcceptsStepSchedules(t *testing.T) {
	for _, expr := range []string{"*/5 * * * *", "0 */2 * * *", "*/15 9-17 * * 1-5", "0 9 * * 0-5", "0,30 * * * 0-6"} {
		if !cronRegex.MatchString(expr) || !IsValidSchedule(expr) {
			t.Errorf("%q should be accepted", expr)
		}
	}
	for _, expr := range []string{"* * * *", "60 * * * *", "* * * * 8", "@daily", "*/0 * * * *", "5-1 * * * *"} {
		if cronRegex.MatchString(expr) && IsValidSchedule(expr) {
			t.Errorf("%q should be rejected", expr)
		}
	}
}

func TestSundayInDayOfWeekRanges(t *testing.T) {
	sunday, saturday := at("2026-03-22 09:00"), at("2026-03-21 09:00")
	for _, expr := range []string{"0 9 * * 0-5", "0 9 * * 5-7", "0 9 * * 0", "0 9 * * 7", "0 9 * * */2"} {
		if !Matches(expr, sunday) {
			t.Errorf("%q should match Sunday", expr)
		}
	}
	if Matches("0 9 * * 0-5", saturday) {
		t.Error("0-5 must not match Saturday")
	}
}
