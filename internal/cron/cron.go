// Package cron implements the cron job manager .
//
// Structured schedule + allowlisted job types (no raw shell by default).
package cron

import (
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Allowlisted job types (no raw shell).
var AllowlistedTypes = map[string]bool{
	"backup": true, "deploy": true, "ssl_renew": true, "health_check": true,
	"db_dump": true, "log_rotate": true,
}

var cronRegex = regexp.MustCompile(`^(\*|[0-9,\-\/]+)\s+(\*|[0-9,\-\/]+)\s+(\*|[0-9,\-\/]+)\s+(\*|[0-9,\-\/]+)\s+(\*|[0-9,\-\/]+)$`)

// Job is a cron job.
type Job struct {
	ID         int64      `json:"id"`
	ServerID   int64      `json:"server_id"`
	Name       string     `json:"name"`
	Schedule   string     `json:"schedule"`
	JobType    string     `json:"job_type"`
	Params     string     `json:"params,omitempty"`
	Enabled    bool       `json:"enabled"`
	LastRunAt  *time.Time `json:"last_run_at,omitempty"`
	LastStatus string     `json:"last_status,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

type CommandSender interface {
	SendCommand(serverID int64, action string, params map[string]any) (string, error)
}

type Service struct {
	db    *sql.DB
	agent CommandSender
}

func NewService(db *sql.DB, agent CommandSender) *Service {
	return &Service{db: db, agent: agent}
}

// Create creates a cron job with an allowlisted type.
func (s *Service) Create(serverID int64, name, schedule, jobType, params string) (*Job, error) {
	if !cronRegex.MatchString(schedule) || !IsValidSchedule(schedule) {
		return nil, fmt.Errorf("invalid cron schedule %q", schedule)
	}
	if !AllowlistedTypes[jobType] {
		return nil, fmt.Errorf("job type %q is not allowlisted (no raw shell)", jobType)
	}
	now := time.Now()
	res, err := s.db.Exec(
		`INSERT INTO cron_jobs (server_id, name, schedule, job_type, params, enabled, created_at) VALUES (?, ?, ?, ?, ?, 1, ?)`,
		serverID, name, schedule, jobType, params, now,
	)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return &Job{ID: id, ServerID: serverID, Name: name, Schedule: schedule, JobType: jobType, Params: params, Enabled: true, CreatedAt: now}, nil
}

// List returns all cron jobs for a server.
func (s *Service) List(serverID int64) ([]Job, error) {
	rows, err := s.db.Query(`SELECT id, server_id, name, schedule, job_type, params, enabled, last_run_at, last_status, created_at FROM cron_jobs WHERE server_id = ?`, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Job
	for rows.Next() {
		var j Job
		var enabled int
		var lastRun sql.NullTime
		var lastStatus sql.NullString
		if err := rows.Scan(&j.ID, &j.ServerID, &j.Name, &j.Schedule, &j.JobType, &j.Params, &enabled, &lastRun, &lastStatus, &j.CreatedAt); err != nil {
			return nil, err
		}
		j.Enabled = enabled != 0
		if lastRun.Valid {
			t := lastRun.Time
			j.LastRunAt = &t
		}
		j.LastStatus = lastStatus.String
		out = append(out, j)
	}
	return out, nil
}

// Delete removes a cron job.
func (s *Service) Delete(id int64) error {
	_, err := s.db.Exec(`DELETE FROM cron_jobs WHERE id = ?`, id)
	return err
}

// Toggle enables/disables a cron job.
func (s *Service) Toggle(id int64, enabled bool) error {
	e := 0
	if enabled {
		e = 1
	}
	_, err := s.db.Exec(`UPDATE cron_jobs SET enabled = ? WHERE id = ?`, e, id)
	return err
}

// ValidateJobType checks a job type is allowlisted.
func ValidateJobType(t string) error {
	if !AllowlistedTypes[t] {
		return errors.New("job type not allowlisted")
	}
	return nil
}

// --- schedule matching (used by the master's scheduler) ---

// Matches reports whether the 5-field cron expression fires at time t
// (minute hour day-of-month month day-of-week). Supported field syntax:
// "*", "a", "a-b", "*/n", "a-b/n", "a,b,c" (each item may itself be a range
// or single value). Day-of-week uses 0-7 with both 0 and 7 meaning Sunday.
//
// A job fires when ALL five fields match; the DOM/DOW pair follows the
// classic Vixie-cron rule: if BOTH are restricted (not "*"), a match on
// EITHER is enough.
func Matches(expr string, t time.Time) bool {
	fields := strings.Fields(expr)
	if len(fields) != 5 {
		return false
	}
	minute := t.Minute()
	hour := t.Hour()
	dom := t.Day()
	month := int(t.Month())
	// Convert Sunday=0 to 7 for the dow field, keeping 0 and 7 equal.
	dow := int(t.Weekday())
	if dow == 0 {
		dow = 7
	}
	mMin, err := fieldMatches(fields[0], minute, 0, 59)
	if err != nil || !mMin {
		return false
	}
	mHour, err := fieldMatches(fields[1], hour, 0, 23)
	if err != nil || !mHour {
		return false
	}
	mMonth, err := fieldMatches(fields[3], month, 1, 12)
	if err != nil || !mMonth {
		return false
	}
	mDom, err := fieldMatches(fields[2], dom, 1, 31)
	if err != nil {
		return false
	}
	mDow, err := fieldMatches(fields[4], dow, 0, 7)
	if err != nil {
		return false
	}
	// Vixie-cron DOM/DOW rule.
	domRestricted := fields[2] != "*"
	dowRestricted := fields[4] != "*"
	if domRestricted && dowRestricted {
		return mDom || mDow
	}
	return mDom && mDow
}

// fieldMatches evaluates one cron field against a value.
func fieldMatches(field string, val, min, max int) (bool, error) {
	for _, item := range strings.Split(field, ",") {
		ok, err := itemMatches(item, val, min, max)
		if err != nil {
			return false, err
		}
		if ok {
			return true, nil
		}
	}
	return false, nil
}

// itemMatches evaluates one comma-separated item: "*", "a", "a-b",
// "*/n", "a-b/n" (with 0 and 7 both meaning Sunday in the dow field).
func itemMatches(item string, val, min, max int) (bool, error) {
	if item == "" {
		return false, errors.New("empty cron item")
	}
	// Split off the step.
	base, step := item, 1
	if i := strings.Index(item, "/"); i >= 0 {
		base = item[:i]
		stepStr := item[i+1:]
		n, err := strconv.Atoi(stepStr)
		if err != nil || n <= 0 {
			return false, fmt.Errorf("invalid step %q", stepStr)
		}
		step = n
	}
	lo, hi := min, max
	switch {
	case base == "*":
		// full range
	default:
		if i := strings.Index(base, "-"); i >= 0 {
			loStr, hiStr := base[:i], base[i+1:]
			l, err := strconv.Atoi(loStr)
			if err != nil {
				return false, fmt.Errorf("invalid range %q", base)
			}
			h, err := strconv.Atoi(hiStr)
			if err != nil {
				return false, fmt.Errorf("invalid range %q", base)
			}
			// Day-of-week: 0 and 7 are both Sunday.
			if l == 0 && min == 0 && max == 7 {
				l = 7
			}
			lo, hi = l, h
		} else {
			v, err := strconv.Atoi(base)
			if err != nil {
				return false, fmt.Errorf("invalid value %q", base)
			}
			// Day-of-week: 0 and 7 are both Sunday.
			if v == 0 && min == 0 && max == 7 {
				v = 7
			}
			lo, hi = v, v
		}
	}
	if lo < min || hi > max || lo > hi {
		return false, fmt.Errorf("value %q out of range %d-%d", item, min, max)
	}
	if val < lo || val > hi {
		return false, nil
	}
	if step == 1 {
		return true, nil
	}
	return (val-lo)%step == 0, nil
}

// IsValidSchedule reports whether the 5-field expression is well-formed
// (all fields parse).
func IsValidSchedule(expr string) bool {
	fields := strings.Fields(expr)
	if len(fields) != 5 {
		return false
	}
	ranges := [][2]int{{0, 59}, {0, 23}, {1, 31}, {1, 12}, {0, 7}}
	for i, f := range fields {
		if _, err := fieldMatches(f, 0, ranges[i][0], ranges[i][1]); err != nil {
			return false
		}
	}
	return true
}

// MarkRun records the outcome of a scheduled job run (last_run_at/last_status).
func (s *Service) MarkRun(id int64, status string) error {
	_, err := s.db.Exec(`UPDATE cron_jobs SET last_run_at = ?, last_status = ? WHERE id = ?`, time.Now(), status, id)
	return err
}

// DueJob is a cron job the scheduler considers firing.
type DueJob struct {
	ID       int64
	ServerID int64
	Name     string
	Schedule string
	JobType  string
	Params   string
	LastRun  *time.Time
}

// DueJobs returns all enabled jobs whose schedule matches time t. The
// scheduler further checks last_run_at itself to avoid double-firing inside
// the same minute.
func (s *Service) DueJobs(t time.Time) ([]DueJob, error) {
	rows, err := s.db.Query(`SELECT id, server_id, name, schedule, job_type, params, last_run_at FROM cron_jobs WHERE enabled = 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DueJob
	for rows.Next() {
		var j DueJob
		var lastRun sql.NullTime
		if err := rows.Scan(&j.ID, &j.ServerID, &j.Name, &j.Schedule, &j.JobType, &j.Params, &lastRun); err != nil {
			return nil, err
		}
		if lastRun.Valid {
			lr := lastRun.Time
			j.LastRun = &lr
		}
		if Matches(j.Schedule, t) {
			out = append(out, j)
		}
	}
	return out, nil
}
