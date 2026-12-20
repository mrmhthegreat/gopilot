package server

// audit_handlers.go: HTTP handlers for the audit log UI and read-only API.
//
// The audit journal is hash-chained and append-only (see internal/audit).
// This file exposes:
//   GET /api/audit        — returns the most recent N entries (read-only).
//   GET /api/audit/export — CSV or JSON export (admin only), for compliance
//                           or external log shipping (v0.1.1).
//   GET /audit            — renders the audit.html page.
//
// The list endpoint returns entries newest-first. If the journal is nil
// (master started without one), it returns an empty array so the UI shows
// the empty state instead of erroring.

import (
	"encoding/csv"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/mrmhthegreat/gopilot/internal/audit"
	"github.com/mrmhthegreat/gopilot/web"
)

// registerAuditRoutes wires /api/audit (read) and /audit (page).
// Called from Router().
func (s *Server) registerAuditRoutes(r *gin.Engine) {
	r.GET("/api/audit", s.requireAuth(), s.handleAuditList)
	r.GET("/api/audit/export", s.requireAuth(), s.requireRole("admin"), s.handleAuditExport)
	r.GET("/audit", s.requireAuth(), s.handleAuditPage)
}

// handleAuditExport streams the full audit journal as CSV (default) or JSON
// (?format=json). Only admins can export. The CSV quotes every field; the
// JSON is one entry per object in an array.
func (s *Server) handleAuditExport(c *gin.Context) {
	if s.audit == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": gin.H{"code": "no_journal", "message": "audit journal is not wired"}})
		return
	}
	entries, err := s.audit.AllEntries()
	if err != nil {
		s.log.Error("audit export", "err", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"message": "export failed"}})
		return
	}
	s.auditEvent(c, "exported audit journal ("+strconv.Itoa(len(entries))+" entries)", nil, "success")
	if c.Query("format") == "json" {
		c.Header("Content-Disposition", "attachment; filename=gopilot-audit.json")
		c.JSON(http.StatusOK, entries)
		return
	}
	c.Header("Content-Disposition", "attachment; filename=gopilot-audit.csv")
	c.Header("Content-Type", "text/csv; charset=utf-8")
	c.String(http.StatusOK, s.auditEntriesToCSV(entries))
}

// auditEntriesToCSV renders the journal as RFC 4180 CSV.
func (s *Server) auditEntriesToCSV(entries []audit.Entry) string {
	var b strings.Builder
	w := csv.NewWriter(&b)
	_ = w.Write([]string{"seq", "time", "actor", "action", "server_id", "ip", "result"}) // a strings.Builder never fails
	for _, e := range entries {
		serverID := ""
		if e.ServerID != nil {
			serverID = strconv.FormatInt(*e.ServerID, 10)
		}
		_ = w.Write([]string{
			strconv.FormatInt(e.Seq, 10), e.When.Format(time.RFC3339),
			csvText(e.Who), csvText(e.What), serverID, e.SourceIP, csvText(e.Result),
		})
	}
	w.Flush()
	return b.String()
}

// csvText stops a spreadsheet from running user-controlled text (such as an
// attempted login name) as a formula.
func csvText(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

// handleAuditList returns the most recent audit entries, newest first.
// An optional ?limit=N caps the response (the dashboard requests 8).
// F53: stub-friendly — returns an empty array when no journal is wired.
func (s *Server) handleAuditList(c *gin.Context) {
	if s.audit == nil {
		c.JSON(http.StatusOK, []any{})
		return
	}
	entries, err := s.audit.AllEntries()
	if err != nil {
		s.log.Error("audit list", "err", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{
			"code": "audit_list_failed", "message": "failed to list audit entries",
		}})
		return
	}
	// Newest first.
	out := make([]any, 0, len(entries))
	for i := len(entries) - 1; i >= 0; i-- {
		out = append(out, entries[i])
	}
	if l := c.Query("limit"); l != "" {
		if v, err := strconv.Atoi(l); err == nil && v > 0 && v < len(out) {
			out = out[:v]
		}
	}
	c.JSON(http.StatusOK, out)
}

// handleAuditPage renders the audit log web page.
func (s *Server) handleAuditPage(c *gin.Context) {
	data := web.PageData{
		Title:     "Audit Log",
		Active:    "audit",
		Page:      "audit.html",
		Username:  c.GetString("username"),
		Role:      c.GetString("role"),
		CSRFToken: s.csrfTokenForRequest(c),
		Nonce:     c.GetString("csp_nonce"),
	}
	s.renderPage(c, data)
}
