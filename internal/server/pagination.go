package server

// pagination.go: helper for clamping ?page=&?per_page= query params and
// returning (offset, limit) for SQL LIMIT/OFFSET (G105).
//
// Callers set the X-Total-Count header so the UI can render "showing 1-20 of
// 137" and pager controls. The list functions in this codebase don't yet
// expose a total-count return value, so callers pass len(result) for now;
// upgrading the services to return (rows, total) is a follow-up.

import (
	"strconv"

	"github.com/gin-gonic/gin"
)

const (
	paginateDefaultPerPage = 20
	paginateMaxPerPage     = 100
)

// paginate reads ?page= and ?per_page= from the query string, clamps them,
// and returns (offset, limit). Defaults: page=1, per_page=20. Max per_page=100.
//
// Bad input falls back to the defaults rather than erroring — pagination is a
// display concern, not a security control.
func paginate(c *gin.Context, defPerPage, maxPerPage int) (offset, limit int) {
	if defPerPage <= 0 {
		defPerPage = paginateDefaultPerPage
	}
	if maxPerPage <= 0 || maxPerPage > paginateMaxPerPage {
		maxPerPage = paginateMaxPerPage
	}
	page := 1
	if p := c.Query("page"); p != "" {
		if v, err := strconv.Atoi(p); err == nil && v > 0 {
			page = v
		}
	}
	per := defPerPage
	if p := c.Query("per_page"); p != "" {
		if v, err := strconv.Atoi(p); err == nil && v > 0 {
			per = v
		}
	}
	if per > maxPerPage {
		per = maxPerPage
	}
	if per < 1 {
		per = 1
	}
	offset = (page - 1) * per
	return offset, per
}

// setTotalCount sets X-Total-Count on the response. Use with paginate().
func setTotalCount(c *gin.Context, n int) {
	c.Header("X-Total-Count", strconv.Itoa(n))
}
