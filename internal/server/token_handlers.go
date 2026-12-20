package server

// token_handlers.go: HTTP handlers for the API token management UI (G5).
//
// Endpoints:
//   GET    /api/tokens           list the caller's tokens (no plaintext)
//   POST   /api/tokens           create a token (returns plaintext ONCE)
//   DELETE /api/tokens/:id       revoke a token
//   GET    /settings/tokens      web UI page
//
// The token table is `api_tokens` (created by migration 000001; migration
// 000009 adds the `scopes` JSON column). The plaintext token is 32 bytes of
// random, hex-encoded (64 chars). The DB stores only the SHA-256 hash so a DB
// leak can't be replayed.

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/mhmhthegreat/gopilot/web"
)

// Context keys set by requireAuth.
const (
	authKindJWT      = "jwt"       // session cookie / Bearer JWT
	authKindAPIToken = "api_token" // gp_tok_ API token
)

// apiTokenPrefix is the mandatory plaintext prefix of every API token.
const apiTokenPrefix = "gp_tok_"

// scopeAll is the wildcard scope (full access; read_only still applies).
const scopeAll = "*"

// allowedTokenScopes is the allowlist accepted by POST /api/tokens. Every
// scope is <area>:read or <area>:write, plus the "*" wildcard.
var allowedTokenScopes = map[string]bool{
	"*":               true,
	"servers:read":    true,
	"servers:write":   true,
	"sites:read":      true,
	"sites:write":     true,
	"deploy:read":     true,
	"deploy:write":    true,
	"files:read":      true,
	"files:write":     true,
	"backups:read":    true,
	"backups:write":   true,
	"cron:read":       true,
	"cron:write":      true,
	"databases:read":  true,
	"databases:write": true,
	"docker:read":     true,
	"docker:write":    true,
	"security:read":   true,
	"security:write":  true,
	"monitor:read":    true,
	"monitor:write":   true,
	"keepalive:read":  true,
	"keepalive:write": true,
}

// AllowedTokenScopes returns the sorted scope allowlist (for API docs/UI).
func AllowedTokenScopes() []string {
	out := make([]string, 0, len(allowedTokenScopes))
	for k := range allowedTokenScopes {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// APIToken mirrors the api_tokens row, without the hash.
type APIToken struct {
	ID         int64      `json:"id"`
	UserID     int64      `json:"user_id,omitempty"`
	Name       string     `json:"name"`
	Scopes     []string   `json:"scopes"`
	ReadOnly   bool       `json:"read_only"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// SetTokenRoutes registers the API token management routes (requireAuth).
// Token management is NOT itself token-accessible (rejectAPITokens): a
// leaked token must not be able to mint more tokens.
func (s *Server) registerTokenRoutes(r *gin.Engine) {
	api := r.Group("/api/tokens", s.requireAuth(), s.rejectAPITokens())
	api.GET("", s.handleTokensList)
	api.POST("", s.handleTokensCreate)
	api.DELETE("/:id", s.handleTokensRevoke)

	// Web UI page.
	r.GET("/settings/tokens", s.requireAuth(), s.rejectAPITokens(), s.handleTokensPage)
}

// --- API ---

func (s *Server) handleTokensList(c *gin.Context) {
	uid := c.GetInt64("user_id")
	tokens, err := s.listTokensForUser(uid)
	if err != nil {
		s.log.Error("tokens list", "err", err, "user", uid)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal_error", "message": "failed to list tokens"}})
		return
	}
	c.Header("X-Total-Count", strconv.Itoa(len(tokens)))
	c.JSON(http.StatusOK, tokens)
}

func (s *Server) handleTokensCreate(c *gin.Context) {
	uid := c.GetInt64("user_id")
	var body struct {
		Name      string   `json:"name" binding:"required"`
		Scopes    []string `json:"scopes"`
		ReadOnly  bool     `json:"read_only"`
		ExpiresIn int      `json:"expires_in_days"` // 0 = no expiry
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_input", "message": "name is required"}})
		return
	}
	// Scope enforcement: validate against the allowlist. Default for a
	// new token without scopes is ["*"] (full access) — the read_only
	// flag is still honored for non-GET methods.
	scopes := body.Scopes
	if len(scopes) == 0 {
		scopes = []string{scopeAll}
	}
	for _, sc := range scopes {
		if !allowedTokenScopes[sc] {
			c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{
				"code": "invalid_scope", "scope": sc,
				"message": "unknown scope; allowed: " + strings.Join(AllowedTokenScopes(), ", "),
			}})
			return
		}
	}
	// Generate the plaintext token + hash.
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal_error", "message": "rand failed"}})
		return
	}
	plaintext := apiTokenPrefix + hex.EncodeToString(b)
	hash := sha256.Sum256([]byte(plaintext))
	hashHex := hex.EncodeToString(hash[:])

	scopesJSON, _ := json.Marshal(scopes)
	now := time.Now()
	var expiresAt *time.Time
	if body.ExpiresIn > 0 {
		t := now.Add(time.Duration(body.ExpiresIn) * 24 * time.Hour)
		expiresAt = &t
	}
	res, err := s.db.Exec(
		`INSERT INTO api_tokens (user_id, name, token_hash, scopes, read_only, expires_at, created_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		uid, body.Name, hashHex, string(scopesJSON), boolToInt(body.ReadOnly), expiresAt, now,
	)
	if err != nil {
		s.log.Error("tokens create", "err", err, "user", uid)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "create_failed", "message": "failed to create token"}})
		return
	}
	id, _ := res.LastInsertId()
	c.JSON(http.StatusCreated, gin.H{
		"id":         id,
		"name":       body.Name,
		"scopes":     scopes,
		"read_only":  body.ReadOnly,
		"created_at": now,
		"token":      plaintext,
		"warning":    "This token is shown once. Store it securely.",
		"note":       "Default scopes for a new token without an explicit scopes list is [\"*\"] (full access); read_only still blocks non-GET methods.",
	})
}

// authenticateAPIToken resolves a gp_tok_ plaintext token to its owning user
// and stamps the gin context with the token's authorization data:
//
//	auth_kind = "api_token"
//	scopes    = map[string]bool (token's scopes; legacy NULL rows -> ["*"])
//	read_only = bool
//
// plus user_id/username/role like a JWT would. Aborts with 401 (and returns
// false) when the token is unknown, expired, or its user no longer exists.
// The SHA-256 hash lookup means a DB leak can't be replayed. Uses
// s.auth.DB() (always non-nil) rather than s.db so the middleware never
// panics on partially-wired servers (e.g. unit tests).
func (s *Server) authenticateAPIToken(c *gin.Context, plaintext string) bool {
	sum := sha256.Sum256([]byte(plaintext))
	hashHex := hex.EncodeToString(sum[:])
	var (
		userID     int64
		scopesJSON sql.NullString
		ro         int
		expires    sql.NullTime
	)
	err := s.auth.DB().QueryRow(
		`SELECT user_id, scopes, read_only, expires_at FROM api_tokens WHERE token_hash = ?`,
		hashHex,
	).Scan(&userID, &scopesJSON, &ro, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": gin.H{
			"code": "invalid_token", "message": "invalid or expired token",
		}})
		return false
	}
	if err != nil {
		s.log.Error("api token lookup", "err", err)
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": gin.H{
			"code": "invalid_token", "message": "invalid or expired token",
		}})
		return false
	}
	if expires.Valid && time.Now().After(expires.Time) {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": gin.H{
			"code": "invalid_token", "message": "token expired",
		}})
		return false
	}
	u, err := s.auth.GetUserByID(userID)
	if err != nil || u == nil {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": gin.H{
			"code": "invalid_token", "message": "invalid or expired token",
		}})
		return false
	}
	// Decode the scopes JSON. Legacy rows (NULL scopes, pre-scope tokens)
	// and tokens stored with an empty/invalid JSON default to ["*"]
	// (full access, read_only still honored) — documented backward-compat.
	scopes := map[string]bool{}
	if scopesJSON.Valid && scopesJSON.String != "" {
		var list []string
		if json.Unmarshal([]byte(scopesJSON.String), &list) == nil {
			for _, sc := range list {
				scopes[sc] = true
			}
		}
	}
	if len(scopes) == 0 {
		scopes[scopeAll] = true
	}
	c.Set("user_id", u.ID)
	c.Set("username", u.Username)
	c.Set("role", u.Role)
	c.Set("auth_kind", authKindAPIToken)
	c.Set("scopes", scopes)
	c.Set("read_only", ro != 0)
	// Best-effort last_used_at (never fails the request).
	_, _ = s.auth.DB().Exec(`UPDATE api_tokens SET last_used_at = ? WHERE token_hash = ?`, time.Now(), hashHex)
	return true
}

func (s *Server) handleTokensRevoke(c *gin.Context) {
	uid := c.GetInt64("user_id")
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "invalid_id"}})
		return
	}
	// Ownership check: only the owner can revoke their own token.
	var owner int64
	err = s.db.QueryRow(`SELECT user_id FROM api_tokens WHERE id = ?`, id).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "not_found"}})
		return
	}
	if err != nil {
		s.log.Error("tokens revoke lookup", "err", err, "token", id)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal_error"}})
		return
	}
	if owner != uid && c.GetString("role") != "admin" {
		c.JSON(http.StatusForbidden, gin.H{"error": gin.H{"code": "forbidden", "message": "not your token"}})
		return
	}
	if _, err := s.db.Exec(`DELETE FROM api_tokens WHERE id = ?`, id); err != nil {
		s.log.Error("tokens revoke delete", "err", err, "token", id)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal_error"}})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// listTokensForUser loads the caller's tokens, decoding the scopes JSON.
func (s *Server) listTokensForUser(uid int64) ([]APIToken, error) {
	rows, err := s.db.Query(
		`SELECT id, name, COALESCE(scopes, '[]'), read_only, last_used_at, expires_at, created_at
                 FROM api_tokens WHERE user_id = ? ORDER BY id DESC`,
		uid,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []APIToken
	for rows.Next() {
		var t APIToken
		var scopesJSON string
		var ro int
		var lastUsed sql.NullTime
		var expires sql.NullTime
		if err := rows.Scan(&t.ID, &t.Name, &scopesJSON, &ro, &lastUsed, &expires, &t.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(scopesJSON), &t.Scopes)
		if t.Scopes == nil {
			t.Scopes = []string{}
		}
		t.ReadOnly = ro != 0
		if lastUsed.Valid {
			lu := lastUsed.Time
			t.LastUsedAt = &lu
		}
		if expires.Valid {
			ex := expires.Time
			t.ExpiresAt = &ex
		}
		out = append(out, t)
	}
	return out, nil
}

// --- Web UI ---

func (s *Server) handleTokensPage(c *gin.Context) {
	data := web.PageData{
		Title:     "API Tokens",
		Active:    "tokens",
		Page:      "settings_tokens.html",
		Username:  c.GetString("username"),
		Role:      c.GetString("role"),
		CSRFToken: s.csrfTokenForRequest(c),
		Nonce:     c.GetString("csp_nonce"),
	}
	s.renderer.RenderPageWithLayout(c.Writer, data)
}

// boolToInt returns 1 for true, 0 for false (SQLite has no native bool).
func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
