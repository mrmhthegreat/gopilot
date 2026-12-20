// Package server hosts the GoPilot Master HTTP server.
//
//	scope:
//	 - Gin server on :8443 (HTTPS, TLS 1.3).
//	 - Middleware: security headers (CSP, HSTS, X-Frame-Options, etc.),
//	   CSRF, rate-limiting, JWT auth, role enforcement, request logging
//	   with secret masking, vault-sealed gate.
//	 - Routes: /healthz, /readyz, /api/auth/*, /api/admin/vault/*,
//	   /api/admin/setup-token, / (login page), /dashboard.
//	 - When the vault is sealed, only /healthz and /api/admin/vault/unseal
//	   are served; everything else returns 503.
//
// The Agent mTLS listener on :8444 is separate.
package server

import (
	"database/sql"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/mrmhthegreat/gopilot/internal/agenthub"
	"github.com/mrmhthegreat/gopilot/internal/audit"
	"github.com/mrmhthegreat/gopilot/internal/auth"
	"github.com/mrmhthegreat/gopilot/internal/backup"
	"github.com/mrmhthegreat/gopilot/internal/cron"
	"github.com/mrmhthegreat/gopilot/internal/database"
	"github.com/mrmhthegreat/gopilot/internal/deploy"
	"github.com/mrmhthegreat/gopilot/internal/docker"
	"github.com/mrmhthegreat/gopilot/internal/files"
	"github.com/mrmhthegreat/gopilot/internal/keepalive"
	"github.com/mrmhthegreat/gopilot/internal/monitor"
	"github.com/mrmhthegreat/gopilot/internal/nginx"
	"github.com/mrmhthegreat/gopilot/internal/notify"
	"github.com/mrmhthegreat/gopilot/internal/security"
	"github.com/mrmhthegreat/gopilot/internal/server/hosts"
	"github.com/mrmhthegreat/gopilot/internal/ssl"
	"github.com/mrmhthegreat/gopilot/internal/terminal"
	"github.com/mrmhthegreat/gopilot/internal/vault"
	"github.com/mrmhthegreat/gopilot/web"
)

// Server holds all the services the HTTP server needs.
type Server struct {
	auth       *auth.Service
	vault      *vault.Vault
	jwt        *auth.JWTService
	log        *slog.Logger
	hosts      *hosts.Service
	nginx      *nginx.Service
	ssl        *ssl.Service
	terminal   *terminal.Manager
	termRouter *terminal.Router // browser-conn router for terminal events (G16)
	agentCmd   AgentCommander   // sends terminal.* commands to Agents (G16)
	deploy     *deploy.Service
	docker     *docker.Service
	database   *database.Service
	files      *files.Service
	backup     *backup.Service
	cron       *cron.Service
	security   *security.Service
	monitor    *monitor.Service
	keepalive  *keepalive.Service
	renderer   *web.Renderer
	audit      *audit.Journal  // C-10 fix: hash-chained audit journal
	notify     *notify.Service // G20: email notifications
	hub        *agenthub.Hub   // R-rot2: agent hub for signing-key rotation
	bus        *notify.Bus     // live UI event feed (alerts, server up/down, deploys)

	// 2FA enrollment confirm tracking: failed confirm attempts + a
	// short lockout, so a hijacked session cannot brute-force the
	// 6-digit code (settings_handlers.go).
	confirmMu     sync.Mutex
	confirmStates map[int64]*twoFAConfirmState

	// termTickets holds the single-use 2FA re-auth tickets required to
	// open a /ws/terminal connection (threat model 6.3: fresh 2FA per
	// terminal session). Created in New(); 60s TTL, single-use.
	termTickets *terminalTicketStore

	// Master identity for the public /api/master/fingerprint endpoint
	// (master_handlers.go). masterCertFP is the SHA-256 (hex) of the
	// master TLS cert DER; masterSigningPubKey is the base64 Ed25519
	// command-signing public key.
	masterCertFP        string
	masterSigningPubKey string

	// db is the underlying *sql.DB, used by infra handlers for IDOR ownership
	// checks (AUTH-7..AUTH-11). The services already hold their own *sql.DB;
	// this is here so handlers can run a single ownership SELECT without
	// adding a getter to every service.
	db             *sql.DB
	mu             sync.RWMutex
	csrfSecret     []byte
	hstsPreload    bool     // M-05 fix
	trustedProxies []string // H-09 fix

	// twoFACache caches the require_2fa admin setting (TWOFA-REQ, v0.1.1).
	twoFACache twoFACacheEntry
}

// twoFACacheEntry is a cached (value, checked-at) pair for the require_2fa
// admin setting.
type twoFACacheEntry struct {
	val bool
	at  time.Time
}

// SetDB wires the underlying *sql.DB so infra handlers can run ownership
// verification queries (AUTH-7..AUTH-11 fixes). Must be called before Router().
func (s *Server) SetDB(db *sql.DB) {
	s.db = db
}

// SetRenderer sets the template renderer.
func (s *Server) SetRenderer(r *web.Renderer) {
	s.renderer = r
}

// SetAuditJournal wires the hash-chained audit journal (C-10 fix). Security-
// relevant handlers record events to the journal; the journal is append-only
// and HMAC-chained so tampering is detectable.
func (s *Server) SetAuditJournal(j *audit.Journal) {
	s.audit = j
}

// SetTerminalRouter wires the terminal event Router (G16). The SAME instance
// must also be installed on the agenthub.Hub via hub.SetTerminalRouter so
// terminal.output events from Agents reach the browser WebSocket registered
// here by the /ws/terminal handler.
func (s *Server) SetTerminalRouter(tr *terminal.Router) {
	s.termRouter = tr
}

// SetAgentCommander wires the typed-command sender the terminal WS handler
// uses to reach Agents (terminal.start/input/resize/kill). The master's
// hubCommandAdapter (cmd/master/helpers.go) satisfies the interface.
func (s *Server) SetAgentCommander(cmd AgentCommander) {
	s.agentCmd = cmd
}

// SetTrustedProxies configures the trusted proxy CIDRs (H-09 fix). Pass nil
// to disable X-Forwarded-For handling entirely.
func (s *Server) SetTrustedProxies(proxies []string) {
	s.trustedProxies = proxies
}

// SetNotifyService wires the email notification Service (G20). Called by the
// master after the DB is open.
func (s *Server) SetNotifyService(n *notify.Service) {
	s.notify = n
}

// SetHub wires the AgentHub (used by the signing-key rotation endpoint,
// rotation_handlers.go). Called by the master after the hub is created.
func (s *Server) SetHub(h *agenthub.Hub) {
	s.hub = h
}

// SetBus wires the live event bus (alerts, server online/offline, deploy
// status) that /ws/notifications streams to connected browsers.
func (s *Server) SetBus(b *notify.Bus) {
	s.bus = b
}

// auditEvent records a best-effort entry in the hash-chained audit journal.
// Failures are logged but never fail the request: the audit trail must not
// become a denial-of-service vector on the API surface. The who/what come
// from the request context (username, client IP) set by requireAuth.
func (s *Server) auditEvent(c *gin.Context, what string, serverID *int64, result string) {
	if s.audit == nil {
		return
	}
	who := c.GetString("username")
	if who == "" {
		who = "user:" + strconv.FormatInt(c.GetInt64("user_id"), 10)
	}
	ip := c.ClientIP()
	if _, err := s.audit.Record(who, what, serverID, ip, result); err != nil {
		s.log.Error("audit record", "err", err, "what", what)
	}
}

// serverIDPtr is a small helper for auditEvent's *int64 parameter.
func serverIDPtr(id int64) *int64 { return &id }

// auditRaw records an audit entry with an explicit who/ip (used by the auth
// endpoints where the username is the REQUEST body, not the session).
func (s *Server) auditRaw(who, what string, serverID *int64, ip, result string) {
	if s.audit == nil {
		return
	}
	if who == "" {
		who = "anonymous"
	}
	if _, err := s.audit.Record(who, what, serverID, ip, result); err != nil {
		s.log.Error("audit record", "err", err, "what", what)
	}
}

// New creates a Server.
func New(authSvc *auth.Service, v *vault.Vault, jwt *auth.JWTService, log *slog.Logger) *Server {
	csrfSecret := make([]byte, 32)
	_, _ = readRandom(csrfSecret)
	return &Server{
		auth:          authSvc,
		vault:         v,
		jwt:           jwt,
		log:           log,
		csrfSecret:    []byte(hexEncode(csrfSecret)), // hex-encoded for clean transport
		termTickets:   newTerminalTicketStore(),
		confirmStates: make(map[int64]*twoFAConfirmState),
	}
}

// Router builds and returns the Gin engine with all routes and middleware.
func (s *Server) Router() *gin.Engine {
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	// H-09 fix: configure trusted proxies. If the operator hasn't set any,
	// pass nil so Gin returns the real remote addr (ignores X-Forwarded-For).
	// This makes per-IP brute-force protection actually work.
	_ = r.SetTrustedProxies(s.trustedProxies)

	// --- Middleware (order matters) ---
	r.Use(s.recoveryMiddleware())
	r.Use(s.securityHeadersMiddleware())
	r.Use(s.bodyLimitMiddleware()) // DoS-BODY fix: global 1 MiB body cap
	r.Use(s.requestLoggerMiddleware())
	r.Use(s.rateLimitMiddleware()) // G106: per-IP rate limit + X-RateLimit-* headers
	r.Use(s.vaultSealedGateMiddleware())
	r.Use(s.csrfMiddleware())
	r.Use(s.require2FAMiddleware()) // TWOFA-REQ: force enrollment when the admin enables the policy

	// --- Public routes ---
	r.GET("/healthz", s.handleHealthz)
	r.GET("/readyz", s.handleReadyz)

	// --- Public master identity (curl-able during agent setup) ---
	s.registerMasterRoutes(r)

	// --- OpenAPI spec + Swagger UI (G104, public) ---
	s.registerOpenAPIRoutes(r)

	// --- WebSocket endpoints on :8443 (G14, G15, G18) ---
	s.registerWSRoutes(r)

	// --- Embedded static files (CSS, JS) ---
	r.StaticFS("/static", http.FS(web.StaticFS()))

	// --- Auth routes (tokens are not valid credentials here either) ---
	r.POST("/api/auth/register", s.rejectAPITokens(), s.handleRegister)
	r.POST("/api/auth/login", s.rejectAPITokens(), s.handleLogin)
	r.POST("/api/auth/2fa/verify", s.rejectAPITokens(), s.handle2FAVerify)
	r.POST("/api/auth/refresh", s.rejectAPITokens(), s.handleRefresh)
	r.POST("/api/auth/logout", s.rejectAPITokens(), s.handleLogout)
	r.GET("/api/auth/me", s.requireAuth(), s.rejectAPITokens(), s.handleMe)

	// --- Admin routes (JWT only: API tokens are rejected) ---
	admin := r.Group("/api/admin", s.requireAuth(), s.requireRole(auth.RoleAdmin), s.rejectAPITokens())
	admin.GET("/vault/state", s.handleVaultState)
	admin.POST("/vault/unseal", s.handleVaultUnseal)
	admin.POST("/vault/seal", s.handleVaultSeal)
	admin.GET("/setup-token", s.handleSetupTokenGenerate)

	// --- Signing-key rotation (admin, rotation_handlers.go) ---
	s.registerSigningKeyRoutes(r)

	// --- Web UI ---
	r.GET("/", s.handleLoginPage)
	r.GET("/dashboard", s.requireAuth(), s.handleDashboard)

	// --- Servers + groups ---
	s.registerHostsRoutes(r)

	// --- Per-user server ACLs (AUTH-12) ---
	s.registerACLRoutes(r)

	// --- Sites, domains, SSL, terminal ---
	s.registerSitesRoutes(r)

	// --- Deployments ---
	s.registerDeployRoutes(r)

	// --- Docker, databases, files, backups, cron, security, monitor ---
	s.registerInfraRoutes(r)

	// --- Keep-alive ---
	s.registerKeepaliveRoutes(r)

	// --- Audit log (read-only UI + API) ---
	s.registerAuditRoutes(r)

	// --- API token management UI (G5) ---
	s.registerTokenRoutes(r)

	// --- 2FA / password change / admin settings UI (G8, G10, G128) ---
	s.registerSettingsRoutes(r)

	// --- User management UI (G129) ---
	s.registerUserRoutes(r)

	// --- Server groups UI (G130) ---
	s.registerServerGroupsRoutes(r)

	return r
}
