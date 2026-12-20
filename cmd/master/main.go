// Package main is the gopilot-master binary entry point.
//
//	scope:
//	 - Loads config.
//	 - Opens the DB and runs migrations.
//	 - Initializes / unseals the vault (first run prompts for a passphrase or
//	   reads GOPILOT_VAULT_KEY; subsequent runs unseal against the stored
//	   verification token).
//	 - Loads (or, on first run, generates and persists) the CA, JWT signing
//	   key, and command-signing key from a vault-encrypted settings entry
//	   (CRYPTO-1/2/3 + C-01 fix: keys now survive restarts).
//	 - Generates the Master TLS cert (signed by the persisted CA).
//	 - Derives the Argon2id pepper and audit HMAC key from the vault master
//	   key (M-10 / C-10 fix) and wires them into the auth service and audit
//	   journal.
//	 - Wires the TOTP encryptor adapter (C-12 fix).
//	 - Prints a one-time setup token path on first run (H-18 fix: the token
//	   value is never echoed to stdout).
//	 - Starts the auth Service and the HTTP server (Gin) on :8443.
//	 - Graceful shutdown on SIGTERM/SIGINT.
//
// The Agent mTLS listener is on :8444.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/mrmhthegreat/gopilot/internal/agenthub"
	"github.com/mrmhthegreat/gopilot/internal/auth"
	"github.com/mrmhthegreat/gopilot/internal/backup"
	"github.com/mrmhthegreat/gopilot/internal/ca"
	"github.com/mrmhthegreat/gopilot/internal/config"
	"github.com/mrmhthegreat/gopilot/internal/cron"
	dbpkg "github.com/mrmhthegreat/gopilot/internal/database"
	"github.com/mrmhthegreat/gopilot/internal/db"
	"github.com/mrmhthegreat/gopilot/internal/deploy"
	"github.com/mrmhthegreat/gopilot/internal/docker"
	"github.com/mrmhthegreat/gopilot/internal/files"
	"github.com/mrmhthegreat/gopilot/internal/keepalive"
	"github.com/mrmhthegreat/gopilot/internal/monitor"
	"github.com/mrmhthegreat/gopilot/internal/nginx"
	"github.com/mrmhthegreat/gopilot/internal/notify"
	"github.com/mrmhthegreat/gopilot/internal/provider"
	"github.com/mrmhthegreat/gopilot/internal/scheduler"
	"github.com/mrmhthegreat/gopilot/internal/security"
	"github.com/mrmhthegreat/gopilot/internal/server"
	"github.com/mrmhthegreat/gopilot/internal/server/hosts"
	"github.com/mrmhthegreat/gopilot/internal/ssh"
	"github.com/mrmhthegreat/gopilot/internal/ssl"
	"github.com/mrmhthegreat/gopilot/internal/terminal"
	"github.com/mrmhthegreat/gopilot/internal/vault"
	"github.com/mrmhthegreat/gopilot/web"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "gopilot-master: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	flags := parseFlags()
	cfg, err := config.Load(flags)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if err := os.MkdirAll(cfg.DataDir, 0700); err != nil {
		return fmt.Errorf("mkdir data dir: %w", err)
	}

	logger := newLogger(cfg.LogLevel)
	slog.SetDefault(logger)
	logger.Info("gopilot-master starting", "data_dir", cfg.DataDir, "web_addr", cfg.WebAddr)

	database, err := db.Open(cfg.DBDSN)
	if err != nil {
		return fmt.Errorf("db: %w", err)
	}
	defer database.Close()
	logger.Info("database ready")

	// Vault: initialize (first run) or unseal (subsequent runs). This must
	// happen BEFORE key generation, because the CA / JWT / signing keys are
	// now persisted to a vault-encrypted settings entry (CRYPTO-1/2/3 + C-01
	// fix). On a restart with an unsealed vault, the persisted keys are
	// decrypted and reused so existing agent certs, JWTs, and command
	// signatures remain valid.
	v := vault.New()
	if err := initVaultIfNeeded(v, database, cfg, logger); err != nil {
		return fmt.Errorf("vault init: %w", err)
	}
	logger.Info("vault state", "state", v.State().String())

	// Load or create the master keys (CA, JWT signing, command signing).
	caInst, jwtPriv, signPriv, err := loadOrCreateMasterKeys(v, database, logger)
	if err != nil {
		return fmt.Errorf("master keys: %w", err)
	}
	logger.Info("CA ready")

	tlsCert, err := loadOrCreateMasterTLSCert(caInst, cfg.DataDir, logger)
	if err != nil {
		return fmt.Errorf("master tls: %w", err)
	}

	// R-rot2b: the agent pins the master's CA, not the leaf — renewing
	// the master TLS cert no longer breaks every agent. The fingerprint
	// published (settings + /api/master/fingerprint + GOPILOT_MASTER_
	// FINGERPRINT in bootstrapped agents) is therefore the SHA-256 of the
	// CA certificate DER.
	caFingerprint, err := certFingerprintPEM(caInst.CertPEM())
	if err != nil {
		return fmt.Errorf("ca fingerprint: %w", err)
	}
	leafFingerprint := certFingerprint(tlsCert)
	logger.Info("master identity",
		"ca_sha256", caFingerprint,
		"leaf_sha256", leafFingerprint,
		"pin", "agents pin the CA (leaf renewals are transparent)")

	// Master identity for agent bootstrapping: the SHA-256 fingerprint
	// of the TLS cert (pinned by agents via GOPILOT_MASTER_FINGERPRINT)
	// and the base64 command-signing public key (pinned via
	// GOPILOT_MASTER_PUBKEY). Both are surfaced at startup, persisted to
	// settings for the API, and written into every bootstrapped agent's
	// env file.
	masterFP := caFingerprint
	logger.Info("master TLS CA fingerprint (pin this)", "sha256", masterFP)
	// Command signer: rotation-aware, backed by the signing_keys TABLE
	// (R-rot2). On the first start after migration 000013 the sign key
	// from the master_keys blob is imported as key_id "sign-key-1"; the
	// NEWEST active key signs new commands (see helpers.go).
	signer, err := loadOrCreateSigningKeys(v, database, signPriv, logger)
	if err != nil {
		return fmt.Errorf("signing keys: %w", err)
	}
	signPubB64 := signer.NewestPubKeyB64()
	signKeyID := signer.NewestKeyID()
	if masterFP != "" {
		if err := storeSetting(database, "master_cert_fingerprint", masterFP); err != nil {
			return fmt.Errorf("store cert fingerprint setting: %w", err)
		}
		if err := storeSetting(database, "master_signing_pubkey", signPubB64); err != nil {
			return fmt.Errorf("store signing pubkey setting: %w", err)
		}
	}

	// JWT service from the (persisted) Ed25519 signing key.
	jwtSvc := auth.NewJWTService(jwtPriv)

	// Auth service. The Argon2id pepper is derived from the vault master key
	// (M-10 fix) so it is stable across restarts without being stored in the
	// clear. nil pepper (sealed vault) is handled by auth.New.
	pepper := deriveAuthPepper(v)
	authSvc := auth.New(database, jwtSvc, pepper)

	// Wire the TOTP encryptor: vault envelope encryption via a thin adapter
	// (C-12 fix). TOTP secrets are now vault-encrypted at rest.
	authSvc.SetTOTPEncryptor(newVaultTOTPEncryptor(v))

	// Audit journal: hash-chained, append-only, HMAC key derived from the
	// vault master key (C-10 fix). Wired into the server below.
	auditJ, err := newAuditJournal(database, v)
	if err != nil {
		return fmt.Errorf("audit journal: %w", err)
	}
	logger.Info("audit journal ready")

	// First-run setup token (H-18 fix: only the file path is printed).
	if err := maybePrintSetupToken(authSvc, database, cfg.DataDir, logger); err != nil {
		return fmt.Errorf("setup token: %w", err)
	}

	// AgentHub + Agent :8444 listener.
	hub := agenthub.New(database, logger, signer)
	// C-11 wiring (this was missing — the WS handler has always consulted
	// hub.RevocationChecker, but no checker was ever installed, so revoked
	// agent certs were still accepted on new connections): install the
	// DB-backed revocation check so POST /api/servers/:id/agent/revoke
	// (agent_certificates.revoked = 1) takes effect on the next /agent
	// upgrade. Fail-closed semantics live inside the checker.
	hub.SetRevocationChecker(server.NewDBRevocationChecker(database))
	agentListener := server.NewAgentListener(caInst, hub, logger, database, tlsCert)
	agentSrv := &http.Server{
		Addr:         cfg.AgentAddr,
		Handler:      agentListener.HTTPHandler(),
		TLSConfig:    agentListener.TLSConfig(),
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 60 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	// HTTP server (web/API on :8443).
	srv := server.New(authSvc, v, jwtSvc, logger)
	// Wire the underlying *sql.DB so infra handlers can run IDOR ownership
	// checks (AUTH-7..AUTH-11).
	srv.SetDB(database)
	// Wire the AgentHub so the signing-key rotation endpoint can push
	// key.rotate to live agents (R-rot2, rotation_handlers.go).
	srv.SetHub(hub)
	// Wire the audit journal into the server (C-10 fix).
	srv.SetAuditJournal(auditJ)
	// M-05 fix: HSTS preload is opt-in via the master_hsts_preload config flag.
	if cfg.HSTSPreload {
		srv.SetHSTSPreload(true)
	}
	// H-09 fix: trusted proxy CIDRs. Empty -> nil -> Gin ignores
	// X-Forwarded-For and ClientIP() returns the direct peer.
	srv.SetTrustedProxies(cfg.TrustedProxies)
	// Embedded frontend renderer.
	renderer, err := web.NewRenderer()
	if err != nil {
		return fmt.Errorf("renderer: %w", err)
	}
	srv.SetRenderer(renderer)
	// Hosts service (server management). The SSH bootstrapper is fully
	// configured here: which agent binary to upload, where the master
	// listens for agents, which signing key to pin (the NEWEST active key
	// + its key_id, so agents enrolled after a rotation pin the new key —
	// R-rot2), which TLS cert fingerprint to pin, and where known_hosts
	// (TOFU) lives.
	sshBootstrapper := ssh.NewBootstrapperWithConfig(
		cfg.AgentBinaryPath,
		cfg.MasterPublicURL,
		signPubB64,
		masterFP,
		cfg.DataDir,
		signKeyID,
	)
	hostsSvc := hosts.New(database, sshBootstrapper)
	providerRegistry := provider.NewRegistry()
	_ = providerRegistry // providers register themselves; future: inject tokens from vault
	srv.SetHostsService(hostsSvc)
	// Master identity for the public /api/master/fingerprint endpoint.
	srv.SetMasterInfo(masterFP, signPubB64)
	// Sites, SSL, terminal.
	cmdAdapter := newCmdAdapter(hub)
	nginxSvc := nginx.NewService(database, cmdAdapter)
	sslSvc := ssl.NewService(database, cmdAdapter)
	termMgr := terminal.NewManager(database)
	srv.SetSitesServices(nginxSvc, sslSvc, termMgr)
	// Web terminal (G16): the SAME Router instance is installed on the
	// AgentHub (so terminal.output events from Agents reach it) and on
	// the web server (so /ws/terminal registers browser connections on
	// it). The hubCommandAdapter lets the terminal WS handler send the
	// typed terminal.* commands to Agents through the signed-command
	// pipeline — the terminal rides the EXISTING mTLS agent channel.
	termRouter := terminal.NewRouterWithManager(termMgr)
	hub.SetTerminalRouter(termRouter)
	srv.SetTerminalRouter(termRouter)
	srv.SetAgentCommander(cmdAdapter)
	// Deployments.
	deploySvc := deploy.NewService(database, cmdAdapter)
	// Env vars + deploy keys are vault-encrypted at rest; the master is
	// the only place unsealing happens (the .env content is shipped to
	// the agent over the mTLS signed-command channel at deploy time).
	deploySvc.SetEnvCipher(newVaultEnvCipher(v))
	srv.SetDeployService(deploySvc)
	// Email notifications (G20). Falls back to ConsoleNotifier if SMTP isn't
	// configured — wiring it into the deploy service so success/failure emails
	// fire without blocking the pipeline.
	notifySvc := notify.NewService(database, logger)
	deploySvc.SetNotifier(notifySvc)
	srv.SetNotifyService(notifySvc)
	// Docker, databases, files, backups, cron, security, monitor.
	dockerSvc := docker.NewService(database, cmdAdapter)
	dbSvc := dbpkg.NewService(database, cmdAdapter)
	filesSvc := files.NewService(cmdAdapter)
	backupSvc := backup.NewService(database, cmdAdapter)
	// Encrypted backups need the vault (the AES-256 key is stored
	// envelope-encrypted in backups.enc_key_vault).
	backupSvc.SetVault(v)
	cronSvc := cron.NewService(database, cmdAdapter)
	secSvc := security.NewService(database, cmdAdapter)
	monSvc := monitor.NewService(database, cmdAdapter)
	kaSvc := keepalive.NewService(database, cmdAdapter)
	srv.SetInfraServices(dockerSvc, dbSvc, filesSvc, backupSvc, cronSvc, secSvc, monSvc)
	srv.SetKeepaliveService(kaSvc)
	// Monitor: live alert events on the bus, so the browser feed sees
	// alerts the instant they fire (collection itself is driven by the
	// scheduler below).
	bus := notify.NewBus()
	monSvc.SetAlertNotifier(func(a monitor.Alert) {
		bus.Publish(notify.Event{
			Type: notify.EventAlertCreated, ServerID: a.ServerID,
			Message: a.Message, Severity: a.Severity,
		})
		// The scheduler reports offline servers itself. Sending can take
		// seconds, so it must not hold up metric collection.
		if a.Type != "server_offline" {
			go func() {
				var name string
				if err := database.QueryRow(`SELECT name FROM servers WHERE id = ?`, a.ServerID).Scan(&name); err != nil {
					logger.Error("alert: server name", "server", a.ServerID, "err", err)
				}
				notifySvc.NotifyAlert(name, a.Message)
			}()
		}
	})
	srv.SetBus(bus)
	// Live build logs: every deploy step line is published on the bus so
	// the UI's deploy log stream updates in real time over the existing
	// notifications WebSocket (the REST log endpoint covers reconnects).
	deploySvc.SetStepObserver(func(depID int64, line string) {
		// The feed only reaches users with access to the event's server.
		var serverID int64
		if err := database.QueryRow(`SELECT p.server_id FROM deployments d JOIN projects p ON p.id = d.project_id WHERE d.id = ?`, depID).Scan(&serverID); err != nil {
			logger.Error("deploy log event", "deployment", depID, "err", err)
		}
		bus.Publish(notify.Event{
			Type:     notify.EventDeployStatus,
			ServerID: serverID,
			Message:  line,
			Severity: "info",
		})
	})
	// Agent status transitions (offline -> online) also feed the live bus.
	hub.SetStatusObserver(func(serverID int64, serverName, oldStatus, newStatus string) {
		evt := notify.EventServerOffline
		sev := "warning"
		msg := fmt.Sprintf("Server %q went offline", serverName)
		if newStatus == "online" {
			evt = notify.EventServerOnline
			sev = "info"
			msg = fmt.Sprintf("Server %q is back online", serverName)
			if err := monSvc.ResolveType(serverID, "server_offline"); err != nil {
				logger.Error("resolve offline alert", "server", serverID, "err", err)
			}
		}
		bus.Publish(notify.Event{Type: evt, ServerID: serverID, ServerName: serverName, Message: msg, Severity: sev})
	})
	gin.SetMode(gin.ReleaseMode)
	router := srv.Router()
	httpSrv := &http.Server{
		Addr:         cfg.WebAddr,
		Handler:      router,
		TLSConfig:    &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{tlsCert}},
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// The scheduler is what makes the automation REAL: cron jobs, backup
	// schedules, keep-alive sweeps, monitor collection (alerts fire with
	// nobody watching), offline detection, and SSL auto-renew all run
	// here. Before this, the services were constructed but nothing
	// ever looped.
	sched := scheduler.New(scheduler.Deps{
		DB:        database,
		Log:       logger,
		Bus:       bus,
		Audit:     auditJ,
		Cron:      cronSvc,
		Backup:    backupSvc,
		Keepalive: kaSvc,
		Monitor:   monSvc,
		SSL:       sslSvc,
		Deploy:    deploySvc,
		Agent:     cmdAdapter,
		Auth:      authSvc,
		Notify:    notifySvc,
	})
	go sched.Run(ctx)
	logger.Info("scheduler running", "features", "cron, backups, keepalive, monitor, offline detection, ssl auto-renew")

	go func() {
		logger.Info("listening (web/api)", "addr", cfg.WebAddr, "tls", "1.3")
		if err := httpSrv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("web server error", "err", err)
			stop()
		}
	}()
	go func() {
		logger.Info("listening (agent mTLS)", "addr", cfg.AgentAddr, "tls", "1.3")
		if err := agentSrv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("agent server error", "err", err)
			// ERR-5 fix: trigger graceful shutdown on a fatal agent-listener
			// error, mirroring the web goroutine. Without this, the Master
			// would keep running with no Agent listener.
			stop()
		}
	}()

	<-ctx.Done()
	logger.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		logger.Error("web graceful shutdown failed", "err", err)
	}
	if err := agentSrv.Shutdown(shutdownCtx); err != nil {
		logger.Error("agent graceful shutdown failed", "err", err)
	}
	v.Seal()
	logger.Info("bye")
	return nil
}

// parseFlags collects the flags that were explicitly set.
func parseFlags() map[string]string {
	out := map[string]string{}
	flag.Func("web-addr", "HTTPS listener for web UI/API", func(s string) error { out["web-addr"] = s; return nil })
	flag.Func("agent-addr", "mTLS listener for Agents", func(s string) error { out["agent-addr"] = s; return nil })
	flag.Func("data-dir", "data directory", func(s string) error { out["data-dir"] = s; return nil })
	flag.Func("db-dsn", "database DSN", func(s string) error { out["db-dsn"] = s; return nil })
	flag.Func("log-level", "log level", func(s string) error { out["log-level"] = s; return nil })
	flag.Func("vault-key", "base64 vault master key", func(s string) error { out["vault-key"] = s; return nil })
	flag.Func("config-file", "config file path", func(s string) error { out["config-file"] = s; return nil })
	flag.Func("master-public-url", "agent-facing base URL written to bootstrapped agents (GOPILOT_MASTER_URL)", func(s string) error { out["master-public-url"] = s; return nil })
	flag.Func("agent-binary-path", "path to the gopilot-agent binary uploaded by the SSH bootstrapper", func(s string) error { out["agent-binary-path"] = s; return nil })
	// init-admin subcommand: creates the first admin locally, no HTTP.
	var initAdmin bool
	var initAdminUser, initAdminPass string
	flag.BoolVar(&initAdmin, "init-admin", false, "create the first admin locally and exit")
	flag.StringVar(&initAdminUser, "init-admin-user", "", "username for init-admin")
	flag.StringVar(&initAdminPass, "init-admin-pass", "", "password for init-admin")
	flag.Parse()
	if initAdmin {
		out["__init_admin"] = "1"
		out["__init_admin_user"] = initAdminUser
		out["__init_admin_pass"] = initAdminPass
	}
	return out
}

// newLogger builds a slog logger with secret masking.
func newLogger(level string) *slog.Logger {
	var lvl slog.Level
	switch level {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	inner := slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: lvl})
	return slog.New(vault.NewMaskingHandler(inner))
}

// masterTLSCertMinRemaining is the minimum remaining validity for the
// persisted master TLS cert to be reused on restart. With less than this
// left, the cert is regenerated (and the fingerprint agents pin changes).
const masterTLSCertMinRemaining = 30 * 24 * time.Hour

// loadOrCreateMasterTLSCert loads <dataDir>/master.crt + master.key when
// they exist, parse, are still chained to the CURRENT CA, and have more than
// 30 days of validity left. Otherwise it regenerates (and overwrites) the
// pair via buildMasterTLSCert.
//
// Stability fix (same family as the CRYPTO-1/2/3 key persistence): the TLS
// cert used to be regenerated on every start, which rotated the SHA-256
// fingerprint agents pin via GOPILOT_MASTER_FINGERPRINT / the TOFU file, so
// every master restart silently broke every agent. Persisting the pair keeps
// the fingerprint printed at startup and stored in settings stable across
// restarts once initialized.
func loadOrCreateMasterTLSCert(caInst *ca.CA, dataDir string, logger *slog.Logger) (tls.Certificate, error) {
	certPath := filepath.Join(dataDir, "master.crt")
	keyPath := filepath.Join(dataDir, "master.key")
	if cert, ok := loadReusableMasterTLSCert(caInst, certPath, keyPath); ok {
		logger.Info("master TLS cert reused from disk (fingerprint stable across restarts)", "cert", certPath)
		return cert, nil
	}
	logger.Warn("master TLS cert regenerated — agents pinned to the old fingerprint must be re-bootstrapped or re-enrolled with the new /api/master/fingerprint value")
	return buildMasterTLSCert(caInst, dataDir)
}

// loadReusableMasterTLSCert returns the persisted pair only when it parses,
// chains to the current CA, and has more than masterTLSCertMinRemaining left.
// Any failure means "not reusable" (first run, corrupted, near expiry, or
// chained to an old CA).
func loadReusableMasterTLSCert(caInst *ca.CA, certPath, keyPath string) (tls.Certificate, bool) {
	if _, err := os.Stat(certPath); err != nil {
		return tls.Certificate{}, false
	}
	if _, err := os.Stat(keyPath); err != nil {
		return tls.Certificate{}, false
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil || len(cert.Certificate) == 0 {
		return tls.Certificate{}, false
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return tls.Certificate{}, false
	}
	if time.Until(leaf.NotAfter) < masterTLSCertMinRemaining {
		return tls.Certificate{}, false
	}
	// MIGRATION (R-rot2b): a persisted master.crt from an older version
	// contains ONLY the leaf. Rewrite it with the CA appended so agents
	// can CA-pin; this is a data-file upgrade, not a cert rotation (the
	// leaf itself is untouched). Reload afterwards so the in-memory
	// certificate carries the chain too.
	if len(cert.Certificate) == 1 {
		existing := readAllOrEmpty(certPath)
		if len(existing) > 0 {
			chain := append(append([]byte{}, existing...), caInst.CertPEM()...)
			if os.WriteFile(certPath, chain, 0644) == nil {
				if reloaded, rerr := tls.LoadX509KeyPair(certPath, keyPath); rerr == nil {
					reloaded.Leaf = leaf
					return reloaded, true
				}
			}
		}
	}
	// Still chained to the CURRENT CA? (A persisted cert signed by a CA
	// that was later rotated would pass LoadX509KeyPair but no longer
	// verify against agents' pinned CA chain.)
	caBlock, _ := pem.Decode(caInst.CertPEM())
	if caBlock == nil {
		return tls.Certificate{}, false
	}
	caCert, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		return tls.Certificate{}, false
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:     pool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return tls.Certificate{}, false
	}
	cert.Leaf = leaf
	return cert, true
}

// buildMasterTLSCert creates the Master TLS cert signed by the CA and
// persists cert + key to <dataDir>/master.crt|master.key. The .crt file
// contains the FULL CHAIN (leaf + CA) so agents can pin the CA and verify
// the leaf against it (R-rot2b) — renewing the leaf then no longer breaks
// a single agent.
func buildMasterTLSCert(caInst *ca.CA, dataDir string) (tls.Certificate, error) {
	certPEM, key, err := caInst.SignMasterTLS([]string{"localhost", "master.local"}, nil)
	if err != nil {
		return tls.Certificate{}, err
	}
	// Full chain: leaf followed by the CA.
	chainPEM := append(append([]byte{}, certPEM...), caInst.CertPEM()...)
	certPath := filepath.Join(dataDir, "master.crt")
	keyPath := filepath.Join(dataDir, "master.key")
	if err := os.WriteFile(certPath, chainPEM, 0644); err != nil {
		return tls.Certificate{}, err
	}
	keyDER, err := x509MarshalPKCS8(key)
	if err != nil {
		return tls.Certificate{}, err
	}
	if err := os.WriteFile(keyPath, keyDER, 0600); err != nil {
		return tls.Certificate{}, err
	}
	return tls.LoadX509KeyPair(certPath, keyPath)
}

// initVaultIfNeeded handles the first-run vault initialization and unseal.
func initVaultIfNeeded(v *vault.Vault, database *sql.DB, cfg *config.Config, logger *slog.Logger) error {
	// Check if the vault has been initialized (verification token exists).
	var token string
	err := database.QueryRow(`SELECT value FROM settings WHERE key = 'vault_verification_token'`).Scan(&token)
	if errors.Is(err, sql.ErrNoRows) {
		// First run: initialize. Prefer GOPILOT_VAULT_KEY (unattended); else
		// prompt for a passphrase (interactive).
		var res *vault.InitResult
		var initErr error
		if cfg.VaultKey != "" {
			res, initErr = v.InitWithKey(cfg.VaultKey)
			logger.Info("vault initialized with GOPILOT_VAULT_KEY")
		} else {
			passphrase := readPassphrase("Enter a vault passphrase (this protects all secrets): ")
			res, initErr = v.Init(passphrase)
			logger.Info("vault initialized with passphrase")
		}
		if initErr != nil {
			return initErr
		}
		_, err = database.Exec(`INSERT OR REPLACE INTO settings (key, value, updated_at) VALUES ('vault_verification_token', ?, ?)`,
			res.VerificationToken, time.Now())
		if err != nil {
			return fmt.Errorf("store verification token: %w", err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("check vault state: %w", err)
	}

	// Vault was initialized before. Unseal using GOPILOT_VAULT_KEY or prompt.
	if cfg.VaultKey != "" {
		if err := v.Unseal("", cfg.VaultKey, token); err != nil {
			return fmt.Errorf("unseal with vault key: %w", err)
		}
		logger.Info("vault unsealed with GOPILOT_VAULT_KEY")
		return nil
	}
	passphrase := readPassphrase("Enter vault passphrase to unseal: ")
	if err := v.Unseal(passphrase, "", token); err != nil {
		return fmt.Errorf("unseal: %w", err)
	}
	logger.Info("vault unsealed")
	return nil
}

// readAllOrEmpty reads a file, returning nil on any error (used by the
// master.crt chain migration in loadReusableMasterTLSCert).
func readAllOrEmpty(path string) []byte {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return b
}

// readPassphrase reads a passphrase from the terminal without echo.
// (For simplicity, it reads from stdin; a hidden-input prompt can be
// added with golang.org/x/term.)
func readPassphrase(prompt string) string {
	fmt.Fprint(os.Stderr, prompt)
	var s string
	_, _ = fmt.Scanln(&s)
	return s
}
