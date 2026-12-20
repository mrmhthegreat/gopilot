// Package main is the gopilot-agent binary entry point.
//
// The Agent connects outbound to the Master over mTLS, verifies every
// command's Ed25519 signature, and executes typed actions only (no shell
// strings). See docs/ARCHITECTURE.md section 2.2.
package main

import (
	"context"
	"encoding/base64"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/mhmhthegreat/gopilot/internal/agent"
)

func main() {
	cfg := agent.Config{}
	flag.StringVar(&cfg.MasterURL, "master-url", "", "Master URL (e.g. https://master:8444)")
	flag.StringVar(&cfg.ServerUUID, "server-uuid", "", "this server's UUID (assigned by the Master)")
	flag.StringVar(&cfg.EnrollmentToken, "enrollment-token", "", "one-time enrollment token (first run only)")
	flag.StringVar(&cfg.DataDir, "data-dir", "/var/lib/gopilot", "data directory")
	flag.StringVar(&cfg.CertPath, "cert", "/etc/gopilot/agent.crt", "client cert path")
	flag.StringVar(&cfg.KeyPath, "key", "/etc/gopilot/agent.key", "private key path")
	masterPubKeyB64 := flag.String("master-pubkey", "", "Master's Ed25519 public key (base64)")
	masterKeyID := flag.String("master-key-id", "", "Key ID of the pinned master public key (rotation-aware masters)")
	flag.Parse()

	// SSH-bootstrap flow: flags win, then the GOPILOT_* environment
	// variables from /etc/gopilot/agent.env (EnvironmentFile in the
	// systemd unit written by the master's bootstrapper), then defaults.
	// GOPILOT_MASTER_FINGERPRINT (master TLS cert pin) is also provided
	// by the env file; the agent's TOFU TLS config treats it as the
	// authoritative pin (see internal/agent/agent.go makeTOFUTLSConfig).
	if cfg.MasterURL == "" {
		cfg.MasterURL = os.Getenv("GOPILOT_MASTER_URL")
	}
	if cfg.ServerUUID == "" {
		cfg.ServerUUID = os.Getenv("GOPILOT_SERVER_UUID")
	}
	if *masterPubKeyB64 == "" {
		*masterPubKeyB64 = os.Getenv("GOPILOT_MASTER_PUBKEY")
	}
	// R-rot2: the key_id of the pinned pubkey (written by the SSH
	// bootstrapper as GOPILOT_MASTER_KEY_ID). Lets the agent match
	// commands' key_id to the pinned key immediately; without it the
	// pinned key acts as the legacy "" trust anchor (see keys.go).
	if *masterKeyID == "" {
		*masterKeyID = strings.TrimSpace(os.Getenv("GOPILOT_MASTER_KEY_ID"))
	}
	// R-rot fix: the pre-shared master TLS cert fingerprint from the env
	// file takes priority over the agent's TOFU fingerprint file, closing
	// the first-use gap (and failing closed if the two ever disagree).
	if cfg.MasterFingerprint == "" {
		cfg.MasterFingerprint = strings.TrimSpace(os.Getenv("GOPILOT_MASTER_FINGERPRINT"))
	}
	if cfg.EnrollmentToken == "" {
		cfg.EnrollmentToken = os.Getenv("GOPILOT_ENROLLMENT_TOKEN")
	}
	// Last resort: the one-time token file written by the SSH
	// bootstrap (/etc/gopilot/enrollment-token, mode 0600).
	if cfg.EnrollmentToken == "" {
		if b, err := os.ReadFile("/etc/gopilot/enrollment-token"); err == nil {
			cfg.EnrollmentToken = strings.TrimSpace(string(b))
		}
	}

	if cfg.MasterURL == "" || cfg.ServerUUID == "" {
		fmt.Fprintln(os.Stderr, "gopilot-agent: --master-url and --server-uuid are required (or GOPILOT_MASTER_URL / GOPILOT_SERVER_UUID from /etc/gopilot/agent.env)")
		os.Exit(1)
	}

	if *masterPubKeyB64 != "" {
		key, err := base64.StdEncoding.DecodeString(*masterPubKeyB64)
		if err != nil {
			fmt.Fprintf(os.Stderr, "gopilot-agent: bad master-pubkey: %v\n", err)
			os.Exit(1)
		}
		cfg.MasterPubKey = key
	}
	cfg.MasterKeyID = *masterKeyID

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))

	a, err := agent.New(cfg, log)
	if err != nil {
		log.Error("init", "err", err)
		os.Exit(1)
	}
	defer a.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := a.EnsureEnrolled(ctx); err != nil {
		log.Error("enroll", "err", err)
		os.Exit(1)
	}

	for {
		if err := a.Run(ctx); err != nil {
			log.Warn("disconnected", "err", err)
		}
		select {
		case <-ctx.Done():
			log.Info("shutting down")
			return
		case <-time.After(5 * time.Second):
		}
		log.Info("reconnecting")
	}
}
