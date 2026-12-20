package server

// master_handlers.go: the public master-identity endpoint.
//
//   GET /api/master/fingerprint  -> {"sha256": ..., "signing_pubkey": ...}
//
// This is deliberately public (no auth): the fingerprint of the master TLS
// cert and the command-signing public key are the values an operator must
// compare against what a bootstrapped agent reports, so they need to be
// fetchable from an unauthenticated shell (curl) while setting up a server.
// Only public material is exposed — never a private key.
//
// The data is wired in by the master binary at startup via SetMasterInfo and
// also persisted in the settings table (master_cert_fingerprint,
// master_signing_pubkey) by cmd/master; the handler falls back to the
// settings rows when the in-memory values are unset (e.g. unit tests).

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

// SetMasterInfo wires the master identity (TLS cert SHA-256 fingerprint and
// base64 command-signing public key) so /api/master/fingerprint can serve it.
// Called by cmd/master after the TLS cert is built.
func (s *Server) SetMasterInfo(certFingerprint, signingPubKeyB64 string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.masterCertFP = certFingerprint
	s.masterSigningPubKey = signingPubKeyB64
}

// registerMasterRoutes adds the public master-identity route.
func (s *Server) registerMasterRoutes(r *gin.Engine) {
	r.GET("/api/master/fingerprint", s.handleMasterFingerprint)
}

// handleMasterFingerprint serves the master identity:
//
//	{"sha256": "<hex sha256 of the TLS cert DER>", "signing_pubkey": "<base64 ed25519 pub>"}
func (s *Server) handleMasterFingerprint(c *gin.Context) {
	s.mu.RLock()
	fp := s.masterCertFP
	pub := s.masterSigningPubKey
	s.mu.RUnlock()

	// Fall back to the settings rows persisted at startup (defence in
	// depth: the endpoint keeps working even if SetMasterInfo was not
	// called, e.g. in tests or partial wiring).
	if fp == "" && s.db != nil {
		_ = s.db.QueryRow(`SELECT value FROM settings WHERE key = 'master_cert_fingerprint'`).Scan(&fp)
	}
	if pub == "" && s.db != nil {
		_ = s.db.QueryRow(`SELECT value FROM settings WHERE key = 'master_signing_pubkey'`).Scan(&pub)
	}

	c.JSON(http.StatusOK, gin.H{
		"sha256":         fp,
		"signing_pubkey": pub,
	})
}
