package server

// rotation_handlers.go: the signing-key rotation endpoint (R-rot2).
//
//      POST /api/admin/signing-keys/rotate   (global admin, JWT only)
//
// Rotation must not break live agents, so the flow is:
//
//   1. Generate a fresh Ed25519 keypair + key_id ("sk-<timestamp>").
//   2. Vault-encrypt the private key and INSERT it as the new active row
//      (signing_keys table, migration 000013).
//   3. Schedule the PREVIOUS key's retirement in 7 days (retire_at) — it
//      stays active/verifiable for the overlap window so agents that missed
//      the push keep working.
//   4. Hub.RotateSigningKey pushes a key.rotate command, SIGNED BY THE OLD
//      KEY, to every connected agent; agents add the new pubkey to their
//      trusted set and persist it. Only then does the master start signing
//      new commands with the new key.
//
// Response: {"key_id", "pub_b64", "overlap_days": 7, "agents_notified"}.
// Agents enrolled FRESH after a rotation pin the new key via the bootstrap
// env (GOPILOT_MASTER_PUBKEY + GOPILOT_MASTER_KEY_ID), so no restart of
// existing agents is required.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/mhmhthegreat/gopilot/internal/auth"
	"github.com/mhmhthegreat/gopilot/internal/signing"
	"github.com/mhmhthegreat/gopilot/internal/vault"
)

// registerSigningKeyRoutes wires the rotation endpoint (global admin only;
// API tokens are rejected — an admin's leaked token must not be able to
// rotate the command-signing key).
func (s *Server) registerSigningKeyRoutes(r *gin.Engine) {
	g := r.Group("/api/admin/signing-keys",
		s.requireAuth(), s.requireRole(auth.RoleAdmin), s.rejectAPITokens())
	g.POST("/rotate", s.handleSigningKeyRotate)
}

// handleSigningKeyRotate performs one signing-key rotation (see the file
// comment). Requires the AgentHub (SetHub) and an unsealed vault.
func (s *Server) handleSigningKeyRotate(c *gin.Context) {
	if s.hub == nil || s.hub.Signer() == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": gin.H{
			"code": "rotation_unavailable", "message": "agent hub is not wired on this master",
		}})
		return
	}
	if s.vault.State() != vault.Unsealed {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": gin.H{
			"code": "vault_sealed", "message": "signing-key rotation requires an unsealed vault",
		}})
		return
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		s.log.Error("signing rotate: generate key", "err", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "internal_error", "message": "cannot generate signing key"}})
		return
	}
	newKeyID := signing.NewKeyID()
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	now := time.Now().Unix()
	oldKeyID := s.hub.Signer().NewestKeyID()

	// 1. Persist the new key (vault-encrypted) BEFORE flipping the signer.
	if err := signing.StoreKey(s.db, s.vault, newKeyID, priv, now); err != nil {
		s.log.Error("signing rotate: store key", "err", err, "key_id", newKeyID)
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "rotate_failed", "message": "cannot persist the new signing key"}})
		return
	}
	// 2. Schedule the previous key's retirement after the overlap window.
	if oldKeyID != "" && oldKeyID != newKeyID {
		if err := signing.ScheduleRetirement(s.db, oldKeyID, now+int64(signing.DefaultOverlapDays)*24*3600); err != nil {
			// Non-fatal: the row update is bookkeeping; the in-memory signer
			// flip below is what stops new commands using the old key.
			s.log.Error("signing rotate: schedule retirement", "err", err, "key_id", oldKeyID)
		}
	}
	// 3. Push key.rotate (signed by the OLD key) to every connected agent,
	//    then flip the active signing pointer to the new key.
	agentsNotified := s.hub.RotateSigningKey(priv, newKeyID)

	// 4. Keep the public identity endpoints + settings row in sync so fresh
	//    enrollments pin the NEW key.
	if _, err := s.db.Exec(
		`INSERT OR REPLACE INTO settings (key, value, updated_at) VALUES ('master_signing_pubkey', ?, ?)`,
		pubB64, time.Now(),
	); err != nil {
		s.log.Error("signing rotate: update master_signing_pubkey setting", "err", err)
	}
	s.mu.Lock()
	s.masterSigningPubKey = pubB64
	s.mu.Unlock()

	// 5. Record the rotation in the hash-chained audit journal (best-effort).
	if s.audit != nil {
		_, _ = s.audit.Record(
			c.GetString("username"),
			"signing-key.rotate old="+oldKeyID+" new="+newKeyID,
			nil, c.ClientIP(), "success",
		)
	}

	c.JSON(http.StatusOK, gin.H{
		"key_id":          newKeyID,
		"pub_b64":         pubB64,
		"overlap_days":    signing.DefaultOverlapDays,
		"agents_notified": agentsNotified,
	})
}
