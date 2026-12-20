package server

// settings_2fa_test.go: end-to-end HTTP tests for the two-phase 2FA
// enrollment. The old flow flipped totp_enabled at SETUP time, so a user
// who clicked Enable but never scanned the QR was locked out on the next
// login. The new contract under test:
//
//   1. POST /api/auth/2fa/setup    -> secret stored PENDING; totp_enabled
//      stays 0; login works WITHOUT a code (no lockout).
//   2. POST /api/auth/2fa/confirm  with a wrong code -> 400, still pending.
//   3. POST /api/auth/2fa/confirm  with the right code -> enabled + recovery
//      codes returned; login now REQUIRES a TOTP code.
//   4. Too many failed confirmations -> 429 lockout.

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mrmhthegreat/gopilot/internal/audit"
	"github.com/mrmhthegreat/gopilot/internal/auth"
	"github.com/mrmhthegreat/gopilot/internal/vault"
	_ "modernc.org/sqlite"
)

// new2FATestEnv builds a server with DB + vault + audit wired and a user.
func new2FATestEnv(t *testing.T) (*Server, *auth.Service, *sql.DB, int64, string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:gopilot_2fa_confirm_test?mode=memory&cache=shared")
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	applyMigrationsToDB(t, db)

	v := vault.New()
	if _, err := v.Init("test-passphrase"); err != nil {
		t.Fatalf("vault init: %v", err)
	}
	jwtSvc := auth.NewJWTService(newEd25519Key(t))
	authSvc := auth.New(db, jwtSvc, nil)
	authSvc.SetTOTPEncryptor(testVaultTotpEncryptor{v: v})

	srv := New(authSvc, v, jwtSvc, testLogger())
	srv.SetDB(db)
	srv.SetAuditJournal(audit.New(audit.NewMemoryStore(), []byte("test-hmac-key")))

	const password = "correct horse battery staple"
	hash, err := auth.HashPassword(password, nil)
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	user, err := authSvc.CreateUser("bob", hash, auth.RoleAdmin)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	return srv, authSvc, db, user.ID, password
}

// loginFor2FA performs a login and returns the session token + the CSRF
// token the server derives for the new session. The login response's own
// csrf_token is pre-session (random), so the CSRF token is read from the
// X-CSRF-Token header of a follow-up authenticated request — exactly what
// the UI's api() wrapper does.
func loginFor2FA(t *testing.T, r http.Handler, user, pass, totp string) (int, string, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"username": user, "password": pass, "totp": totp})
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	var res map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &res)
	token := ""
	for _, ck := range w.Header().Values("Set-Cookie") {
		if strings.HasPrefix(ck, "gopilot_session=") {
			token = strings.TrimPrefix(ck, "gopilot_session=")
			if i := strings.Index(token, ";"); i >= 0 {
				token = token[:i]
			}
		}
	}
	if w.Code != http.StatusOK || token == "" {
		return w.Code, token, ""
	}
	// Fetch the session's CSRF token like the UI does.
	req2 := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	req2.AddCookie(&http.Cookie{Name: "gopilot_session", Value: token})
	w2 := httptest.NewRecorder()
	r.ServeHTTP(w2, req2)
	return w.Code, token, w2.Header().Get("X-CSRF-Token")
}

// authedPost sends a POST with the session cookie + CSRF header.
func authedPost(r http.Handler, path, session, csrf string, payload any) *httptest.ResponseRecorder {
	var body []byte
	if payload != nil {
		body, _ = json.Marshal(payload)
	} else {
		body = []byte("{}")
	}
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: "gopilot_session", Value: session})
	req.Header.Set("X-CSRF-Token", csrf)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func Test2FAEnrollment_TwoPhase_NoLockout(t *testing.T) {
	srv, authSvc, db, uid, password := new2FATestEnv(t)
	r := srv.Router()

	// --- Phase 0: login works before any 2FA ---
	code0, session0, csrf0 := loginFor2FA(t, r, "bob", password, "")
	if code0 != http.StatusOK {
		t.Fatalf("pre-2FA login status = %d, want 200", code0)
	}

	// --- Phase 1: setup stores the secret PENDING (flag stays 0) ---
	w := authedPost(r, "/api/auth/2fa/setup", session0, csrf0, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("2fa setup status = %d: %s", w.Code, w.Body.String())
	}
	var setup map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &setup); err != nil {
		t.Fatal(err)
	}
	secret, _ := setup["secret"].(string)
	if secret == "" {
		t.Fatal("setup must return the secret for the QR code")
	}
	var enabled int
	if err := db.QueryRow(`SELECT totp_enabled FROM users WHERE id = ?`, uid).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if enabled != 0 {
		t.Fatal("setup MUST NOT enable TOTP (lockout bug): totp_enabled must stay 0 until confirmed")
	}

	// Login must still succeed WITHOUT a code — the user is not locked out.
	codeMid, sessionMid, csrfMid := loginFor2FA(t, r, "bob", password, "")
	if codeMid != http.StatusOK {
		t.Fatalf("login during PENDING enrollment status = %d, want 200 (no lockout)", codeMid)
	}

	// --- Phase 2: confirm with a WRONG code fails, flag stays 0 ---
	w = authedPost(r, "/api/auth/2fa/confirm", sessionMid, csrfMid, map[string]string{"code": "000000"})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("confirm with wrong code status = %d, want 400", w.Code)
	}
	if err := db.QueryRow(`SELECT totp_enabled FROM users WHERE id = ?`, uid).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if enabled != 0 {
		t.Fatal("a failed confirm must not enable TOTP")
	}

	// --- Phase 3: confirm with the RIGHT code enables + returns codes ---
	realCode, err := auth.ComputeTOTP(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// Skip the timestep the login already "used"? No — login didn't consume a
	// TOTP step (no 2FA yet), so the fresh code is valid.
	w = authedPost(r, "/api/auth/2fa/confirm", sessionMid, csrfMid, map[string]string{"code": realCode})
	if w.Code != http.StatusOK {
		t.Fatalf("confirm with correct code status = %d: %s", w.Code, w.Body.String())
	}
	var confirmed map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &confirmed); err != nil {
		t.Fatal(err)
	}
	codes, _ := confirmed["recovery_codes"].([]any)
	if len(codes) == 0 {
		t.Fatal("confirm must return the one-time recovery codes")
	}
	if err := db.QueryRow(`SELECT totp_enabled FROM users WHERE id = ?`, uid).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if enabled != 1 {
		t.Fatal("confirm with a valid code must set totp_enabled = 1")
	}

	// --- Phase 4: login now REQUIRES the TOTP code ---
	codeNoTOTP, _, _ := loginFor2FA(t, r, "bob", password, "")
	if codeNoTOTP != http.StatusAccepted {
		t.Fatalf("post-2FA login without code status = %d, want 202 (2FA challenge)", codeNoTOTP)
	}
	freshCode, err := auth.ComputeTOTP(secret, time.Now().Add(31*time.Second)) // +1 step for safety
	if err != nil {
		t.Fatal(err)
	}
	codeWithTOTP, _, _ := loginFor2FA(t, r, "bob", password, freshCode)
	if codeWithTOTP != http.StatusOK {
		t.Fatalf("post-2FA login with code status = %d, want 200", codeWithTOTP)
	}

	// The enrollment code itself must be REPLAY-RESISTANT at login: ConfirmTOTP
	// recorded the used timestep. Logging in with the exact confirmed code
	// must fail.
	codeReplay, _, _ := loginFor2FA(t, r, "bob", password, realCode)
	if codeReplay == http.StatusOK {
		t.Error("the TOTP code used during enrollment must not be replayable at login")
	}
	_ = authSvc
}

// Test2FAEnrollment_ConfirmBruteForceLocked proves the rate limit: five
// wrong confirmations freeze enrollment for the lockout window.
func Test2FAEnrollment_ConfirmBruteForceLocked(t *testing.T) {
	srv, _, _, _, password := new2FATestEnv(t)
	r := srv.Router()

	_, session, csrf := loginFor2FA(t, r, "bob", password, "")
	if session == "" {
		t.Fatal("login must return a session token")
	}
	if w := authedPost(r, "/api/auth/2fa/setup", session, csrf, nil); w.Code != http.StatusOK {
		t.Fatalf("setup failed: %d", w.Code)
	}
	locked := false
	for i := 0; i < 6; i++ {
		w := authedPost(r, "/api/auth/2fa/confirm", session, csrf, map[string]string{"code": "111111"})
		if w.Code == http.StatusTooManyRequests {
			locked = true
			break
		}
		if w.Code != http.StatusBadRequest {
			t.Fatalf("attempt %d: unexpected status %d: %s", i, w.Code, w.Body.String())
		}
	}
	if !locked {
		t.Fatal("after 5 failed confirmations the endpoint must return 429")
	}
}
