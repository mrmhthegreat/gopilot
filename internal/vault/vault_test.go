package vault

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

// TestEncryptDecrypt_RoundTrip verifies a secret can be encrypted and
// decrypted back to the original when unsealed.
func TestEncryptDecrypt_RoundTrip(t *testing.T) {
	v := New()
	if _, err := v.Init("correct horse battery staple"); err != nil {
		t.Fatalf("Init: %v", err)
	}
	secret := []byte("super-secret-db-password")
	es, err := v.Encrypt(secret)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	pt, err := v.Decrypt(es)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(pt, secret) {
		t.Errorf("round-trip mismatch: got %q, want %q", pt, secret)
	}
}

// TestEncrypt_Sealed verifies that Encrypt fails when sealed.
func TestEncrypt_Sealed(t *testing.T) {
	v := New()
	_, err := v.Encrypt([]byte("x"))
	if err != ErrSealed {
		t.Errorf("Encrypt on sealed vault: got %v, want ErrSealed", err)
	}
}

// TestSeal_ZeroesKey verifies that after Seal, Decrypt fails.
func TestSeal_ZeroesKey(t *testing.T) {
	v := New()
	if _, err := v.Init("passphrase"); err != nil {
		t.Fatalf("Init: %v", err)
	}
	es, _ := v.Encrypt([]byte("secret"))
	v.Seal()
	if v.State() != Sealed {
		t.Fatal("should be sealed after Seal")
	}
	_, err := v.Decrypt(es)
	if err != ErrSealed {
		t.Errorf("Decrypt after Seal: got %v, want ErrSealed", err)
	}
}

// TestUnseal_WrongPassphrase verifies that a wrong passphrase is rejected
// and the vault remains sealed.
func TestUnseal_WrongPassphrase(t *testing.T) {
	v := New()
	res, err := v.Init("correct-passphrase")
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	v.Seal()

	err = v.Unseal("wrong-passphrase", "", res.VerificationToken)
	if err == nil {
		t.Fatal("Unseal with wrong passphrase should fail")
	}
	if v.State() != Sealed {
		t.Fatal("vault should remain sealed after failed unseal")
	}
}

// TestUnseal_CorrectPassphrase verifies the happy path.
func TestUnseal_CorrectPassphrase(t *testing.T) {
	v := New()
	res, err := v.Init("correct-passphrase")
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	v.Seal()

	if err := v.Unseal("correct-passphrase", "", res.VerificationToken); err != nil {
		t.Fatalf("Unseal: %v", err)
	}
	if v.State() != Unsealed {
		t.Fatal("should be unsealed")
	}
}

// TestUnseal_VaultKey verifies the direct-key path.
func TestUnseal_VaultKey(t *testing.T) {
	// We need a verification token for the direct key path too.
	v := New()
	res, err := v.Init("passphrase")
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	// Grab the master key by deriving it (we can't read it directly, so
	// instead test that vault-key unseal works when the key matches the
	// token. For that we need the actual master key. Since Init doesn't
	// expose it, we test the negative: a random 32-byte key should fail.
	v.Seal()
	randomKey := make([]byte, 32)
	for i := range randomKey {
		randomKey[i] = byte(i)
	}
	err = v.Unseal("", base64encode(randomKey), res.VerificationToken)
	if err == nil {
		t.Fatal("random vault key should fail verification")
	}
}

// TestArgon2idRecoveryCodes verifies the Argon2id recovery-code helpers.
func TestArgon2idRecoveryCodes(t *testing.T) {
	code := "ABCDEFGH12345678"
	enc, err := Argon2idHash(code)
	if err != nil {
		t.Fatalf("Argon2idHash: %v", err)
	}
	ok, err := Argon2idVerify(code, enc)
	if err != nil || !ok {
		t.Errorf("verify correct code: ok=%v err=%v", ok, err)
	}
	ok, err = Argon2idVerify("WRONGCODE1234567", enc)
	if err != nil {
		t.Errorf("verify wrong code: %v", err)
	}
	if ok {
		t.Error("wrong code should not verify")
	}
}

// TestMaskingHandler verifies that secret attributes are redacted.
func TestMaskingHandler(t *testing.T) {
	var buf strings.Builder
	inner := slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})
	logger := slog.New(NewMaskingHandler(inner))

	logger.Info("login attempt",
		"username", "alice",
		"password", "hunter2",
		"api_key", "sk-1234",
		"normal_field", "ok",
	)

	out := buf.String()
	if !strings.Contains(out, "alice") {
		t.Error("username should appear")
	}
	if strings.Contains(out, "hunter2") {
		t.Error("password should be redacted")
	}
	if strings.Contains(out, "sk-1234") {
		t.Error("api_key should be redacted")
	}
	if !strings.Contains(out, "***") {
		t.Error("redaction marker *** should appear")
	}
	if !strings.Contains(out, "ok") {
		t.Error("normal_field should appear")
	}
}

// TestMaskingHandler_StructWithSecretTag verifies that struct fields tagged
// secret:"true" are redacted.
func TestMaskingHandler_StructWithSecretTag(t *testing.T) {
	var buf strings.Builder
	inner := slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})
	logger := slog.New(NewMaskingHandler(inner))

	type Creds struct {
		Username string `json:"username"`
		Password string `json:"password" secret:"true"`
	}
	logger.Info("creds", "c", Creds{Username: "bob", Password: "secret123"})

	out := buf.String()
	if !strings.Contains(out, "bob") {
		t.Error("username should appear")
	}
	if strings.Contains(out, "secret123") {
		t.Error("password field tagged secret should be redacted")
	}
}

// TestMaskingHandler_MapWithSecretKey verifies map secret keys are redacted.
func TestMaskingHandler_MapWithSecretKey(t *testing.T) {
	var buf strings.Builder
	inner := slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})
	logger := slog.New(NewMaskingHandler(inner))

	m := map[string]any{"host": "db", "password": "mypass"}
	logger.Info("db config", "config", m)

	out := buf.String()
	if !strings.Contains(out, "db") {
		t.Error("host should appear")
	}
	if strings.Contains(out, "mypass") {
		t.Error("password map value should be redacted")
	}
}

// helper to base64-encode without importing encoding/base64 in the test
// (kept inline for readability).
func base64encode(b []byte) string {
	const tbl = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	out := make([]byte, 0, ((len(b)+2)/3)*4)
	for i := 0; i < len(b); i += 3 {
		var n uint32
		n = uint32(b[i]) << 16
		if i+1 < len(b) {
			n |= uint32(b[i+1]) << 8
		}
		if i+2 < len(b) {
			n |= uint32(b[i+2])
		}
		out = append(out, tbl[(n>>18)&63], tbl[(n>>12)&63])
		if i+1 < len(b) {
			out = append(out, tbl[(n>>6)&63])
		} else {
			out = append(out, '=')
		}
		if i+2 < len(b) {
			out = append(out, tbl[n&63])
		} else {
			out = append(out, '=')
		}
	}
	return string(out)
}
