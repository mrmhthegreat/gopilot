package proto

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"
)

// helper to generate a fresh Ed25519 keypair for tests.
func testKeypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return pub, priv
}

// TestSignVerify_OK verifies a command signed by the private key verifies
// against the public key.
func TestSignVerify_OK(t *testing.T) {
	pub, priv := testKeypair(t)
	c := &Command{
		ServerID:  "server-1",
		CommandID: NewCommandID(),
		Action:    "nginx.reload",
		Params:    map[string]any{},
	}
	if err := c.Sign(priv); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := c.Verify(pub, time.Now().Unix()); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

// TestVerify_WrongKey verifies that a signature from one key does not
// verify against a different key.
func TestVerify_WrongKey(t *testing.T) {
	_, priv1 := testKeypair(t)
	pub2, _ := testKeypair(t)

	c := &Command{
		ServerID:  "server-1",
		CommandID: NewCommandID(),
		Action:    "nginx.reload",
	}
	if err := c.Sign(priv1); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	err := c.Verify(pub2, time.Now().Unix())
	if err == nil {
		t.Fatal("Verify with wrong key should fail")
	}
}

// TestVerify_Tampered verifies that modifying a signed command breaks
// verification.
func TestVerify_Tampered(t *testing.T) {
	pub, priv := testKeypair(t)
	c := &Command{
		ServerID:  "server-1",
		CommandID: NewCommandID(),
		Action:    "nginx.reload",
	}
	if err := c.Sign(priv); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	// Tamper with the action after signing.
	c.Action = "site.delete"
	err := c.Verify(pub, time.Now().Unix())
	if err == nil {
		t.Fatal("Verify of tampered command should fail")
	}
}

// TestVerify_ReplayWindow verifies that an old timestamp is rejected.
func TestVerify_ReplayWindow(t *testing.T) {
	pub, priv := testKeypair(t)
	c := &Command{
		ServerID:  "server-1",
		CommandID: NewCommandID(),
		Action:    "nginx.reload",
	}
	if err := c.Sign(priv); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	// "now" is far in the future.
	futureNow := c.Timestamp + ReplayWindow + 10
	err := c.Verify(pub, futureNow)
	if err == nil {
		t.Fatal("Verify with stale timestamp should fail")
	}
}

// TestSign_AutoFillsNonceAndTimestamp verifies that Sign fills in a nonce
// and timestamp if they are empty.
func TestSign_AutoFillsNonceAndTimestamp(t *testing.T) {
	_, priv := testKeypair(t)
	c := &Command{
		CommandID: NewCommandID(),
		Action:    "nginx.reload",
	}
	before := time.Now().Unix()
	if err := c.Sign(priv); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if c.Nonce == "" {
		t.Error("Nonce was not auto-filled")
	}
	if c.Timestamp < before-1 || c.Timestamp > before+1 {
		t.Errorf("Timestamp %d not near now %d", c.Timestamp, before)
	}
}

// TestNonceStore_Replay verifies that the same nonce is rejected the second
// time.
func TestNonceStore_Replay(t *testing.T) {
	store, err := NewNonceStore(t.TempDir() + "/nonces.db")
	if err != nil {
		t.Fatalf("NewNonceStore: %v", err)
	}
	defer store.Close()

	nonce := "abcdef0123456789abcdef0123456789"
	ts := time.Now().Unix()

	if err := store.CheckAndStore(nonce, ts); err != nil {
		t.Fatalf("first CheckAndStore: %v", err)
	}
	err = store.CheckAndStore(nonce, ts)
	if err != ErrReplay {
		t.Fatalf("second CheckAndStore: got %v, want ErrReplay", err)
	}
}

// TestNonceStore_DifferentNoncesOK verifies that different nonces are accepted.
func TestNonceStore_DifferentNoncesOK(t *testing.T) {
	store, err := NewNonceStore(t.TempDir() + "/nonces.db")
	if err != nil {
		t.Fatalf("NewNonceStore: %v", err)
	}
	defer store.Close()

	ts := time.Now().Unix()
	for i := 0; i < 5; i++ {
		nonce := string(rune('a'+i)) + "0123456789abcdef0123456789abcdef"
		if err := store.CheckAndStore(nonce, ts); err != nil {
			t.Fatalf("CheckAndStore #%d: %v", i, err)
		}
	}
}

// TestNonceStore_PersistsAcrossRestart verifies that closing and reopening
// the store preserves seen nonces (i.e., a restart does not reopen the
// replay window — the core fix for R-nonce).
func TestNonceStore_PersistsAcrossRestart(t *testing.T) {
	path := t.TempDir() + "/nonces.db"

	store1, err := NewNonceStore(path)
	if err != nil {
		t.Fatalf("NewNonceStore 1: %v", err)
	}
	nonce := "deadbeefdeadbeefdeadbeefdeadbeef"
	ts := time.Now().Unix()
	if err := store1.CheckAndStore(nonce, ts); err != nil {
		t.Fatalf("CheckAndStore: %v", err)
	}
	if err := store1.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Reopen — the nonce must still be known.
	store2, err := NewNonceStore(path)
	if err != nil {
		t.Fatalf("NewNonceStore 2: %v", err)
	}
	defer store2.Close()
	err = store2.CheckAndStore(nonce, ts)
	if err != ErrReplay {
		t.Fatalf("after restart: got %v, want ErrReplay (nonce must persist)", err)
	}
}
