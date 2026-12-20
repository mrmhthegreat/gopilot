package server

// util.go: small helpers used by the server package.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
)

// randomNonceHex returns n random bytes as a hex string (2n chars).
func randomNonceHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hexEncode(b)
}

// hexEncode encodes bytes to lowercase hex.
func hexEncode(b []byte) string {
	const tbl = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2] = tbl[v>>4]
		out[i*2+1] = tbl[v&0x0f]
	}
	return string(out)
}

// readRandom fills b with random bytes.
func readRandom(b []byte) (int, error) {
	return rand.Read(b)
}

// hashHex returns the SHA-256 hex of a string.
func hashHex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// pemDecode wraps pem.Decode (kept here to avoid importing pem in multiple files).
func pemDecode(b []byte) (*pem.Block, []byte) {
	return pem.Decode(b)
}
