package agent

// helpers.go: small utilities for the agent package.

import (
	"bytes"
	"crypto/rand"
)

// bytesReader returns a *bytes.Reader for the given slice.
func bytesReader(b []byte) *bytes.Reader {
	return bytes.NewReader(b)
}

// cryptoRandRead reads random bytes using crypto/rand.
func cryptoRandRead(b []byte) (int, error) {
	return rand.Read(b)
}
