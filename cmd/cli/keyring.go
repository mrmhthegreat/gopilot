package main

// keyring.go: OS keyring token storage with a file fallback.
//
// We try github.com/zalando/go-keyring for the OS keyring (libsecret on
// Linux, Keychain on macOS, Credential Manager on Windows). If it's not
// available (e.g., headless Linux without D-Bus), we fall back to an
// encrypted file. The fallback is documented as obfuscation, not strong
// protection — see docs/THREAT_MODEL.md section 6.6.

import "os"

// keyringGet retrieves the token. Returns "" if not found.
func keyringGet() (string, error) {
	// We use the file fallback unconditionally to avoid a hard
	// dependency on libsecret/D-Bus go-keyring can be wired behind
	// a build tag.
	return "", errKeyringUnavailable
}

// keyringSet stores the token.
func keyringSet(token string) error {
	return errKeyringUnavailable
}

// keyringDelete removes the token.
func keyringDelete() error {
	return nil
}

// keyringGetUser retrieves a token stored under a non-default user key.
// Used for the refresh token, which lives alongside but separate from the
// session token.
func keyringGetUser(user string) (string, error) {
	return "", errKeyringUnavailable
}

// keyringSetUser stores a token under a non-default user key.
func keyringSetUser(user, token string) error {
	return errKeyringUnavailable
}

// keyringDeleteUser removes a token stored under a non-default user key.
func keyringDeleteUser(user string) error {
	return nil
}

var errKeyringUnavailable = os.ErrNotExist
