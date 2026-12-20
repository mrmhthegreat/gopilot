package agent

// actions_systemd_test.go: regression tests for the v0.1.3 Exec-prefix fix
// in systemd.write-unit. The agent is the last line of defense: even if a
// compromised master bypassed the deploy package's validateStartCommand, an
// exec line starting with a systemd special prefix ("+" runs the command
// with full privileges, ignoring the per-project User= and the sandbox
// stanza this handler writes) must never reach a unit file.

import (
	"context"
	"strings"
	"testing"
)

// TestSystemdWriteUnit_RejectsExecPrefixes: each of the five special Exec
// prefixes must be rejected before anything is written.
func TestSystemdWriteUnit_RejectsExecPrefixes(t *testing.T) {
	e := &Executor{}
	ctx := context.Background()
	for _, prefix := range []string{"+", "!", "@", "-", ":"} {
		exec := prefix + "/bin/sh -c id"
		_, err := e.systemdWriteUnit(ctx, map[string]any{
			"name":    "gopilot-shop.service",
			"exec":    exec,
			"workdir": "/var/www/shop/current",
		})
		if err == nil {
			t.Errorf("write-unit accepted exec %q (prefix %q must be rejected)", exec, prefix)
			continue
		}
		if !strings.Contains(err.Error(), "Exec prefix") {
			t.Errorf("write-unit(%q) error should name the Exec prefix, got: %v", exec, err)
		}
	}
}

// TestSystemdWriteUnit_RejectsNonCommandStart: an exec line that does not
// begin with an absolute path or a command name is rejected.
func TestSystemdWriteUnit_RejectsNonCommandStart(t *testing.T) {
	e := &Executor{}
	ctx := context.Background()
	_, err := e.systemdWriteUnit(ctx, map[string]any{
		"name":    "gopilot-shop.service",
		"exec":    "./app server.js",
		"workdir": "/var/www/shop/current",
	})
	if err == nil || !strings.Contains(err.Error(), "absolute path") {
		t.Fatalf("write-unit(./app ...) = %v, want an absolute-path rejection", err)
	}
}

// TestSystemdWriteUnit_ValidExecPassesExecValidation: a valid exec must get
// PAST the exec checks — give it a bad workdir and assert the failure comes
// from the workdir, not from exec.
func TestSystemdWriteUnit_ValidExecPassesExecValidation(t *testing.T) {
	e := &Executor{}
	ctx := context.Background()
	_, err := e.systemdWriteUnit(ctx, map[string]any{
		"name":    "gopilot-shop.service",
		"exec":    "node server.js",
		"workdir": "relative/not/absolute",
	})
	if err == nil {
		t.Fatal("expected a workdir error, got success")
	}
	if !strings.Contains(err.Error(), "workdir") {
		t.Fatalf("expected the workdir check to fail, got: %v", err)
	}
	if strings.Contains(err.Error(), "invalid exec line") {
		t.Fatalf("valid exec must pass exec validation, got: %v", err)
	}
}
