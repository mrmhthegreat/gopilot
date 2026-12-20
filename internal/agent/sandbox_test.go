package agent

// sandbox_test.go: verifies the I3 fail-closed fix in runSandboxed — the
// sandbox must NEVER fall back to running untrusted build code as root when
// the per-project system user is missing.

import (
	"context"
	"os/user"
	"strings"
	"testing"
)

// TestRunSandboxed_FailsClosedOnMissingUser verifies that a nonexistent
// system user produces a clear error and that NO command is executed (the
// pre-vault-era behavior was a silent fallback to root).
func TestRunSandboxed_FailsClosedOnMissingUser(t *testing.T) {
	e := testExecutor()
	missing := "gopilot-no-such-user-xyz"
	if _, err := user.Lookup(missing); err == nil {
		t.Skipf("user %q unexpectedly exists on this system", missing)
	}
	out, err := e.runSandboxed(context.Background(), "npm", []string{"install"}, t.TempDir(), missing)
	if err == nil {
		t.Fatal("runSandboxed with a nonexistent system user must fail (no root fallback)")
	}
	if out != "" {
		t.Errorf("expected no output on fail-closed, got %q", out)
	}
	if !strings.Contains(err.Error(), "refusing to run as root") {
		t.Errorf("error should name the fail-closed policy, got: %v", err)
	}
	if !strings.Contains(err.Error(), missing) {
		t.Errorf("error should name the missing user, got: %v", err)
	}
	if !strings.Contains(err.Error(), "systemd.add-user") {
		t.Errorf("error should point at the remediation (systemd.add-user), got: %v", err)
	}
}

// TestRunSandboxed_FailsClosedOnEmptyUser verifies an empty system_user param
// also fails closed instead of silently running as root.
func TestRunSandboxed_FailsClosedOnEmptyUser(t *testing.T) {
	e := testExecutor()
	_, err := e.runSandboxed(context.Background(), "go", []string{"build", "."}, t.TempDir(), "")
	if err == nil {
		t.Fatal("runSandboxed without a system user must fail (no root fallback)")
	}
	if !strings.Contains(err.Error(), "refusing to run") {
		t.Errorf("error should name the fail-closed policy, got: %v", err)
	}
	if !strings.Contains(err.Error(), "systemd.add-user") {
		t.Errorf("error should point at the remediation (systemd.add-user), got: %v", err)
	}
}

// TestRunSandboxed_FailClosedErrorsCoverAllBuildActions sanity-checks that
// every action that routes through runSandboxed (npm.install, npm.build,
// cargo.build, go.build, composer.install) fails closed when the user is
// missing — i.e. none of them can be used as an unprivileged→root escape.
func TestRunSandboxed_FailClosedErrorsCoverAllBuildActions(t *testing.T) {
	e := testExecutor()
	missing := "gopilot-no-such-user-xyz"
	if _, err := user.Lookup(missing); err == nil {
		t.Skipf("user %q unexpectedly exists on this system", missing)
	}
	cases := []struct {
		action string
		params map[string]any
	}{
		{"npm.install", map[string]any{"path": "/var/www/x", "system_user": missing}},
		{"npm.build", map[string]any{"path": "/var/www/x", "system_user": missing}},
		{"cargo.build", map[string]any{"path": "/var/www/x", "system_user": missing}},
		{"go.build", map[string]any{"path": "/var/www/x", "system_user": missing}},
		{"composer.install", map[string]any{"path": "/var/www/x", "system_user": missing}},
	}
	for _, tc := range cases {
		_, err := e.Execute(context.Background(), tc.action, tc.params)
		if err == nil {
			t.Errorf("%s with a missing system user must fail closed", tc.action)
			continue
		}
		if !strings.Contains(err.Error(), "refusing to run as root") {
			t.Errorf("%s error should name the fail-closed policy, got: %v", tc.action, err)
		}
	}
}
