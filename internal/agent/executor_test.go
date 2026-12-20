package agent

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

// testExecutor creates an Executor with a test logger.
func testExecutor() *Executor {
	return NewExecutor(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
}

// TestExecute_UnknownAction verifies unknown actions are rejected.
func TestExecute_UnknownAction(t *testing.T) {
	e := testExecutor()
	_, err := e.Execute(context.Background(), "shell.exec", map[string]any{"cmd": "rm -rf /"})
	if err == nil {
		t.Fatal("unknown action should be rejected")
	}
}

// TestExecute_Ping verifies the ping action works.
func TestExecute_Ping(t *testing.T) {
	e := testExecutor()
	res, err := e.Execute(context.Background(), "ping", map[string]any{})
	if err != nil {
		t.Fatalf("ping: %v", err)
	}
	m, ok := res.(map[string]any)
	if !ok || m["pong"] != true {
		t.Errorf("ping result = %v, want pong=true", res)
	}
}

// TestExecute_NoShellExec verifies the dangerous shell.exec action does not
// exist in the allowlist (Invariant I3).
func TestExecute_NoShellExec(t *testing.T) {
	e := testExecutor()
	if _, ok := e.handlers["shell.exec"]; ok {
		t.Fatal("shell.exec must not be in the allowlist")
	}
	if _, ok := e.handlers["cmd.run"]; ok {
		t.Fatal("cmd.run must not be in the allowlist")
	}
}

// TestExecute_HealthCheck_ValidatesURL verifies health.check rejects bad URLs.
func TestExecute_HealthCheck_ValidatesURL(t *testing.T) {
	e := testExecutor()
	_, err := e.Execute(context.Background(), "health.check", map[string]any{"url": "javascript:alert(1)"})
	if err == nil {
		t.Fatal("invalid URL should be rejected")
	}
	_, err = e.Execute(context.Background(), "health.check", map[string]any{"url": ""})
	if err == nil {
		t.Fatal("empty URL should be rejected")
	}
}

// TestExecute_HealthCheck_AcceptsValidURL verifies health.check accepts a good URL.
func TestExecute_HealthCheck_AcceptsValidURL(t *testing.T) {
	e := testExecutor()
	// Start a local test server that returns 200.
	srv := startTestServer(t, 200)
	defer srv.Close()
	res, err := e.Execute(context.Background(), "health.check", map[string]any{"url": srv.URL})
	if err != nil {
		t.Fatalf("health.check: %v", err)
	}
	m, _ := res.(map[string]any)
	if m["ok"] != true {
		t.Errorf("expected ok=true, got %v", res)
	}
}

// startTestServer starts a local HTTP server returning the given status.
func startTestServer(t *testing.T, status int) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
	}))
}
