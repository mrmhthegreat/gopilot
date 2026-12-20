package agent

// actions_test.go: tests for the real action implementations.

import (
	"archive/zip"
	"context"
	"os"
	"path/filepath"
	"testing"
)

// TestDockerRun_RequiresHardening verifies docker.run rejects args without --cap-drop.
func TestDockerRun_RequiresHardening(t *testing.T) {
	e := testExecutor()
	// Missing --cap-drop.
	_, err := e.Execute(context.Background(), "docker.run", map[string]any{
		"args": []any{"run", "-d", "--name", "test", "nginx"},
	})
	if err == nil {
		t.Fatal("docker.run without --cap-drop should fail")
	}
}

// TestDockerRun_RequiresLocalhostPort verifies ports must be 127.0.0.1.
func TestDockerRun_RequiresLocalhostPort(t *testing.T) {
	e := testExecutor()
	// Has --cap-drop but port is not 127.0.0.1.
	_, err := e.Execute(context.Background(), "docker.run", map[string]any{
		"args": []any{"run", "-d", "--cap-drop", "ALL", "-p", "80:80", "nginx"},
	})
	if err == nil {
		t.Fatal("docker.run without 127.0.0.1 port binding should fail")
	}
}

// TestFileWrite_PathTraversal verifies file.write rejects paths outside /var/www.
func TestFileWrite_PathTraversal(t *testing.T) {
	e := testExecutor()
	for _, p := range []string{"/etc/passwd", "/root/.bashrc", "/etc/shadow", "/var/www/../../etc/passwd"} {
		_, err := e.Execute(context.Background(), "file.write", map[string]any{
			"path": p, "content": "test",
		})
		if err == nil {
			t.Errorf("file.write to %q should be rejected", p)
		}
	}
}

// TestFileWrite_AcceptsValidPath verifies file.write accepts /var/www paths.
func TestFileWrite_AcceptsValidPath(t *testing.T) {
	e := testExecutor()
	// The validation should pass (no "outside allowed bases" error).
	// The write may fail because /var/www doesn't exist in the test env,
	// but that's a filesystem error, not a validation error.
	_, err := e.Execute(context.Background(), "file.write", map[string]any{
		"path": "/var/www/test-file", "content": "test",
	})
	if err != nil && contains(err.Error(), "outside allowed bases") {
		t.Errorf("valid path rejected: %v", err)
	}
}

// TestFileExtract_RejectsZipSlip verifies the Agent's zip-slip protection.
func TestFileExtract_RejectsZipSlip(t *testing.T) {
	e := testExecutor()
	// Create a malicious zip.
	dir := t.TempDir()
	zipPath := filepath.Join(dir, "evil.zip")
	createEvilZip(t, zipPath)
	dest := filepath.Join(dir, "dest")
	_, err := e.Execute(context.Background(), "file.extract", map[string]any{
		"zip_path": zipPath, "dest": dest,
	})
	// The zip_path is not under /var/www, so it should be rejected by path
	// validation before extraction.
	if err == nil {
		// If it passed validation (test env), check no file escaped.
		if _, err := os.Stat(filepath.Join(dir, "evil.txt")); err == nil {
			t.Error("evil.txt escaped dest (zip-slip succeeded)")
		}
	}
}

// TestSiteCreate_RejectsBadDomain verifies site.create validates the domain.
func TestSiteCreate_RejectsBadDomain(t *testing.T) {
	e := testExecutor()
	_, err := e.Execute(context.Background(), "site.create", map[string]any{
		"domain":      "evil;rm -rf /",
		"config_path": "/etc/nginx/sites-available/test",
		"config_text": "server {}",
	})
	if err == nil {
		t.Fatal("bad domain should be rejected")
	}
}

// TestSystemdStart_RejectsBadUnit verifies systemd.start validates unit names.
func TestSystemdStart_RejectsBadUnit(t *testing.T) {
	e := testExecutor()
	_, err := e.Execute(context.Background(), "systemd.start", map[string]any{
		"unit": "evil;rm -rf /",
	})
	if err == nil {
		t.Fatal("bad unit name should be rejected")
	}
}

// TestSystemdAddUser_RejectsBadName verifies systemd.add-user validates names.
func TestSystemdAddUser_RejectsBadName(t *testing.T) {
	e := testExecutor()
	_, err := e.Execute(context.Background(), "systemd.add-user", map[string]any{
		"name": "evil;rm -rf /",
	})
	if err == nil {
		t.Fatal("bad user name should be rejected")
	}
}

// TestAllowedActions_NoShellExec verifies shell.exec is not in the allowlist.
func TestAllowedActions_NoShellExec(t *testing.T) {
	e := testExecutor()
	actions := e.AllowedActions()
	for _, a := range actions {
		if a == "shell.exec" || a == "cmd.run" {
			t.Errorf("dangerous action %q is in the allowlist", a)
		}
	}
	// Verify we have a reasonable number of actions (the full set).
	if len(actions) < 30 {
		t.Errorf("expected 30+ actions, got %d", len(actions))
	}
}

// TestKeepaliveRun_ValidatesDuration verifies the hard 30-min max.
func TestKeepaliveRun_ValidatesDuration(t *testing.T) {
	e := testExecutor()
	_, err := e.Execute(context.Background(), "keepalive.run", map[string]any{
		"duration_minutes": 60, // too high
		"target_cpu_pct":   25,
	})
	if err == nil {
		t.Fatal("duration > 30 should be rejected")
	}
}

// TestKeepaliveRun_ValidatesTargetCPU verifies 25-30% range.
func TestKeepaliveRun_ValidatesTargetCPU(t *testing.T) {
	e := testExecutor()
	_, err := e.Execute(context.Background(), "keepalive.run", map[string]any{
		"duration_minutes": 10,
		"target_cpu_pct":   50, // too high
	})
	if err == nil {
		t.Fatal("target_cpu > 30 should be rejected")
	}
}

// TestSecurityPort_ValidatesPort verifies port range.
func TestSecurityPort_ValidatesPort(t *testing.T) {
	e := testExecutor()
	for _, p := range []int{0, -1, 70000} {
		_, err := e.Execute(context.Background(), "security.port", map[string]any{
			"port": p, "protocol": "tcp", "action": "open",
		})
		if err == nil {
			t.Errorf("port %d should be rejected", p)
		}
	}
}

// TestGitClone_RejectsBadURL verifies git URL validation.
func TestGitClone_RejectsBadURL(t *testing.T) {
	e := testExecutor()
	for _, url := range []string{"ftp://evil.com/repo", "ssh://git@host/repo", "not-a-url"} {
		_, err := e.Execute(context.Background(), "git.clone", map[string]any{
			"url": url, "dest": "/var/www/test",
		})
		if err == nil {
			t.Errorf("git URL %q should be rejected", url)
		}
	}
}

// --- helpers ---

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// createEvilZip creates a zip with a path-traversal entry.
func createEvilZip(t *testing.T, path string) {
	t.Helper()
	archive, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	zipw := zip.NewWriter(archive)
	defer zipw.Close()
	fw, err := zipw.Create("../../evil.txt")
	if err != nil {
		t.Fatal(err)
	}
	fw.Write([]byte("evil"))
}
