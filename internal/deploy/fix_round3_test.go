package deploy

// fix_round3_test.go: regression tests for the v0.1.2 deploy fixes —
// symlink-based units, Laravel unit name/port, health-gated swap order,
// branch matching, zip quotas and setuid stripping.

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// recordedCmd mirrors the mockAgent's record (defined in deploy_test.go).
// The helper below finds a command among the recorded ones.

func findCmd(t *testing.T, agent *mockAgent, action string) recordedCmd {
	t.Helper()
	for _, c := range agent.commands {
		if c.action == action {
			return c
		}
	}
	t.Fatalf("expected a %s command, got %v", action, agent.commands)
	return recordedCmd{}
}

// TestUnitRunsFromCurrentSymlink proves the rollback fix: every runtime's
// unit step must reference <root>/current paths so the symlink swap (and
// therefore rollback) actually changes what runs.
func TestUnitRunsFromCurrentSymlink(t *testing.T) {
	s, agent := testService(t)
	p, err := s.Create(CreateRequest{
		ServerID: 1, Name: "myapp", DeployMode: ModeDirectGo, Runtime: RuntimeGo,
		SourceType: SourceGit, SourceURL: "https://github.com/user/repo.git",
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := s.Deploy(p.ID, "user:1", "10.0.0.1"); err != nil {
		t.Fatalf("deploy: %v", err)
	}
	cmd := findCmd(t, agent, "systemd.write-unit")
	exec, _ := cmd.params["exec"].(string)
	workdir, _ := cmd.params["workdir"].(string)
	envFile, _ := cmd.params["env_file"].(string)
	if !strings.Contains(exec, p.RootPath+"/current") {
		t.Errorf("exec must run from <root>/current, got %q", exec)
	}
	if !strings.HasPrefix(workdir, p.RootPath+"/current") {
		t.Errorf("workdir must be <root>/current, got %q", workdir)
	}
	if envFile != p.RootPath+"/.env" {
		t.Errorf("env_file must be <root>/.env, got %q", envFile)
	}
}

// TestLaravelUnitNameAndPort proves the Laravel fixes: the unit is named
// gopilot-<name>.service (deploy.go restarts that name) and artisan serve
// uses the project's port, not a hardcoded 8000.
func TestLaravelUnitNameAndPort(t *testing.T) {
	s, agent := testService(t)
	port := 9001
	p, err := s.Create(CreateRequest{
		ServerID: 1, Name: "shop", DeployMode: ModeDirectGo, Runtime: RuntimeLaravel,
		SourceType: SourceGit, SourceURL: "https://github.com/user/shop.git",
		Port: port,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := s.Deploy(p.ID, "user:1", "10.0.0.1"); err != nil {
		t.Fatalf("deploy: %v", err)
	}
	cmd := findCmd(t, agent, "systemd.write-unit")
	name, _ := cmd.params["name"].(string)
	if name != "gopilot-shop.service" {
		t.Errorf("unit name = %q, want gopilot-shop.service (the name deploy.go restarts)", name)
	}
	exec, _ := cmd.params["exec"].(string)
	if !strings.Contains(exec, "--port=9001") {
		t.Errorf("exec must serve on the project port 9001, got %q", exec)
	}
	if strings.Contains(exec, "--port=8000") {
		t.Errorf("exec must not hardcode 8000, got %q", exec)
	}
}

// TestDeployOrder_SwapRestartBeforeHealth proves the health-gate fix: the
// symlink swap and the service restart happen BEFORE health.check.
func TestDeployOrder_SwapRestartBeforeHealth(t *testing.T) {
	s, agent := testService(t)
	p, err := s.Create(CreateRequest{
		ServerID: 1, Name: "ordered", DeployMode: ModeDirectGo, Runtime: RuntimeGo,
		SourceType: SourceGit, SourceURL: "https://github.com/user/repo.git", Port: 8080,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := s.Deploy(p.ID, "user:1", "10.0.0.1"); err != nil {
		t.Fatalf("deploy: %v", err)
	}
	var swapAt, restartAt, healthAt = -1, -1, -1
	for i, c := range agent.commands {
		switch c.action {
		case "file.symlink":
			if swapAt == -1 {
				swapAt = i
			}
		case "systemd.restart":
			if restartAt == -1 {
				restartAt = i
			}
		case "health.check":
			if healthAt == -1 {
				healthAt = i
			}
		}
	}
	if swapAt == -1 || restartAt == -1 || healthAt == -1 {
		t.Fatalf("missing steps: swap=%d restart=%d health=%d", swapAt, restartAt, healthAt)
	}
	if !(swapAt < healthAt && restartAt < healthAt) {
		t.Errorf("health check must run AFTER swap+restart (swap=%d restart=%d health=%d)", swapAt, restartAt, healthAt)
	}
}

// TestHealthFailTriggersRollback proves the automatic rollback: a failed
// health check swaps the symlink back to the previous release.
func TestHealthFailTriggersRollback(t *testing.T) {
	s, agent := testService(t)
	p, err := s.Create(CreateRequest{
		ServerID: 1, Name: "rb", DeployMode: ModeDirectGo, Runtime: RuntimeGo,
		SourceType: SourceGit, SourceURL: "https://github.com/user/repo.git", Port: 8080,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	// First deploy succeeds and becomes the current release.
	if _, err := s.Deploy(p.ID, "user:1", "10.0.0.1"); err != nil {
		t.Fatalf("first deploy: %v", err)
	}
	first := findCmd(t, agent, "file.symlink").params["target"].(string)

	agent.err = errHealthFail
	_, _ = s.Deploy(p.ID, "user:1", "10.0.0.1")
	agent.err = nil

	// The LAST symlink command must point back at the first release
	// (the rollback), not at the failed new one.
	var lastTarget string
	for _, c := range agent.commands {
		if c.action == "file.symlink" {
			lastTarget, _ = c.params["target"].(string)
		}
	}
	if lastTarget != first {
		t.Errorf("after a failed health check the symlink must roll back to %q, got %q", first, lastTarget)
	}
}

// TestBranchMatches proves the webhook branch filter.
func TestBranchMatches(t *testing.T) {
	if !BranchMatches("refs/heads/main", "main") {
		t.Error("main must match main")
	}
	if BranchMatches("refs/heads/develop", "main") {
		t.Error("develop must not match main")
	}
	if !BranchMatches("refs/heads/main", "") {
		t.Error("an empty project branch defaults to main, so refs/heads/main must match")
	}
	if BranchMatches("refs/heads/develop", "") {
		t.Error("an empty project branch defaults to main; develop must not match")
	}
	if BranchMatches("refs/tags/v1.0", "main") {
		t.Error("tags must never match")
	}
}

// TestCreateValidatesEnvVars proves env names are validated at create.
func TestCreateValidatesEnvVars(t *testing.T) {
	s, _ := testService(t)
	_, err := s.Create(CreateRequest{
		ServerID: 1, Name: "envy", DeployMode: ModeDirectGo, Runtime: RuntimeGo,
		SourceType: SourceZip,
		Env:        map[string]string{"lowercase": "x"},
	})
	if err == nil {
		t.Fatal("env names must match ^[A-Z_][A-Z0-9_]*$")
	}
}

// --- zip quotas / setuid ---

// makeTestZip builds a zip with the given (name, mode, content) entries.
func makeTestZip(t *testing.T, entries []struct {
	name    string
	mode    os.FileMode
	content string
}) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.zip")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := zip.NewWriter(f)
	for _, e := range entries {
		hdr := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		hdr.SetMode(e.mode)
		hdr.Modified = timeNowUTC()
		fw, err := w.CreateHeader(hdr)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write([]byte(e.content)); err != nil {
			t.Fatal(err)
		}
	}
	w.Close()
	f.Close()
	return path
}

// TestSafeExtractStripsSetuid proves the SETUID fix: a zip entry with mode
// 4755 is created with plain 0755 permissions.
func TestSafeExtractStripsSetuid(t *testing.T) {
	dir := t.TempDir()
	zp := makeTestZip(t, []struct {
		name    string
		mode    os.FileMode
		content string
	}{{"payload", os.ModeSetuid | 0755, "#!/bin/sh\n"}})
	if err := SafeExtract(zp, filepath.Join(dir, "x")); err != nil {
		t.Fatalf("extract: %v", err)
	}
	fi, err := os.Stat(filepath.Join(dir, "x", "payload"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&os.ModeSetuid != 0 {
		t.Errorf("setuid bit survived extraction: %v", fi.Mode())
	}
	if fi.Mode().Perm() != 0755 {
		t.Errorf("permission bits must be preserved (without setuid), got %v", fi.Mode().Perm())
	}
}

// TestSafeExtractRejectsTooManyEntries proves the entry-count quota.
func TestSafeExtractRejectsTooManyEntries(t *testing.T) {
	var entries []struct {
		name    string
		mode    os.FileMode
		content string
	}
	for i := 0; i < maxExtractFileCount+5; i++ {
		entries = append(entries, struct {
			name    string
			mode    os.FileMode
			content string
		}{name: "f" + itoa(i) + ".txt", mode: 0644, content: "x"})
	}
	zp := makeTestZip(t, entries)
	err := SafeExtract(zp, t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "quota") {
		t.Fatalf("expected an entry-count quota error, got %v", err)
	}
}

// itoa is a tiny int->string helper.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// timeNowUTC returns the current UTC time (zip FileHeader.Modified).
func timeNowUTC() time.Time {
	return time.Now().UTC()
}
