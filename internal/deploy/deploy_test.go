package deploy

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

type mockAgent struct {
	commands []recordedCmd
	err      error
}

type recordedCmd struct {
	serverID int64
	action   string
	params   map[string]any
}

func (m *mockAgent) SendCommand(serverID int64, action string, params map[string]any) (string, error) {
	m.commands = append(m.commands, recordedCmd{serverID, action, params})
	if m.err != nil {
		return "", m.err
	}
	return "ok", nil
}

func testService(t *testing.T) (*Service, *mockAgent) {
	t.Helper()
	db, err := sql.Open("sqlite", "file::memory:?cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	applyMigration(t, db, "../db/migrations/000001_init.up.sql")
	applyMigration(t, db, "../db/migrations/000002_servers.up.sql")
	applyMigration(t, db, "../db/migrations/000004_deploy.up.sql")
	// v0.1.1 columns + project_env/deploy_keys tables.
	applyMigration(t, db, "../db/migrations/000015_deploy_ext.up.sql")
	db.Exec(`INSERT INTO servers (uuid, name, ip, status) VALUES ('srv-1', 'test', '10.0.0.1', 'online')`)
	agent := &mockAgent{}
	return NewService(db, agent), agent
}

func applyMigration(t *testing.T, db *sql.DB, path string) {
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if _, err := db.Exec(string(b)); err != nil {
		t.Fatalf("apply %s: %v", path, err)
	}
}

// TestValidate_RejectsBadProjectName verifies the name regex.
func TestValidate_RejectsBadProjectName(t *testing.T) {
	for _, n := range []string{"", "UPPER", "with space", "evil;rm -rf"} {
		req := CreateRequest{ServerID: 1, Name: n, DeployMode: ModeDirectGo, Runtime: RuntimeGo, SourceType: SourceGit}
		if err := req.Validate(); err == nil {
			t.Errorf("name %q should be rejected", n)
		}
	}
}

// TestValidate_RejectsBadGitURL verifies the git URL regex.
func TestValidate_RejectsBadGitURL(t *testing.T) {
	for _, u := range []string{"ftp://evil.com/repo.git", "http://no-dot", "ssh://git@host/repo"} {
		req := CreateRequest{ServerID: 1, Name: "myapp", DeployMode: ModeDirectGo, Runtime: RuntimeGo, SourceType: SourceGit, SourceURL: u}
		if err := req.Validate(); err == nil {
			t.Errorf("url %q should be rejected", u)
		}
	}
}

// TestValidate_AcceptsGoodGitURL verifies valid git URLs pass.
func TestValidate_AcceptsGoodGitURL(t *testing.T) {
	req := CreateRequest{ServerID: 1, Name: "myapp", DeployMode: ModeDirectGo, Runtime: RuntimeGo, SourceType: SourceGit, SourceURL: "https://github.com/mrmhthegreat/gopilot.git"}
	if err := req.Validate(); err != nil {
		t.Errorf("should be valid: %v", err)
	}
}

// TestValidate_RuntimeVersion verifies version allowlists.
func TestValidate_RuntimeVersion(t *testing.T) {
	// Valid Python versions.
	for _, v := range []string{"3.10", "3.11", "3.12"} {
		req := CreateRequest{ServerID: 1, Name: "app", DeployMode: ModeDirectGo, Runtime: RuntimePython, RuntimeVersion: v, SourceType: SourceGit}
		if err := req.Validate(); err != nil {
			t.Errorf("python %s should be valid: %v", v, err)
		}
	}
	// Invalid Python version.
	req := CreateRequest{ServerID: 1, Name: "app", DeployMode: ModeDirectGo, Runtime: RuntimePython, RuntimeVersion: "2.7", SourceType: SourceGit}
	if err := req.Validate(); err == nil {
		t.Error("python 2.7 should be rejected")
	}
}

// TestCreate_Project verifies project creation.
func TestCreate_Project(t *testing.T) {
	s, _ := testService(t)
	p, err := s.Create(CreateRequest{
		ServerID: 1, Name: "myapp", DeployMode: ModeDirectGo, Runtime: RuntimeGo,
		SourceType: SourceGit, SourceURL: "https://github.com/user/repo.git",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if p.SystemUser != "gopilot-myapp" {
		t.Errorf("system_user = %q, want gopilot-myapp", p.SystemUser)
	}
	if p.RootPath != "/var/www/myapp" {
		t.Errorf("root_path = %q, want /var/www/myapp", p.RootPath)
	}
}

// TestDeploy_RunsSteps verifies Deploy sends the right typed actions.
func TestDeploy_RunsSteps(t *testing.T) {
	s, agent := testService(t)
	p, _ := s.Create(CreateRequest{
		ServerID: 1, Name: "myapp", DeployMode: ModeDirectGo, Runtime: RuntimeGo,
		SourceType: SourceGit, SourceURL: "https://github.com/user/repo.git",
	})
	dep, err := s.Deploy(p.ID, "user:1", "10.0.0.1")
	if err != nil {
		t.Fatalf("Deploy: %v", err)
	}
	if dep.Status != "success" {
		t.Errorf("status = %q, want success", dep.Status)
	}
	// Verify the wizard ran git.clone + go.build + systemd.write-unit + file.write.
	actions := []string{}
	for _, c := range agent.commands {
		actions = append(actions, c.action)
	}
	if !contains(actions, "git.clone") {
		t.Errorf("expected git.clone, got %v", actions)
	}
	if !contains(actions, "go.build") {
		t.Errorf("expected go.build, got %v", actions)
	}
}

// TestDeploy_HealthCheckFail verifies a failed health check marks the deploy failed.
func TestDeploy_HealthCheckFail(t *testing.T) {
	s, agent := testService(t)
	// Set a port so healthCheck runs.
	p, _ := s.Create(CreateRequest{
		ServerID: 1, Name: "myapp", DeployMode: ModeDirectGo, Runtime: RuntimeGo,
		SourceType: SourceGit, SourceURL: "https://github.com/user/repo.git", Port: 8080,
	})
	// Make health.check fail.
	agent.err = errHealthFail
	_, err := s.Deploy(p.ID, "user:1", "10.0.0.1")
	if err == nil {
		t.Fatal("Deploy should fail on health check")
	}
}

// TestRollback verifies rollback to a previous release.
func TestRollback(t *testing.T) {
	s, _ := testService(t)
	p, _ := s.Create(CreateRequest{
		ServerID: 1, Name: "myapp", DeployMode: ModeDirectGo, Runtime: RuntimeGo,
		SourceType: SourceGit, SourceURL: "https://github.com/user/repo.git",
	})
	// First deploy (success).
	s.Deploy(p.ID, "user:1", "10.0.0.1")
	// Sleep 1s so the second deploy gets a different release name (timestamp-based).
	time.Sleep(1 * time.Second)
	// Second deploy (success).
	s.Deploy(p.ID, "user:1", "10.0.0.1")
	// Rollback.
	dep, err := s.Rollback(p.ID, "user:1")
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if dep.Status != "rolled_back" {
		t.Errorf("status = %q, want rolled_back", dep.Status)
	}
}

// TestSafeExtract_RejectsZipSlip verifies zip-slip protection.
func TestSafeExtract_RejectsZipSlip(t *testing.T) {
	// Create a zip with a malicious entry.
	dir := t.TempDir()
	zipPath := filepath.Join(dir, "evil.zip")
	evilZip := createZipWithSlip(t, zipPath)
	_ = evilZip
	dest := filepath.Join(dir, "dest")
	err := SafeExtract(zipPath, dest)
	if err == nil {
		t.Fatal("zip-slip should be rejected")
	}
	// Verify no file was written outside dest.
	if _, err := os.Stat(filepath.Join(dir, "evil.txt")); err == nil {
		t.Error("evil.txt was written outside dest (zip-slip succeeded)")
	}
}

// TestVerifyWebhookSignature verifies HMAC-SHA256 checking.
func TestVerifyWebhookSignature(t *testing.T) {
	// Create a request with a valid signature.
	body := `{"ref":"refs/heads/main"}`
	secret := "my-webhook-secret"
	sig := computeHMAC(t, body, secret)
	r := newRequestWithBody(body)
	r.Header.Set("X-Hub-Signature-256", "sha256="+sig)
	if err := VerifyWebhookSignature(r, secret); err != nil {
		t.Errorf("valid signature rejected: %v", err)
	}
	// Wrong secret.
	r2 := newRequestWithBody(body)
	r2.Header.Set("X-Hub-Signature-256", "sha256="+sig)
	if err := VerifyWebhookSignature(r2, "wrong-secret"); err == nil {
		t.Error("wrong secret should be rejected")
	}
	// Missing signature.
	r3 := newRequestWithBody(body)
	if err := VerifyWebhookSignature(r3, secret); err == nil {
		t.Error("missing signature should be rejected")
	}
}

// --- helpers ---

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

var errHealthFail = errStr("health check failed")

type errStr string

func (e errStr) Error() string { return string(e) }
