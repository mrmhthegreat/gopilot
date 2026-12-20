package hosts

import (
	"database/sql"
	"errors"
	"testing"

	_ "modernc.org/sqlite"
)

func testService(t *testing.T) *Service {
	t.Helper()
	db, err := sql.Open("sqlite", "file::memory:?cache=shared")
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	// Apply migrations.
	applyMigration(t, db, "../../../internal/db/migrations/000001_init.up.sql")
	applyMigration(t, db, "../../../internal/db/migrations/000002_servers.up.sql")
	return New(db, &MockSSHBootstrapper{HostKey: "SHA256:fake", Token: "enroll-token"})
}

func applyMigration(t *testing.T, db *sql.DB, path string) {
	t.Helper()
	b, err := readFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if _, err := db.Exec(string(b)); err != nil {
		t.Fatalf("apply %s: %v", path, err)
	}
}

func readFile(path string) ([]byte, error) {
	return osReadFile(path)
}

// TestAddExisting verifies adding a server via SSH (mocked).
func TestAddExisting(t *testing.T) {
	s := testService(t)
	srv, err := s.AddExisting(AddExistingRequest{
		Name: "web-01", IP: "203.0.113.10", SSHPort: 22, SSHUser: "root",
		SSHKey: "fake-key",
	})
	if err != nil {
		t.Fatalf("AddExisting: %v", err)
	}
	if srv.Name != "web-01" || srv.IP != "203.0.113.10" {
		t.Errorf("server = %+v", srv)
	}
	if srv.Status != "enrolling" {
		t.Errorf("status = %q, want enrolling", srv.Status)
	}
}

// TestAddExisting_StoresEnrollmentToken verifies that the token returned by
// the bootstrapper is persisted (SHA-256 hashed, 15-minute TTL, unused) in
// agent_enrollments, bound to the new server's row id — so /agent/enroll can
// actually verify it (consumeEnrollmentToken looks it up by token_hash).
func TestAddExisting_StoresEnrollmentToken(t *testing.T) {
	s := testService(t)
	srv, err := s.AddExisting(AddExistingRequest{Name: "web-01", IP: "10.0.0.1", SSHKey: "k"})
	if err != nil {
		t.Fatalf("AddExisting: %v", err)
	}

	var serverID int64
	var used int
	var expiresAt string
	err = s.db.QueryRow(
		`SELECT server_id, used, expires_at FROM agent_enrollments WHERE token_hash = ?`,
		hashTokenHex("enroll-token"), // MockSSHBootstrapper.Token
	).Scan(&serverID, &used, &expiresAt)
	if err != nil {
		t.Fatalf("enrollment row for the mock token: %v", err)
	}
	if serverID != srv.ID {
		t.Errorf("enrollment.server_id = %d, want the new server row id %d", serverID, srv.ID)
	}
	if used != 0 {
		t.Errorf("used = %d, want 0 (single-use token not yet consumed)", used)
	}
	if expiresAt == "" {
		t.Error("expires_at must be set")
	}
}

// TestAddExisting_HostKeyUntrustedPropagates verifies that the bootstrapper's
// TOFU error survives AddExisting's error wrapping, so the API handler can
// detect it with errors.As and answer 409 host_key_unverified.
func TestAddExisting_HostKeyUntrustedPropagates(t *testing.T) {
	s := testService(t)
	s.ssh = &MockSSHBootstrapper{Err: &HostKeyUntrustedError{
		Fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		Addr:        "10.0.0.9:22",
	}}
	_, err := s.AddExisting(AddExistingRequest{Name: "web-01", IP: "10.0.0.9", SSHKey: "k"})
	if err == nil {
		t.Fatal("AddExisting should fail when the bootstrapper reports an untrusted host key")
	}
	var hkErr *HostKeyUntrustedError
	if !errors.As(err, &hkErr) {
		t.Fatalf("HostKeyUntrustedError must survive wrapping (errors.As), got %T: %v", err, err)
	}
	if hkErr.Fingerprint != "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" {
		t.Errorf("fingerprint = %q", hkErr.Fingerprint)
	}
}

// TestList verifies listing servers.
func TestList(t *testing.T) {
	s := testService(t)
	s.AddExisting(AddExistingRequest{Name: "web-01", IP: "10.0.0.1", SSHKey: "k"})
	s.AddExisting(AddExistingRequest{Name: "db-01", IP: "10.0.0.2", SSHKey: "k"})

	servers, err := s.List(nil, "")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(servers) != 2 {
		t.Errorf("got %d servers, want 2", len(servers))
	}

	// Search.
	servers, _ = s.List(nil, "web")
	if len(servers) != 1 {
		t.Errorf("search 'web': got %d, want 1", len(servers))
	}
}

// TestDelete_RequiresConfirmation verifies deletion needs the right confirm.
func TestDelete_RequiresConfirmation(t *testing.T) {
	s := testService(t)
	srv, _ := s.AddExisting(AddExistingRequest{Name: "web-01", IP: "10.0.0.1", SSHKey: "k"})

	// Wrong confirm.
	err := s.Delete(srv.ID, "wrong-name")
	if err == nil {
		t.Fatal("delete with wrong confirm should fail")
	}
	// Correct confirm.
	if err := s.Delete(srv.ID, "web-01"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	// Gone.
	got, _ := s.Get(srv.ID)
	if got != nil {
		t.Error("server should be deleted")
	}
}

// TestOverview verifies aggregate counts.
func TestOverview(t *testing.T) {
	s := testService(t)
	s.AddExisting(AddExistingRequest{Name: "a", IP: "10.0.0.1", SSHKey: "k"})
	s.AddExisting(AddExistingRequest{Name: "b", IP: "10.0.0.2", SSHKey: "k"})
	ov, err := s.Overview()
	if err != nil {
		t.Fatalf("Overview: %v", err)
	}
	if ov.TotalServers != 2 {
		t.Errorf("total = %d, want 2", ov.TotalServers)
	}
}

// TestGroups verifies group CRUD.
func TestGroups(t *testing.T) {
	s := testService(t)
	g, err := s.CreateGroup("Production", "#22c55e")
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	groups, _ := s.ListGroups()
	if len(groups) != 1 || groups[0].Name != "Production" {
		t.Errorf("groups = %+v", groups)
	}
	if err := s.DeleteGroup(g.ID); err != nil {
		t.Fatalf("DeleteGroup: %v", err)
	}
}

// TestCreateProvider verifies provider creation (mocked).
func TestCreateProvider(t *testing.T) {
	s := testService(t)
	s.RegisterProvider("mock", &MockProvider{})
	srv, err := s.CreateProvider(CreateProviderRequest{
		Provider: "mock", Region: "fra1", Size: "cx22", OS: "ubuntu-24.04", Name: "new-01",
	})
	if err != nil {
		t.Fatalf("CreateProvider: %v", err)
	}
	if srv.IP == "" {
		t.Error("expected non-empty IP")
	}
	if srv.Status != "creating" {
		t.Errorf("status = %q, want creating", srv.Status)
	}
}
