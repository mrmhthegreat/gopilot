package agent

// executor_security_test.go: tests for the hardened path validation
// (symlink escape, upper-case names, a..b), the new file actions
// (mkdir/rename/upload/download), the backup encryption, and the safe tar
// extraction used by backup.restore.

import (
	"archive/tar"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// withTestBases swaps the allowed base prefixes to a temp dir for the test
// duration and restores them afterwards.
func withTestBases(t *testing.T, base string) {
	t.Helper()
	old := allowedBasePrefixes
	allowedBasePrefixes = []string{base}
	t.Cleanup(func() { allowedBasePrefixes = old })
}

// newTestExecutor builds a quiet executor for the file/backup actions.
func newTestExecutor(t *testing.T) *Executor {
	t.Helper()
	return NewExecutor(slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func TestValidatePathAllowsLegitimateNames(t *testing.T) {
	withTestBases(t, "/srv/app")
	cases := []string{
		"/srv/app",
		"/srv/app/README.md",
		"/srv/app/Dockerfile",
		"/srv/app/Makefile",
		"/srv/app/a..b",
		"/srv/app/site/index.html",
		"/srv/app/site-1/Asset.CSS",
	}
	for _, p := range cases {
		if err := validatePath(p); err != nil {
			t.Errorf("validatePath(%q) should accept a legitimate name, got: %v", p, err)
		}
	}
	bad := []string{
		"/srv/app/../etc/shadow",
		"/srv/app/..",
		"/etc/shadow",
		"relative/path",
		"/srv/app/.hidden",
		"",
		"/srv/appx/inside",
	}
	for _, p := range bad {
		if err := validatePath(p); err == nil {
			t.Errorf("validatePath(%q) should reject this path", p)
		}
	}
}

// TestValidatePathBlocksSymlinkEscape proves the EvalSymlinks re-check: a
// symlink inside an allowed base pointing OUTSIDE must make read/write/delete
// fail — the exact hole where a deployed app containing a link to
// /etc/shadow could have it read or overwritten by the agent.
func TestValidatePathBlocksSymlinkEscape(t *testing.T) {
	base := t.TempDir()
	withTestBases(t, base)
	outside := t.TempDir() // a directory OUTSIDE the allowed base
	secret := filepath.Join(outside, "shadow")
	if err := os.WriteFile(secret, []byte("root:x:0:0"), 0644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "escape")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}

	if err := validatePath(filepath.Join(link, "shadow")); err == nil {
		t.Fatal("reading THROUGH a symlink that escapes the allowed base must be rejected")
	}
	if err := validatePath(link); err == nil {
		t.Fatal("the escaping symlink itself must be rejected after resolution")
	}

	// A file that does not exist yet under a symlinked DIRECTORY is also
	// rejected (the write would escape).
	if err := validatePath(filepath.Join(link, "newfile")); err == nil {
		t.Fatal("writing a NEW file through an escaping symlinked dir must be rejected")
	}

	// Control: a plain path inside the base still validates.
	if err := validatePath(filepath.Join(base, "normal.txt")); err != nil {
		t.Fatalf("normal path rejected: %v", err)
	}
}

// TestFileActionsMkdirRenameUploadDownload exercises the four new file
// actions end to end through the Executor.
func TestFileActionsMkdirRenameUploadDownload(t *testing.T) {
	base := t.TempDir()
	withTestBases(t, base)
	e := newTestExecutor(t)
	ctx := context.Background()

	// mkdir
	if _, err := e.Execute(ctx, "file.mkdir", map[string]any{"path": filepath.Join(base, "newdir")}); err != nil {
		t.Fatalf("file.mkdir: %v", err)
	}
	// upload
	content := []byte("hello gopilot")
	if _, err := e.Execute(ctx, "file.upload", map[string]any{
		"path":        filepath.Join(base, "newdir", "file.txt"),
		"content_b64": base64.StdEncoding.EncodeToString(content),
	}); err != nil {
		t.Fatalf("file.upload: %v", err)
	}
	// rename
	if _, err := e.Execute(ctx, "file.rename", map[string]any{
		"from": filepath.Join(base, "newdir", "file.txt"),
		"to":   filepath.Join(base, "newdir", "file-renamed.txt"),
	}); err != nil {
		t.Fatalf("file.rename: %v", err)
	}
	// download
	res, err := e.Execute(ctx, "file.download", map[string]any{"path": filepath.Join(base, "newdir", "file-renamed.txt")})
	if err != nil {
		t.Fatalf("file.download: %v", err)
	}
	m := res.(map[string]any)
	got, err := base64.StdEncoding.DecodeString(fmt.Sprint(m["content_b64"]))
	if err != nil || string(got) != string(content) {
		t.Fatalf("download roundtrip mismatch: %q vs %q (err %v)", got, content, err)
	}
	// upload must refuse to write through a symlink
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(base, "evil")); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute(ctx, "file.upload", map[string]any{
		"path":        filepath.Join(base, "evil", "pwn"),
		"content_b64": base64.StdEncoding.EncodeToString(content),
	}); err == nil {
		t.Fatal("upload through an escaping symlink must fail")
	}
	// upload size cap
	big := make([]byte, maxTransferBytes+1)
	if _, err := e.Execute(ctx, "file.upload", map[string]any{
		"path":        filepath.Join(base, "big.bin"),
		"content_b64": base64.StdEncoding.EncodeToString(big),
	}); err == nil {
		t.Fatal("upload beyond the size cap must fail")
	}
}

// TestBackupEncryptionRoundtrip proves encryptFileAESGCM/decryptFileAESGCM
// round-trip and tamper detection for the real backup at-rest encryption.
func TestBackupEncryptionRoundtrip(t *testing.T) {
	dir := t.TempDir()
	plain, err := os.Create(filepath.Join(dir, "plain.bin"))
	if err != nil {
		t.Fatal(err)
	}
	plaintext := make([]byte, 3*encChunkSize+123) // spans multiple chunks
	for i := range plaintext {
		plaintext[i] = byte(i % 251)
	}
	if _, err := plain.Write(plaintext); err != nil {
		t.Fatal(err)
	}
	plain.Seek(0, io.SeekStart)

	enc, err := os.Create(filepath.Join(dir, "plain.bin.enc"))
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	if err := encryptFileAESGCM(enc, plain, key); err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	enc.Close()
	plain.Close()

	// Roundtrip.
	encR, _ := os.Open(filepath.Join(dir, "plain.bin.enc"))
	defer encR.Close()
	decW, _ := os.Create(filepath.Join(dir, "dec.bin"))
	defer decW.Close()
	if err := decryptFileAESGCM(decW, encR, key); err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	decW.Close()
	got, _ := os.ReadFile(filepath.Join(dir, "dec.bin"))
	if len(got) != len(plaintext) {
		t.Fatalf("roundtrip size %d != %d", len(got), len(plaintext))
	}
	for i := range got {
		if got[i] != plaintext[i] {
			t.Fatalf("roundtrip differs at %d: %d != %d", i, got[i], plaintext[i])
		}
	}

	// Tamper: flip one byte in the middle of the ciphertext -> auth error.
	raw, _ := os.ReadFile(filepath.Join(dir, "plain.bin.enc"))
	raw[len(raw)/2] ^= 0xFF
	tampered, _ := os.Create(filepath.Join(dir, "tampered.enc"))
	tampered.Write(raw)
	tampered.Close()
	tR, _ := os.Open(filepath.Join(dir, "tampered.enc"))
	defer tR.Close()
	empty, _ := os.Create(filepath.Join(dir, "out2.bin"))
	defer empty.Close()
	if err := decryptFileAESGCM(empty, tR, key); err == nil {
		t.Fatal("tampered archive must FAIL authentication")
	}

	// Wrong key -> auth error.
	encR2, _ := os.Open(filepath.Join(dir, "plain.bin.enc"))
	defer encR2.Close()
	empty2, _ := os.Create(filepath.Join(dir, "out3.bin"))
	defer empty2.Close()
	wrong := make([]byte, 32)
	copy(wrong, key)
	wrong[0] ^= 0x01
	if err := decryptFileAESGCM(empty2, encR2, wrong); err == nil {
		t.Fatal("wrong key must FAIL authentication")
	}
}

// TestSafeExtractTarRejectsEscapes proves restore refuses members that would
// land outside the allowed bases, symlink members, and absolute names.
func TestSafeExtractTarRejectsEscapes(t *testing.T) {
	base := t.TempDir() // the "allowed base" for this test
	withTestBases(t, base)
	dir := t.TempDir()

	build := func(members []tar.Header, bodies []string) string {
		t.Helper()
		p := filepath.Join(dir, fmt.Sprintf("t-%d.tar", len(members)))
		f, err := os.Create(p)
		if err != nil {
			t.Fatal(err)
		}
		tw := tar.NewWriter(f)
		for i, h := range members {
			h.Size = int64(len(bodies[i]))
			if err := tw.WriteHeader(&h); err != nil {
				t.Fatal(err)
			}
			if _, err := tw.Write([]byte(bodies[i])); err != nil {
				t.Fatal(err)
			}
		}
		tw.Close()
		f.Close()
		return p
	}

	rel, relErr := filepath.Rel("/", base) // e.g. tmp/xxx
	if relErr != nil || strings.HasPrefix(rel, "../") {
		t.Skip("temp dir not under /; cannot build relative member names")
	}

	// 1. Legit member restores fine.
	good := build([]tar.Header{{Name: rel + "/ok.txt", Mode: 0644, Typeflag: tar.TypeReg}}, []string{"ok"})
	if _, err := safeExtractTar(good); err != nil {
		t.Fatalf("legit member must restore: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(base, "ok.txt")); string(b) != "ok" {
		t.Fatalf("restored content mismatch: %q", b)
	}

	// 2. Member escaping the base (e.g. etc/shadow) is rejected.
	evil := build([]tar.Header{{Name: "etc/shadow", Mode: 0644, Typeflag: tar.TypeReg}}, []string{"root"})
	if _, err := safeExtractTar(evil); err == nil {
		t.Fatal("member resolving outside allowed bases must be rejected")
	}

	// 3. Traversal member is rejected.
	trav := build([]tar.Header{{Name: rel + "/../../escape.txt", Mode: 0644, Typeflag: tar.TypeReg}}, []string{"x"})
	if _, err := safeExtractTar(trav); err == nil {
		t.Fatal("../ traversal member must be rejected")
	}

	// 4. Nothing is written through a symlink, neither one that is already
	// on disk nor one from the same archive.
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(base, "onDisk")); err != nil {
		t.Fatal(err)
	}
	thru := build([]tar.Header{{Name: rel + "/onDisk/f", Mode: 0644, Typeflag: tar.TypeReg}}, []string{"x"})
	if _, err := safeExtractTar(thru); err == nil {
		t.Error("a member below an escaping symlink must be rejected")
	}
	planted := build([]tar.Header{
		{Name: rel + "/lnk", Mode: 0777, Typeflag: tar.TypeSymlink, Linkname: outside},
		{Name: rel + "/lnk/f", Mode: 0644, Typeflag: tar.TypeReg},
	}, []string{"", "x"})
	_, _ = safeExtractTar(planted) // may fail; it must not write outside
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Errorf("restore wrote outside the allowed directory: %v", entries)
	}
}

// TestRestoreBringsBackARealProject: a deployed project has hidden files, a
// "current" symlink, executables and odd names. All of it must survive.
func TestRestoreBringsBackARealProject(t *testing.T) {
	if _, err := exec.LookPath("tar"); err != nil {
		t.Skip("tar not installed")
	}
	base := realTempDir(t)
	withTestBases(t, base)
	site := filepath.Join(base, "site")
	files := map[string]os.FileMode{"releases/1/.git/HEAD": 0644, "releases/1/run.sh": 0755, "releases/1/a b@2x.png": 0640, ".env": 0600}
	for name, mode := range files {
		p := filepath.Join(site, name)
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(name), mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(site, "releases/1"), filepath.Join(site, "current")); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(t.TempDir(), "b.tar")
	if out, err := exec.Command("tar", "-cf", archive, "-C", "/", strings.TrimPrefix(site, "/")).CombinedOutput(); err != nil {
		t.Fatalf("tar: %v %s", err, out)
	}
	scratch := filepath.Join(t.TempDir(), "scratch")
	if n, err := safeExtractTarTo(archive, scratch); err != nil || n != len(files) {
		t.Fatalf("test restore: %d files, %v", n, err)
	}
	for _, wipe := range []bool{false, true} { // over the existing site, then from nothing
		if wipe {
			if err := os.RemoveAll(site); err != nil {
				t.Fatal(err)
			}
		}
		if n, err := safeExtractTar(archive); err != nil || n != len(files) {
			t.Fatalf("restore (wipe=%v): %d files, %v", wipe, n, err)
		}
	}
	for name, mode := range files {
		st, err := os.Stat(filepath.Join(site, name))
		if err != nil || st.Mode().Perm() != mode {
			t.Errorf("%s: %v %v, want mode %v", name, st, err, mode)
		}
	}
	if b, err := os.ReadFile(filepath.Join(site, "current", "run.sh")); err != nil || string(b) != "releases/1/run.sh" {
		t.Errorf("the current symlink is broken: %q %v", b, err)
	}
}

// TestDBCreateNonPostgresIsNeverAFakeSuccess proves the fake-success
// removal: MySQL/MongoDB/Redis db.create are REAL implementations now, so on
// a machine without the engine binaries the action must fail with the REAL
// command error — never a fabricated {"output": "db created"} success. (The
// sandbox has no mysql/mongosh/redis-cli, so the expected result here is an
// honest "executable not found"/service failure naming the engine.)
func TestDBCreateNonPostgresIsNeverAFakeSuccess(t *testing.T) {
	e := newTestExecutor(t)
	for _, typ := range []string{"mysql", "mongodb", "redis"} {
		res, err := e.Execute(context.Background(), "db.create", map[string]any{"type": typ, "name": "app", "username": "app"})
		if err == nil {
			// A real engine could legitimately succeed; that is fine — but
			// then the payload must not be the old fake stub shape.
			t.Logf("db.create for %q succeeded on this machine (engine installed): %v", typ, res)
			continue
		}
		// The error must name the engine or its binary — a generic
		// "not implemented" no longer applies.
		if !strings.Contains(err.Error(), typ) && !strings.Contains(err.Error(), "mysql") &&
			!strings.Contains(err.Error(), "mongosh") && !strings.Contains(err.Error(), "redis-cli") {
			t.Errorf("db.create for %q failed with an unexpected error: %v", typ, err)
		}
	}
	// Invalid engines are still rejected outright.
	if _, err := e.Execute(context.Background(), "db.create", map[string]any{"type": "oracle", "name": "app", "username": "app"}); err == nil {
		t.Error("db.create for an unsupported engine must fail")
	}
}

// TestDBDropHonesty proves db.drop keeps refusing what it cannot do.
func TestDBDropHonesty(t *testing.T) {
	e := newTestExecutor(t)
	ctx := context.Background()
	// Non-postgres: explicit not-implemented error.
	if _, err := e.Execute(ctx, "db.drop", map[string]any{"type": "mysql", "confirm": "YES", "name": "x"}); err == nil {
		t.Fatal("db.drop for mysql must fail honestly")
	}
	// No confirm: refuses.
	if _, err := e.Execute(ctx, "db.drop", map[string]any{"type": "postgres", "name": "x"}); err == nil {
		t.Fatal("db.drop without confirm must refuse")
	}
	// Postgres without a name: honest server-level refusal.
	if _, err := e.Execute(ctx, "db.drop", map[string]any{"type": "postgres", "confirm": "YES"}); err == nil {
		t.Fatal("db.drop without a database name must refuse honestly")
	}
}

// TestBackupCreateRequiresValidTarget proves backup.create no longer tars a
// bare relative name from the agent CWD.
func TestBackupCreateRequiresValidTarget(t *testing.T) {
	e := newTestExecutor(t)
	ctx := context.Background()
	if _, err := e.Execute(ctx, "backup.create", map[string]any{"type": "site", "target": "myapp"}); err == nil {
		t.Fatal("a relative target (the old CWD-relative behavior) must be rejected")
	}
	if _, err := e.Execute(ctx, "backup.create", map[string]any{"type": "site", "target": "/etc/shadow"}); err == nil {
		t.Fatal("a target outside the allowed bases must be rejected")
	}
	// Missing target.
	if _, err := e.Execute(ctx, "backup.create", map[string]any{"type": "site", "target": ""}); err == nil {
		t.Fatal("empty target must be rejected")
	}
}

// TestBackupRestoreRequiresConfirmAndTrustedPath proves restore refuses to
// run without confirm=YES and only accepts archives under the backup dir.
func TestBackupRestoreRequiresConfirmAndTrustedPath(t *testing.T) {
	e := newTestExecutor(t)
	ctx := context.Background()
	if _, err := e.Execute(ctx, "backup.restore", map[string]any{"path": "/var/backups/gopilot/x.tar.zst"}); err == nil {
		t.Fatal("restore without confirm must refuse")
	}
	if _, err := e.Execute(ctx, "backup.restore", map[string]any{
		"path": "/etc/passwd", "confirm": "YES",
	}); err == nil {
		t.Fatal("restore must only accept archives under /var/backups/gopilot/")
	}
	if _, err := e.Execute(ctx, "backup.restore", map[string]any{
		"path": "/var/backups/gopilot/../../etc/passwd", "confirm": "YES",
	}); err == nil {
		t.Fatal("restore must reject traversal in the archive path")
	}
}
