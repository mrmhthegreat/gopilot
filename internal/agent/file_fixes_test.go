package agent

import (
	"archive/zip"
	"context"
	"os"
	"path/filepath"
	"testing"
)

// realTempDir avoids a symlinked temp directory (macOS) confusing the checks.
func realTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestWriteBelowSymlinkedDirectoryIsRefused(t *testing.T) {
	base, outside := realTempDir(t), realTempDir(t)
	withTestBases(t, base)
	if err := os.Symlink(outside, filepath.Join(base, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "missing"), filepath.Join(base, "dangling")); err != nil {
		t.Fatal(err)
	}
	e := newTestExecutor(t)
	for _, p := range []string{"link/f", "link/new/f", "link/new/deeper/f", "dangling", "dangling/f"} {
		if _, err := e.Execute(context.Background(), "file.write", map[string]any{"path": filepath.Join(base, p), "content": "x"}); err == nil {
			t.Errorf("writing to %s escaped the allowed directory", p)
		}
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Errorf("files were created outside: %v", entries)
	}
	if _, err := e.Execute(context.Background(), "file.write", map[string]any{"path": filepath.Join(base, "a/b/c"), "content": "x"}); err != nil {
		t.Errorf("new nested directories must still work: %v", err)
	}
	// "current" may dangle after its release was removed; a deploy must still
	// be able to replace it.
	if err := os.Symlink(filepath.Join(base, "releases/gone"), filepath.Join(base, "current")); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute(context.Background(), "file.symlink", map[string]any{"target": filepath.Join(base, "a"), "link": filepath.Join(base, "current")}); err != nil {
		t.Errorf("replacing a dangling link inside the base: %v", err)
	}
}

func TestWriteTightensModeOfExistingFile(t *testing.T) {
	base := realTempDir(t)
	withTestBases(t, base)
	env := filepath.Join(base, ".env")
	if err := os.WriteFile(env, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := newTestExecutor(t).Execute(context.Background(), "file.write",
		map[string]any{"path": env, "content": "SECRET=1", "mode": float64(0o600)}); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(env); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v (err %v), want 0600", st.Mode().Perm(), err)
	}
	// Writable for deploys, but its secrets cannot be read back.
	if _, err := newTestExecutor(t).Execute(context.Background(), "file.read", map[string]any{"path": env}); err == nil {
		t.Error(".env must not be readable through the file actions")
	}
	if err := validateManagedPath(filepath.Join(base, ".bashrc")); err == nil {
		t.Error("other hidden files must stay off limits")
	}
}

func TestExtractCountsEachEntryOnce(t *testing.T) {
	base := realTempDir(t)
	withTestBases(t, base)
	path := filepath.Join(base, "a.zip")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := zip.NewWriter(f)
	for _, n := range []string{"a.txt", "b.txt", "c/d.txt"} {
		if _, err := w.Create(n); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	res, err := newTestExecutor(t).Execute(context.Background(), "file.extract", map[string]any{"zip_path": path, "dest": filepath.Join(base, "out")})
	if err != nil {
		t.Fatal(err)
	}
	if n := res.(map[string]any)["extracted"]; n != 3 {
		t.Errorf("extracted = %v, want 3", n)
	}
}
