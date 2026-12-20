package agent

// actions_files.go: file management actions with path-traversal AND
// symlink-escape protection. Every path is validated twice: lexically
// against the allowed bases, and again after filepath.EvalSymlinks
// resolves what the path REALLY points to (see validatePath).

import (
	"archive/zip"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// fileRead reads a file's content.
func (e *Executor) fileRead(ctx context.Context, params map[string]any) (any, error) {
	path := getString(params, "path")
	if err := validatePath(path); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	return string(b), nil
}

// fileWrite writes content to a file. validatePath's EvalSymlinks re-check
// prevents writing through a symlink planted inside an allowed base.
// An optional "mode" param is honored from a small allowlist (0600 for
// secrets like .env, 0644 default, 0755 for scripts); anything else is
// rejected so callers cannot create setuid/world-writable files.
func (e *Executor) fileWrite(ctx context.Context, params map[string]any) (any, error) {
	path := getString(params, "path")
	content := getString(params, "content")
	if err := validateManagedPath(path); err != nil {
		return nil, err
	}
	mode := 0644
	if raw, ok := params["mode"]; ok {
		switch m := raw.(type) {
		case float64:
			switch int(m) {
			case 0600, 0644, 0755:
				mode = int(m)
			default:
				return nil, fmt.Errorf("mode %d not allowed (use 0600, 0644 or 0755)", int(m))
			}
		default:
			return nil, fmt.Errorf("mode must be a number")
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return nil, fmt.Errorf("mkdir: %w", err)
	}
	if err := os.WriteFile(path, []byte(content), os.FileMode(mode)); err != nil {
		return nil, fmt.Errorf("write: %w", err)
	}
	// WriteFile keeps the mode of a file that already exists, so a .env that
	// was world-readable would stay that way.
	if err := os.Chmod(path, os.FileMode(mode)); err != nil {
		return nil, fmt.Errorf("chmod: %w", err)
	}
	return map[string]any{"ok": true, "path": path, "mode": mode}, nil
}

// fileList lists a directory.
func (e *Executor) fileList(ctx context.Context, params map[string]any) (any, error) {
	path := getString(params, "path")
	if err := validatePath(path); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, fmt.Errorf("list: %w", err)
	}
	var out []map[string]any
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			continue // entry vanished mid-listing
		}
		out = append(out, map[string]any{
			"name":   entry.Name(),
			"is_dir": entry.IsDir(),
			"size":   info.Size(),
		})
	}
	return out, nil
}

// fileDelete deletes a file. Requires a confirm param.
func (e *Executor) fileDelete(ctx context.Context, params map[string]any) (any, error) {
	path := getString(params, "path")
	confirm := getString(params, "confirm")
	if err := validatePath(path); err != nil {
		return nil, err
	}
	if confirm != "YES" {
		return nil, fmt.Errorf("confirm is required (YES)")
	}
	if err := os.Remove(path); err != nil {
		return nil, fmt.Errorf("delete: %w", err)
	}
	return map[string]any{"ok": true}, nil
}

// fileSymlink atomically swaps a symlink (ln -sfn). The link TARGET must
// itself validate: a link inside /var/www pointing at /etc/shadow is
// rejected at creation time, not just at read time.
func (e *Executor) fileSymlink(ctx context.Context, params map[string]any) (any, error) {
	target := getString(params, "target")
	link := getString(params, "link")
	if err := validatePath(target); err != nil {
		return nil, err
	}
	if err := validatePath(link); err != nil {
		return nil, err
	}
	// Atomic symlink swap: create a temp symlink, rename over the existing.
	tmpLink := link + ".tmp." + randHex(4)
	if err := os.Symlink(target, tmpLink); err != nil {
		return nil, fmt.Errorf("symlink: %w", err)
	}
	if err := os.Rename(tmpLink, link); err != nil {
		os.Remove(tmpLink)
		return nil, fmt.Errorf("rename: %w", err)
	}
	return map[string]any{"ok": true, "target": target, "link": link}, nil
}

// fileExtract safely extracts a zip with zip-slip protection. In addition
// to the classic member-name checks, each member's parent directory is
// resolved with EvalSymlinks so a pre-existing symlink inside the
// destination cannot redirect the write outside it.
func (e *Executor) fileExtract(ctx context.Context, params map[string]any) (any, error) { // #nosec G305 -- this IS the zip-slip protection: member paths are prefix-checked and EvalSymlinks-guarded
	zipPath := getString(params, "zip_path")
	dest := getString(params, "dest")
	if err := validatePath(zipPath); err != nil {
		return nil, err
	}
	if err := validatePath(dest); err != nil {
		return nil, err
	}
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, fmt.Errorf("open zip: %w", err)
	}
	defer r.Close()
	absDest, _ := filepath.Abs(dest)
	// Resolve symlinks in the destination path itself so the prefix check
	// below compares real locations.
	if resolvedDest, rerr := filepath.EvalSymlinks(absDest); rerr == nil {
		absDest = resolvedDest
	}
	if err := os.MkdirAll(absDest, 0755); err != nil {
		return nil, err
	}
	// Extraction quotas (zip-bomb + SETUID fix): per-entry 100 MB already
	// existed, but a total cap and entry-count cap did not. 10,000 entries
	// of 99 MB each would pass the old checks and fill the disk.
	const maxExtractFileCount = 10000
	const maxExtractTotalBytes = 1 << 30 // 1 GiB
	var totalSize int64
	count := 0
	for _, f := range r.File {
		count++
		if count > maxExtractFileCount {
			return nil, fmt.Errorf("extract quota: archive has more than %d entries", maxExtractFileCount)
		}
		name := f.Name
		if filepath.IsAbs(name) || strings.Contains(name, "..") {
			return nil, fmt.Errorf("zip-slip: entry %q rejected", name)
		}
		target := filepath.Join(absDest, name)
		absTarget, _ := filepath.Abs(target)
		if !strings.HasPrefix(absTarget, absDest+string(filepath.Separator)) {
			return nil, fmt.Errorf("zip-slip: %q resolves outside dest", name)
		}
		if f.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("zip-slip: symlink %q rejected", name)
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(absTarget, 0755); err != nil {
				return nil, fmt.Errorf("mkdir: %w", err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(absTarget), 0755); err != nil {
			return nil, fmt.Errorf("mkdir: %w", err)
		}
		// Symlink-escape guard: a symlink planted in the destination (e.g.
		// left by an earlier deploy) must not redirect this member outside
		// the destination.
		if resolvedDir, derr := filepath.EvalSymlinks(filepath.Dir(absTarget)); derr == nil {
			resolvedTarget := filepath.Join(resolvedDir, filepath.Base(absTarget))
			if !strings.HasPrefix(resolvedTarget, absDest+string(filepath.Separator)) {
				return nil, fmt.Errorf("zip-slip: %q resolves outside dest (symlink)", name)
			}
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		// SETUID fix: pass ONLY the permission bits to OpenFile. The
		// old code passed f.Mode() verbatim, so an archive entry with
		// mode 4755 produced a real setuid binary — as root on the
		// Agent that is a privilege-escalation primitive.
		out, err := os.OpenFile(absTarget, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, f.Mode().Perm())
		if err != nil {
			rc.Close()
			return nil, err
		}
		remaining := maxExtractTotalBytes - totalSize
		if remaining > 100<<20 {
			remaining = 100 << 20
		}
		if remaining < 0 {
			remaining = 0
		}
		n, err := io.Copy(out, io.LimitReader(rc, remaining))
		if err != nil {
			rc.Close()
			out.Close()
			return nil, err
		}
		if n >= remaining {
			rc.Close()
			out.Close()
			return nil, fmt.Errorf("extract quota: entry %q exceeds per-entry or total size limit", name)
		}
		totalSize += n
		rc.Close()
		// Close reports delayed write errors such as a full disk.
		if err := out.Close(); err != nil {
			return nil, fmt.Errorf("write %q: %w", name, err)
		}
	}
	return map[string]any{"extracted": count}, nil
}

// fileMkdir creates a directory (and any missing parents) under an
// allowed base.
func (e *Executor) fileMkdir(ctx context.Context, params map[string]any) (any, error) {
	path := getString(params, "path")
	if err := validatePath(path); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(path, 0755); err != nil {
		return nil, fmt.Errorf("mkdir: %w", err)
	}
	return map[string]any{"ok": true, "path": path}, nil
}

// fileRename renames / moves a file or directory within the allowed bases.
// Both source and destination are validated (including symlink resolution).
func (e *Executor) fileRename(ctx context.Context, params map[string]any) (any, error) {
	from := getString(params, "from")
	to := getString(params, "to")
	if err := validatePath(from); err != nil {
		return nil, err
	}
	if err := validatePath(to); err != nil {
		return nil, err
	}
	if _, err := os.Lstat(from); err != nil {
		return nil, fmt.Errorf("rename: source missing: %w", err)
	}
	if _, err := os.Lstat(to); err == nil {
		return nil, fmt.Errorf("rename: destination %q already exists", to)
	}
	if err := os.Rename(from, to); err != nil {
		return nil, fmt.Errorf("rename: %w", err)
	}
	return map[string]any{"ok": true, "from": from, "to": to}, nil
}

// maxTransferBytes caps file.upload / file.download payloads (8 MiB of
// decoded content). Larger files must be transferred another way (the
// deploy pipeline or git) — the signed-command channel is not a bulk file
// transport.
const maxTransferBytes = 8 << 20

// fileUpload writes base64-encoded content to a validated path.
func (e *Executor) fileUpload(ctx context.Context, params map[string]any) (any, error) {
	path := getString(params, "path")
	contentB64 := getString(params, "content_b64")
	if err := validatePath(path); err != nil {
		return nil, err
	}
	if contentB64 == "" {
		return nil, fmt.Errorf("content_b64 is required")
	}
	content, err := base64.StdEncoding.DecodeString(contentB64)
	if err != nil {
		return nil, fmt.Errorf("decode content: %w", err)
	}
	if len(content) > maxTransferBytes {
		return nil, fmt.Errorf("content exceeds %d byte limit", maxTransferBytes)
	}
	// Refuse to write THROUGH an existing symlink at the destination.
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("upload: %q is a symlink; refusing to write through it", path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return nil, fmt.Errorf("mkdir: %w", err)
	}
	if err := os.WriteFile(path, content, 0644); err != nil {
		return nil, fmt.Errorf("write: %w", err)
	}
	return map[string]any{"ok": true, "path": path, "size": len(content)}, nil
}

// fileDownload reads a file (up to maxTransferBytes) and returns base64.
func (e *Executor) fileDownload(ctx context.Context, params map[string]any) (any, error) {
	path := getString(params, "path")
	if err := validatePath(path); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	if len(b) > maxTransferBytes {
		return nil, fmt.Errorf("file is %d bytes; downloads are capped at %d bytes", len(b), maxTransferBytes)
	}
	return map[string]any{"content_b64": base64.StdEncoding.EncodeToString(b), "size": len(b), "path": path}, nil
}

// fileGitPull runs git pull in a directory.
func (e *Executor) fileGitPull(ctx context.Context, params map[string]any) (any, error) {
	path := getString(params, "path")
	if err := validatePath(path); err != nil {
		return nil, err
	}
	out, err := runCommand(ctx, "git", "-C", path, "pull", "--ff-only")
	if err != nil {
		return nil, fmt.Errorf("git pull: %w", err)
	}
	return map[string]any{"output": out}, nil
}

// randHex returns n random hex chars.
func randHex(n int) string {
	b := make([]byte, n/2+1)
	if _, err := readRand(b); err != nil {
		return "0000"
	}
	return fmt.Sprintf("%x", b)[:n]
}

// readRand reads random bytes.
func readRand(b []byte) (int, error) {
	// Use crypto/rand.
	return cryptoRandRead(b)
}
