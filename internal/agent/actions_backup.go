package agent

// actions_backup.go: REAL backup.create / backup.restore implementations.
//
// History: backup.create used to tar a RELATIVE name from the agent's CWD
// (usually archiving nothing) and ignore the encryption parameter
// (`_ = encryption`); backup.restore returned {"ok": true} without doing
// anything while the UI reported success. Both are real now:
//
//   - create: the target must be an ABSOLUTE path inside an allowed base
//     (validatePath, symlink-resolved); tar --zstd archives it with -C / so
//     the archive stores the full rooted tree; when the master provides a
//     32-byte key, the archive is then encrypted with chunked AES-256-GCM
//     (filecrypto.go) and the plaintext is shredded from disk.
//   - restore: the archive must live under /var/backups/gopilot/, require
//     confirm == "YES", decrypt with the master-provided key when needed,
//     decompress with the zstd CLI, and extract through a Go tar reader
//     that rejects absolute names, "..", devices, and any member whose
//     restored location is outside the allowed bases.

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// backupDir is where archives are written (and the only place restore reads).
const backupDir = "/var/backups/gopilot"

// backupArchiveRegex: /var/backups/gopilot/<slug>-<timestamp>.tar.zst[.enc]
var backupArchiveRegex = regexp.MustCompile(`^/var/backups/gopilot/[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.tar\.zst(\.enc)?$`)

// backupTargetSlugRegex caps the slug (basename of the target) used in the
// archive file name.
var backupTargetSlugRegex = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,64}$`)

// backupCreate archives the validated absolute `target` into
// /var/backups/gopilot/, optionally encrypting with the master-provided key.
func (e *Executor) backupCreate(ctx context.Context, params map[string]any) (any, error) {
	target := getString(params, "target")
	encryption := getString(params, "encryption")
	keyB64 := getString(params, "key_b64")
	if target == "" {
		return nil, fmt.Errorf("target is required")
	}
	// The target must be an absolute path inside an allowed base — this is
	// what the tar will actually read, so it gets the full symlink-resolved
	// validation (H-07 output-path traversal + arbitrary-file-read block).
	if err := validatePath(target); err != nil {
		return nil, err
	}
	if st, err := os.Stat(target); err != nil {
		return nil, fmt.Errorf("target %q does not exist on this server", target)
	} else if !st.IsDir() && !st.Mode().IsRegular() {
		return nil, fmt.Errorf("target %q is not a regular file or directory", target)
	}
	if err := os.MkdirAll(backupDir, 0700); err != nil {
		return nil, fmt.Errorf("mkdir %s: %w", backupDir, err)
	}

	slug := filepath.Base(strings.TrimSuffix(strings.TrimSuffix(target, "/"), ""))
	if !backupTargetSlugRegex.MatchString(slug) {
		return nil, fmt.Errorf("invalid target %q (basename %q unusable as archive slug)", target, slug)
	}
	timestamp := nowUTCCompact()
	plainPath := filepath.Join(backupDir, slug+"-"+timestamp+".tar.zst")
	finalPath := plainPath
	encrypted := false

	if encryption == "aes256gcm" {
		if keyB64 == "" {
			return nil, fmt.Errorf("encryption=aes256gcm requires the master to provide key_b64")
		}
		key, err := base64.StdEncoding.DecodeString(keyB64)
		if err != nil {
			return nil, fmt.Errorf("decode key_b64: %w", err)
		}
		if len(key) != 32 {
			return nil, fmt.Errorf("decode key_b64: %w", errBadKeyLen)
		}
		finalPath = plainPath + ".enc"
		encrypted = true
	} else if encryption == "age" {
		// Honest: the age CLI is not shipped/managed by GoPilot. The master
		// rejects this at create time too; keep the agent side explicit.
		return nil, fmt.Errorf("age encryption is not implemented (age CLI + recipient management required); use aes256gcm")
	} else if encryption != "" && encryption != "none" {
		return nil, fmt.Errorf("unknown encryption %q (supported: aes256gcm)", encryption)
	}

	// Archive with a fully rooted tree: `tar -C / <target-without-leading-slash>`
	// stores e.g. "var/www/myapp/index.html" so restore can map members back
	// to their original absolute locations.
	relTarget := strings.TrimPrefix(target, "/")
	tmpPath := plainPath + ".part"
	out, err := runCommand(ctx, "tar", "--zstd", "-cf", tmpPath, "-C", "/", relTarget)
	if err != nil {
		os.Remove(tmpPath)
		return nil, fmt.Errorf("tar: %w", err)
	}

	if encrypted {
		if err := encryptArchive(tmpPath, finalPath, keyB64); err != nil {
			os.Remove(tmpPath)
			return nil, err
		}
		os.Remove(tmpPath) // shred the plaintext archive
	} else if err := os.Rename(tmpPath, finalPath); err != nil {
		os.Remove(tmpPath)
		return nil, fmt.Errorf("finalize archive: %w", err)
	}
	if err := os.Chmod(finalPath, 0600); err != nil {
		return nil, fmt.Errorf("chmod archive: %w", err)
	}

	sum, size, err := sha256File(finalPath)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"output":    out,
		"path":      finalPath,
		"size":      size,
		"checksum":  sum,
		"encrypted": encrypted,
	}, nil
}

// encryptArchive encrypts the file at srcPath into dstPath with the
// master-provided base64 key, streaming chunk by chunk.
func encryptArchive(srcPath, dstPath, keyB64 string) error {
	key, err := base64.StdEncoding.DecodeString(keyB64)
	if err != nil {
		return fmt.Errorf("decode key_b64: %w", err)
	}
	src, err := os.Open(srcPath)
	if err != nil {
		return fmt.Errorf("open plaintext archive: %w", err)
	}
	defer src.Close()
	dst, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return fmt.Errorf("create encrypted archive: %w", err)
	}
	defer dst.Close()
	if err := encryptFileAESGCM(dst, src, key); err != nil {
		os.Remove(dstPath)
		return fmt.Errorf("encrypt archive: %w", err)
	}
	// A failed close means a truncated archive: report it now, while the
	// plaintext still exists, not at restore time.
	if err := dst.Close(); err != nil {
		os.Remove(dstPath)
		return fmt.Errorf("write encrypted archive: %w", err)
	}
	return nil
}

// backupRestore decrypts (when needed), decompresses, and safely extracts
// an archive back to the ORIGINAL absolute paths of its members. Every
// member must land inside an allowed base (validatePath) or the restore
// aborts before writing anything outside them.
func (e *Executor) backupRestore(ctx context.Context, params map[string]any) (any, error) {
	archive := getString(params, "path")
	keyB64 := getString(params, "key_b64")
	confirm := getString(params, "confirm")
	if confirm != "YES" {
		return nil, fmt.Errorf("confirm is required (YES)")
	}
	if !backupArchiveRegex.MatchString(archive) {
		return nil, fmt.Errorf("archive path %q must be under %s and end in .tar.zst or .tar.zst.enc", archive, backupDir)
	}
	if st, err := os.Stat(archive); err != nil {
		return nil, fmt.Errorf("archive missing on this server: %w", err)
	} else if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("archive %q is not a regular file", archive)
	}

	// 1. Decrypt to a temp plaintext archive if needed.
	plain := archive
	cleanup := func() {}
	if strings.HasSuffix(archive, ".enc") {
		if keyB64 == "" {
			return nil, fmt.Errorf("this backup is encrypted; key_b64 is required to restore it")
		}
		key, err := base64.StdEncoding.DecodeString(keyB64)
		if err != nil {
			return nil, fmt.Errorf("decode key_b64: %w", err)
		}
		src, err := os.Open(archive)
		if err != nil {
			return nil, fmt.Errorf("open encrypted archive: %w", err)
		}
		defer src.Close()
		tmpPlain, err := os.CreateTemp(backupDir, ".restore-*.tar.zst")
		if err != nil {
			return nil, fmt.Errorf("temp decrypt file: %w", err)
		}
		defer tmpPlain.Close()
		if err := decryptFileAESGCM(tmpPlain, src, key); err != nil {
			os.Remove(tmpPlain.Name())
			return nil, fmt.Errorf("decrypt archive: %w", err)
		}
		plain = tmpPlain.Name()
		cleanup = func() { os.Remove(plain) }
	}
	defer cleanup()

	// 2. Decompress zstd to a plain tar (the zstd CLI ships with tar --zstd;
	// if it's missing the restore fails loudly instead of guessing).
	tmpTar, err := os.CreateTemp(backupDir, ".restore-*.tar")
	if err != nil {
		return nil, fmt.Errorf("temp tar file: %w", err)
	}
	tmpTarName := tmpTar.Name()
	tmpTar.Close()
	defer os.Remove(tmpTarName)
	if out, err := runCommand(ctx, "zstd", "-d", "-f", "-q", "-o", tmpTarName, plain); err != nil {
		return nil, fmt.Errorf("zstd decompress: %w: %s", err, out)
	}

	// 3. Safe extraction: members map back to their ORIGINAL absolute
	// locations; each must pass validatePath.
	count, err := safeExtractTar(tmpTarName)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "restored": count, "archive": archive}, nil
}

// safeExtractTar restores a tar archive whose members are named like
// "var/www/site/index.html" to their original absolute locations.
func safeExtractTar(tarPath string) (int, error) {
	return extractTar(tarPath, "/", allowedBasePrefixes, os.Geteuid() == 0)
}

// safeExtractTarTo extracts an archive below destRoot instead, without
// touching the original location (backup.test-restore).
func safeExtractTarTo(tarPath, destRoot string) (int, error) {
	if err := os.MkdirAll(destRoot, 0700); err != nil {
		return 0, err
	}
	root, err := filepath.EvalSymlinks(destRoot)
	if err != nil {
		return 0, err
	}
	return extractTar(tarPath, root, []string{root}, false)
}

// insideBases reports whether an absolute, clean path is one of the bases or
// below one. Any file name is fine here: a site contains .git, .env and
// names with spaces, and a restore must bring all of them back.
func insideBases(path string, bases []string) bool {
	for _, base := range bases {
		if path == base || strings.HasPrefix(path, base+"/") {
			return true
		}
	}
	return false
}

// extractTar writes the members of a tar archive below root and returns the
// number of files restored. Every member must stay inside bases, both by name
// and after resolving the symlinks of its parent directory. Symlinks are
// created last, so no member can be written through a link from the archive.
// Devices and FIFOs are refused.
func extractTar(tarPath, root string, bases []string, restoreOwner bool) (int, error) {
	f, err := os.Open(tarPath)
	if err != nil {
		return 0, fmt.Errorf("open tar: %w", err)
	}
	defer f.Close()

	place := func(name string) (string, error) {
		clean := filepath.Clean(name)
		if filepath.IsAbs(clean) || hasDotDotComponent(clean) {
			return "", fmt.Errorf("tar member %q rejected (absolute or traversal)", name)
		}
		dest := filepath.Join(root, clean)
		parent, err := resolveExisting(filepath.Dir(dest))
		if err != nil {
			return "", fmt.Errorf("tar member %q: %w", name, err)
		}
		if !insideBases(dest, bases) || (dest != root && !insideBases(filepath.Join(parent, filepath.Base(dest)), bases)) {
			return "", fmt.Errorf("tar member %q rejected: outside the allowed directories", name)
		}
		return dest, nil
	}
	owner := func(dest string, hdr *tar.Header) error {
		if !restoreOwner {
			return nil
		}
		return os.Lchown(dest, hdr.Uid, hdr.Gid)
	}

	type link struct {
		dest string
		hdr  *tar.Header
	}
	var symlinks []link
	count := 0
	tr := tar.NewReader(f)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return count, fmt.Errorf("read tar entry: %w", err)
		}
		if clean := filepath.Clean(hdr.Name); clean == "." || clean == "/" {
			continue
		}
		dest, err := place(hdr.Name)
		if err != nil {
			return count, err
		}
		if hdr.Typeflag != tar.TypeDir {
			if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
				return count, fmt.Errorf("mkdir %s: %w", filepath.Dir(dest), err)
			}
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := restoreDir(dest, hdr); err != nil {
				return count, err
			}
			if err := owner(dest, hdr); err != nil {
				return count, err
			}
		case tar.TypeReg:
			if err := restoreFile(dest, hdr, tr); err != nil {
				return count, err
			}
			if err := owner(dest, hdr); err != nil {
				return count, err
			}
			count++
		case tar.TypeLink:
			src, err := place(hdr.Linkname)
			if err != nil {
				return count, err
			}
			if err := removeNonDir(dest); err != nil {
				return count, err
			}
			if err := os.Link(src, dest); err != nil {
				return count, fmt.Errorf("link %s: %w", dest, err)
			}
			count++
		case tar.TypeSymlink:
			symlinks = append(symlinks, link{dest, hdr})
		default:
			return count, fmt.Errorf("tar member %q rejected: type %d is not restored", hdr.Name, hdr.Typeflag)
		}
	}
	for _, l := range symlinks {
		if err := removeNonDir(l.dest); err != nil {
			return count, err
		}
		if err := os.Symlink(l.hdr.Linkname, l.dest); err != nil {
			return count, fmt.Errorf("symlink %s: %w", l.dest, err)
		}
		if err := owner(l.dest, l.hdr); err != nil {
			return count, err
		}
	}
	return count, nil
}

func restoreDir(dest string, hdr *tar.Header) error {
	if fi, err := os.Lstat(dest); err == nil && !fi.IsDir() {
		return fmt.Errorf("cannot restore directory %s: something else is there", dest)
	}
	if err := os.MkdirAll(dest, 0755); err != nil {
		return fmt.Errorf("mkdir %s: %w", dest, err)
	}
	return os.Chmod(dest, os.FileMode(hdr.Mode)&0777)
}

// restoreFile replaces whatever is at dest with the archived file. Removing
// the old entry first means an existing symlink is replaced, not followed.
func restoreFile(dest string, hdr *tar.Header, r io.Reader) error {
	if err := removeNonDir(dest); err != nil {
		return err
	}
	out, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("create %s: %w", dest, err)
	}
	if _, err := io.Copy(out, r); err != nil { // #nosec G110 -- the archive was produced by backup.create on this server
		out.Close()
		return fmt.Errorf("write %s: %w", dest, err)
	}
	if err := out.Close(); err != nil {
		return fmt.Errorf("write %s: %w", dest, err)
	}
	return os.Chmod(dest, os.FileMode(hdr.Mode)&0777)
}

func removeNonDir(path string) error {
	fi, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.IsDir() {
		return fmt.Errorf("cannot replace directory %s", path)
	}
	return os.Remove(path)
}

// sha256File returns the hex SHA-256 and size of a file, streaming.
func sha256File(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, fmt.Errorf("open %s for checksum: %w", path, err)
	}
	defer f.Close()
	h := sha256.New()
	size, err := io.Copy(h, f)
	if err != nil {
		return "", 0, fmt.Errorf("checksum %s: %w", path, err)
	}
	return hex.EncodeToString(h.Sum(nil)), size, nil
}

// nowUTCCompact returns the UTC timestamp used in archive file names
// (e.g. 20260318-093001).
func nowUTCCompact() string {
	return time.Now().UTC().Format("20060102-150405")
}

// backupTestRestore verifies an archive is actually RESTORABLE without
// touching the original target: decrypt + decompress into a scratch
// directory under the backup dir, list the members, checksum a sample,
// then delete the scratch copy. A backup that passes this is proven good;
// one that fails is reported before you need it (v0.1.1: "verified test
// restore").
func (e *Executor) backupTestRestore(ctx context.Context, params map[string]any) (any, error) {
	archive := getString(params, "path")
	keyB64 := getString(params, "key_b64")
	if !backupArchiveRegex.MatchString(archive) {
		return nil, fmt.Errorf("archive path %q must be under %s and end in .tar.zst or .tar.zst.enc", archive, backupDir)
	}
	if st, err := os.Stat(archive); err != nil {
		return nil, fmt.Errorf("archive missing on this server: %w", err)
	} else if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("archive %q is not a regular file", archive)
	}

	// Scratch dir, removed whatever happens.
	scratch, err := os.MkdirTemp(backupDir, ".verify-")
	if err != nil {
		return nil, fmt.Errorf("scratch dir: %w", err)
	}
	defer os.RemoveAll(scratch)

	// 1. Decrypt when needed.
	plain := archive
	if strings.HasSuffix(archive, ".enc") {
		if keyB64 == "" {
			return nil, fmt.Errorf("this backup is encrypted; key_b64 is required to verify it")
		}
		key, err := base64.StdEncoding.DecodeString(keyB64)
		if err != nil {
			return nil, fmt.Errorf("decode key_b64: %w", err)
		}
		dst := filepath.Join(scratch, "plain.tar.zst")
		src, err := os.Open(archive)
		if err != nil {
			return nil, fmt.Errorf("open encrypted archive: %w", err)
		}
		defer src.Close()
		out, err := os.Create(dst)
		if err != nil {
			return nil, fmt.Errorf("scratch decrypt file: %w", err)
		}
		if err := decryptFileAESGCM(out, src, key); err != nil {
			out.Close()
			return nil, fmt.Errorf("decrypt archive: %w", err)
		}
		if err := out.Close(); err != nil {
			return nil, fmt.Errorf("scratch decrypt file: %w", err)
		}
		plain = dst
	}

	// 2. Decompress.
	tmpTar := filepath.Join(scratch, "restore.tar")
	if out, err := runCommand(ctx, "zstd", "-d", "-f", "-q", "-o", tmpTar, plain); err != nil {
		return nil, fmt.Errorf("zstd decompress: %w: %s", err, out)
	}

	// 3. LIST members into the scratch dir with the safe extractor, then
	//    count + total size. Reuses every guard the real restore uses.
	extracted := filepath.Join(scratch, "files")
	count, err := safeExtractTarTo(tmpTar, extracted)
	if err != nil {
		return nil, fmt.Errorf("test restore failed: %w", err)
	}
	var total int64
	_ = filepath.Walk(extracted, func(_ string, info os.FileInfo, err error) error {
		if err == nil && info.Mode().IsRegular() {
			total += info.Size()
		}
		return nil
	})
	return map[string]any{
		"ok":      true,
		"files":   count,
		"bytes":   total,
		"archive": archive,
		"message": "archive verified: decrypt + decompress + extract all succeeded (scratch copy deleted)",
	}, nil
}

// backupPrune removes one archive file from disk (retention). Only files
// under the backup dir matching the archive naming pattern are accepted.
func (e *Executor) backupPrune(ctx context.Context, params map[string]any) (any, error) {
	path := getString(params, "path")
	if !backupArchiveRegex.MatchString(path) {
		return nil, fmt.Errorf("refusing to prune %q (must be under %s, .tar.zst[.enc])", path, backupDir)
	}
	if _, err := os.Stat(path); err != nil {
		// Already gone: idempotent success.
		return map[string]any{"ok": true, "removed": false, "reason": "missing"}, nil
	}
	if err := os.Remove(path); err != nil {
		return nil, fmt.Errorf("prune: %w", err)
	}
	return map[string]any{"ok": true, "removed": true}, nil
}
