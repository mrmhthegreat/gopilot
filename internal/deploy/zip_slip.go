package deploy

// zip_slip.go: safe zip extraction with zip-slip protection.
//
// Zip-slip is a vulnerability where a malicious zip entry has a filename
// like "../../etc/cron.d/evil" that resolves OUTSIDE the target directory
// when extracted. This file implements SafeExtract which validates every
// entry's path resolves within the target before writing.
//
// See docs/THREAT_MODEL.md section 10.6 and docs/ARCHITECTURE.md
// section 7.2 (file.extract action).

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Extraction quota constants (SETUID fix companion): zip bombs are not only
// about per-entry size. Without a TOTAL cap, an attacker can ship 10,000
// entries of 99 MB each (each under the per-entry limit) and fill the disk.
const (
	// maxExtractTotalBytes caps the summed size of all extracted entries.
	maxExtractTotalBytes = 1 << 30 // 1 GiB
	// maxExtractFileCount caps how many entries a single archive may
	// contain. A normal deploy artifact is well under this.
	maxExtractFileCount = 10000
)

// SafeExtract extracts a zip file to destDir, rejecting any entry whose
// path resolves outside destDir (zip-slip protection).
//
// The destDir itself is resolved to an absolute path, and every entry's
// target path is checked to be within it. Symlinks in the zip are rejected.
func SafeExtract(zipPath, destDir string) error {
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return fmt.Errorf("open zip: %w", err)
	}
	defer r.Close()

	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return err
	}
	// Create the dest dir.
	if err := os.MkdirAll(absDest, 0755); err != nil {
		return err
	}

	var totalSize int64
	count := 0
	for _, f := range r.File {
		count++
		if count > maxExtractFileCount {
			return fmt.Errorf("zip quota: archive has more than %d entries", maxExtractFileCount)
		}
		n, err := extractEntry(f, absDest, &totalSize)
		if err != nil {
			return err
		}
		totalSize += n
		if totalSize > maxExtractTotalBytes {
			return fmt.Errorf("zip quota: total extracted size exceeds %d bytes", maxExtractTotalBytes)
		}
	}
	return nil
}

// extractEntry extracts one zip entry safely. Returns the number of bytes
// written so the caller can enforce a total-size quota.
func extractEntry(f *zip.File, absDest string, totalSoFar *int64) (int64, error) { // #nosec G305 -- this IS the zip-slip protection: every member path is prefix-checked against absDest
	// Reject absolute paths and parent references in the raw name.
	name := f.Name
	if filepath.IsAbs(name) || strings.HasPrefix(name, "/") {
		return 0, fmt.Errorf("zip-slip: absolute path %q", name)
	}
	if strings.Contains(name, "..") {
		return 0, fmt.Errorf("zip-slip: parent reference in %q", name)
	}

	// Resolve the target and verify it's within absDest.
	target := filepath.Join(absDest, name)
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return 0, err
	}
	if !strings.HasPrefix(absTarget, absDest+string(filepath.Separator)) && absTarget != absDest {
		return 0, fmt.Errorf("zip-slip: %q resolves outside dest", name)
	}

	// Reject symlinks (defense in depth).
	if f.Mode()&os.ModeSymlink != 0 {
		return 0, fmt.Errorf("zip-slip: symlink entry %q rejected", name)
	}

	if f.FileInfo().IsDir() {
		return 0, os.MkdirAll(absTarget, 0755)
	}

	// Create the parent dir.
	if err := os.MkdirAll(filepath.Dir(absTarget), 0755); err != nil {
		return 0, err
	}

	// Open the entry and copy.
	rc, err := f.Open()
	if err != nil {
		return 0, err
	}
	defer rc.Close()

	// SETUID fix: create with the permission bits ONLY. The old code
	// passed f.Mode() straight through, so a malicious archive could
	// ship an entry with mode setuid/setgid/sticky (e.g. 4755) and the
	// extractor faithfully created a setuid binary — running as root on
	// the Agent, that is an instant privilege-escalation primitive.
	// FileMode.Perm() masks to the 9 rwx bits, stripping all of them.
	out, err := os.OpenFile(absTarget, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, f.Mode().Perm())
	if err != nil {
		return 0, err
	}
	defer out.Close()

	// Limit per-entry size to prevent zip bombs (100 MB) and enforce the
	// total-size quota handed in by the caller.
	remaining := maxExtractTotalBytes - *totalSoFar
	if remaining > 100<<20 {
		remaining = 100 << 20
	}
	if remaining < 0 {
		remaining = 0
	}
	n, err := io.Copy(out, io.LimitReader(rc, remaining))
	if err != nil {
		return 0, err
	}
	if n >= remaining {
		return n, fmt.Errorf("zip quota: entry %q exceeds per-entry or total size limit", name)
	}
	return n, nil
}

// ErrZipSlip is returned when a zip entry would escape the target directory.
var ErrZipSlip = errors.New("zip-slip detected")
