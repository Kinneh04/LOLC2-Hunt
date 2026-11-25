package timeline

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"

	"cleanroom/lolc2-hunt/internal/output"
)

const defaultZipballMaxBytes = 32 << 20 // 32 MiB per branch zipball

// BundleWriter lazily creates a staging directory under the system temp directory
// so files can be browsed directly (standalone) or uploaded individually by Velociraptor
// without nested ZIP archives.
type BundleWriter struct {
	runID   string
	mu      sync.Mutex
	rootDir string
	written bool
	closed  bool
	files   []output.ArtifactFile
	seen    map[string]int
}

func NewBundleWriter(runID string) *BundleWriter {
	safe := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' {
			return r
		}
		return '-'
	}, runID)
	return &BundleWriter{
		runID: safe,
		seen:  map[string]int{},
	}
}

func (b *BundleWriter) Path() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.rootDir
}

func (b *BundleWriter) Files() []output.ArtifactFile {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]output.ArtifactFile, len(b.files))
	copy(out, b.files)
	return out
}

func (b *BundleWriter) initLocked() error {
	if b.rootDir != "" {
		return nil
	}
	dir := filepath.Join(os.TempDir(), "lolc2-hunt-artifacts-"+b.runID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b.rootDir = dir
	b.written = true
	return nil
}

func sanitizeBundleRel(rel string) (string, error) {
	rel = strings.ReplaceAll(rel, "\\", "/")
	rel = path.Clean(rel)
	rel = strings.TrimPrefix(rel, "/")
	if rel == "" || rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
		return "", fmt.Errorf("invalid bundle path %q", rel)
	}
	return rel, nil
}

func (b *BundleWriter) WriteBytes(relPath string, data []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(data) == 0 {
		return nil
	}
	return b.writeBytesLocked(relPath, data)
}

func (b *BundleWriter) writeBytesLocked(relPath string, data []byte) error {
	rel, err := sanitizeBundleRel(relPath)
	if err != nil {
		return err
	}
	if err := b.initLocked(); err != nil {
		return err
	}
	abs := filepath.Join(b.rootDir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(abs, data, 0o600); err != nil {
		return err
	}
	entry := output.ArtifactFile{
		RelPath:   rel,
		AbsPath:   abs,
		SizeBytes: int64(len(data)),
		SHA256:    sha256BytesHex(data),
	}
	if idx, ok := b.seen[rel]; ok {
		b.files[idx] = entry
	} else {
		b.seen[rel] = len(b.files)
		b.files = append(b.files, entry)
	}
	return nil
}

func (b *BundleWriter) WriteJSON(relPath string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return b.WriteBytes(relPath, data)
}

func (b *BundleWriter) WriteJSONL(relPath string, rows []any) error {
	if len(rows) == 0 {
		return nil
	}
	var sb strings.Builder
	enc := json.NewEncoder(&sb)
	for _, row := range rows {
		if err := enc.Encode(row); err != nil {
			return err
		}
	}
	return b.WriteBytes(relPath, []byte(sb.String()))
}

// ExtractZipball unpacks a GitHub zipball into github/tree/<branch>/... with path sanitization.
func (b *BundleWriter) ExtractZipball(branch string, zipData []byte, maxFiles int) error {
	return b.ExtractZipballForRepo("github", branch, zipData, maxFiles)
}

// ExtractZipballForRepo unpacks a GitHub zipball directly into <repoPrefix>/tree/<branch>/...
// without storing a duplicate copy of the raw zipball.
func (b *BundleWriter) ExtractZipballForRepo(repoPrefix, branch string, zipData []byte, maxFiles int) error {
	if len(zipData) == 0 {
		return nil
	}
	repoPrefix = strings.Trim(strings.ReplaceAll(repoPrefix, "\\", "/"), "/")
	if repoPrefix == "" {
		repoPrefix = "github"
	}
	branchSafe := strings.ReplaceAll(branch, "/", "_")
	if len(zipData) > defaultZipballMaxBytes {
		_ = b.WriteBytes(repoPrefix+"/zipballs/"+branchSafe+".zip.truncated", zipData[:defaultZipballMaxBytes])
		return fmt.Errorf("zipball for %s exceeds %d bytes", branch, defaultZipballMaxBytes)
	}
	zr, err := zip.NewReader(bytesReaderAt{data: zipData}, int64(len(zipData)))
	if err != nil {
		return err
	}
	prefix := ""
	written := 0
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		name := filepath.ToSlash(f.Name)
		if prefix == "" {
			if i := strings.Index(name, "/"); i >= 0 {
				prefix = name[:i+1]
			}
		}
		rel := strings.TrimPrefix(name, prefix)
		rel = strings.TrimPrefix(rel, "/")
		if rel == "" || strings.Contains(rel, "..") {
			continue
		}
		outRel := repoPrefix + "/tree/" + branchSafe + "/" + rel
		if written >= maxFiles {
			break
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(rc, 4<<20))
		_ = rc.Close()
		if err != nil {
			continue
		}
		if err := b.WriteBytes(outRel, data); err != nil {
			return err
		}
		written++
	}
	return nil
}

type bytesReaderAt struct {
	data []byte
}

func (b bytesReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off >= int64(len(b.data)) {
		return 0, io.EOF
	}
	n := copy(p, b.data[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// Close writes manifest.json into the artifact directory and returns its root path.
func (b *BundleWriter) Close() (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.written || b.rootDir == "" {
		return "", nil
	}
	if b.closed {
		return b.rootDir, nil
	}
	b.closed = true
	manifest := struct {
		RunID string                `json:"run_id"`
		Files []output.ArtifactFile `json:"files"`
	}{
		RunID: b.runID,
		Files: b.files,
	}
	if data, err := json.MarshalIndent(manifest, "", "  "); err == nil {
		_ = b.writeBytesLocked("manifest.json", data)
	}
	return b.rootDir, nil
}
