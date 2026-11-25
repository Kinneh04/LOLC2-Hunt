package implant

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
)

// Entry describes one generated fixture under cleanroom/fixtures/implants.
type Entry struct {
	ID                 string `json:"id"`
	File               string `json:"file"`
	Family             string `json:"family"`
	XORKey             int    `json:"xor_key,omitempty"`
	ExpectPlatform     string `json:"expect_platform"`
	ExpectCredType     string `json:"expect_cred_type"`
	Scanner            string `json:"scanner"`
	Source             string `json:"source,omitempty"`
	OptionalLiveBinary bool   `json:"optional_live_binary,omitempty"`
}

// FixturesDir returns cleanroom/fixtures/implants (resolved from module root).
func FixturesDir() (string, bool) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return "", false
	}
	// .../cleanroom/internal/testutil/implant/manifest.go -> cleanroom
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", ".."))
	dir := filepath.Join(root, "fixtures", "implants")
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return "", false
	}
	return dir, true
}

// LoadManifest reads manifest.json from FixturesDir.
func LoadManifest() ([]Entry, string, error) {
	dir, ok := FixturesDir()
	if !ok {
		return nil, "", os.ErrNotExist
	}
	data, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return nil, dir, err
	}
	var rows []Entry
	if err := json.Unmarshal(data, &rows); err != nil {
		return nil, dir, err
	}
	return rows, dir, nil
}

// ReadFixture loads bytes for a manifest entry.
func ReadFixture(dir string, e Entry) ([]byte, error) {
	return os.ReadFile(filepath.Join(dir, e.File))
}