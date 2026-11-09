package timeline

import (
	"os"
	"path/filepath"
	"strings"
)

// DefaultGitHubBundleDir is used when Velociraptor (or CLI) does not pass --github-output-dir.
// Override the parent with environment variable LOLC2_HUNT_BUNDLE_ROOT (server-wide policy).
func DefaultGitHubBundleDir(runID string) string {
	parent := strings.TrimSpace(os.Getenv("LOLC2_HUNT_BUNDLE_ROOT"))
	if parent == "" {
		parent = filepath.Join(os.TempDir(), "lolc2-hunt", "bundles")
	}
	runID = strings.TrimSpace(runID)
	if runID == "" {
		runID = "unknown-run"
	}
	return filepath.Join(parent, "github", runID)
}
