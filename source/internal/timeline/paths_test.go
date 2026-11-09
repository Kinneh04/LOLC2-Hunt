package timeline

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultGitHubBundleDir(t *testing.T) {
	p := DefaultGitHubBundleDir("case-abc")
	if !strings.Contains(p, "case-abc") {
		t.Fatalf("expected run id in path, got %q", p)
	}
	if filepath.Base(filepath.Dir(p)) != "github" {
		t.Fatalf("expected github segment, got %q", p)
	}
}
