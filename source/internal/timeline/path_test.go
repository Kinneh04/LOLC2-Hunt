//go:build windows

package timeline

import (
	"path/filepath"
	"testing"
)

func TestLocalStagingPathJoin(t *testing.T) {
	p := filepath.Join(`C:`+`\`, `.config`, `FileCmd.txt`)
	if p != `C:\.config\FileCmd.txt` {
		t.Fatalf("bad path %q", p)
	}
}
