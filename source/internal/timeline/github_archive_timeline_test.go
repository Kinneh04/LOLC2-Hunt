package timeline

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCandidatesFromArchiveIssueComments(t *testing.T) {
	root := t.TempDir()
	api := filepath.Join(root, "api", "issues", "4")
	if err := os.MkdirAll(api, 0o755); err != nil {
		t.Fatal(err)
	}
	body := `[{"id":1,"body":"cmd whoami","created_at":"2026-01-01T00:00:00Z","user":{"login":"op"}}]`
	if err := os.WriteFile(filepath.Join(api, "comments_page_1.json"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	m := GitHubArchiveManifest{Owner: "a", Repo: "b", BundlePath: root}
	c, err := CandidatesFromGitHubArchive(m, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(c) != 1 || c[0].ParsedCommand != "cmd whoami" {
		t.Fatalf("got %+v", c)
	}
}
