package timeline

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTimelineFromGitHubCommentsPairsShellReply(t *testing.T) {
	comments := []ghIssueComment{
		{ID: 1, Body: "cmd time /t", CreatedAt: "2026-11-16T07:00:00Z"},
		{ID: 2, Body: "```03:39 PM\n```", CreatedAt: "2026-11-16T07:00:05Z"},
	}
	rows := timelineFromGitHubComments("org/repo", 42, comments)
	if len(rows) != 1 || rows[0].ParsedCommand != "cmd time /t" {
		t.Fatalf("unexpected rows %+v", rows)
	}
	if rows[0].ShellReply != "03:39 PM" {
		t.Fatalf("expected shell reply, got %q", rows[0].ShellReply)
	}
}

func TestPullGitHubFullWritesBundle(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/user/repos":
			_, _ = w.Write([]byte(`[{"full_name":"org/c2"}]`))
		case r.URL.Path == "/repos/org/c2":
			_, _ = w.Write([]byte(`{"full_name":"org/c2","default_branch":"main"}`))
		case r.URL.Path == "/repos/org/c2/branches":
			_, _ = w.Write([]byte(`[{"name":"main"}]`))
		case strings.HasPrefix(r.URL.Path, "/repos/org/c2/issues"):
			if strings.HasSuffix(r.URL.Path, "/comments") {
				_, _ = w.Write([]byte(`[{"id":10,"body":"cmd whoami","created_at":"2026-11-16T07:04:00Z"}]`))
				return
			}
			_, _ = w.Write([]byte(`[{"number":1,"title":"host"}]`))
		case strings.Contains(r.URL.Path, "/commits"):
			_, _ = w.Write([]byte(`[]`))
		case strings.Contains(r.URL.Path, "/pulls"):
			_, _ = w.Write([]byte(`[]`))
		case strings.Contains(r.URL.Path, "/releases"):
			_, _ = w.Write([]byte(`[]`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	prev := githubAPIBase
	githubAPIBase = srv.URL
	defer func() { githubAPIBase = prev }()

	bundle := NewBundleWriter("test-run")
	rows, err := pullGitHubFull("tok", "", bundle)
	if err != nil {
		t.Fatalf("pullGitHubFull: %v", err)
	}
	if len(rows) != 1 || rows[0].ParsedCommand != "cmd whoami" {
		t.Fatalf("unexpected rows %+v", rows)
	}
	path, err := bundle.Close()
	if err != nil || path == "" {
		t.Fatalf("bundle close: path=%q err=%v", path, err)
	}
}