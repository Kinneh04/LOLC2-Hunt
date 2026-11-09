package timeline

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// CandidatesFromGitHubArchive builds command_timeline candidates from a saved API bundle (best-effort text extraction).
func CandidatesFromGitHubArchive(manifest GitHubArchiveManifest, operatorLogin string) ([]Candidate, error) {
	apiDir := filepath.Join(manifest.BundlePath, "api")
	if _, err := os.Stat(apiDir); err != nil {
		return nil, fmt.Errorf("missing api dir in bundle")
	}
	opLower := strings.ToLower(strings.TrimSpace(operatorLogin))
	var out []Candidate

	issuesRoot := filepath.Join(apiDir, "issues")
	_ = filepath.WalkDir(issuesRoot, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		base := filepath.Base(path)
		switch {
		case base == "issue.json":
			out = append(out, parseIssueFile(path, manifest, opLower)...)
		case base == "comments.json" || strings.HasPrefix(base, "comments_page_"):
			out = append(out, parseCommentsFile(path, manifest, opLower)...)
		}
		return nil
	})

	pullsRoot := filepath.Join(apiDir, "pulls")
	_ = filepath.WalkDir(pullsRoot, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		switch filepath.Base(path) {
		case "pull.json":
			out = append(out, parsePullFile(path, manifest, opLower)...)
		case "comments.json", "review_comments.json", "reviews.json":
			out = append(out, parseGenericCommentArray(path, manifest, "pull", opLower)...)
		}
		return nil
	})

	out = append(out, parseReleases(filepath.Join(apiDir, "releases.json"), manifest)...)
	out = append(out, parseCommitPages(filepath.Join(apiDir, "commits"), manifest)...)

	return dedupeCandidates(out), nil
}

func dedupeCandidates(in []Candidate) []Candidate {
	seen := map[string]struct{}{}
	var out []Candidate
	for _, c := range in {
		key := c.EvidencePath + ":" + c.TimestampUTC
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, c)
	}
	return out
}

func parseIssueFile(path string, m GitHubArchiveManifest, opLower string) []Candidate {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var issue struct {
		Number    int    `json:"number"`
		Title     string `json:"title"`
		Body      string `json:"body"`
		CreatedAt string `json:"created_at"`
		User      struct {
			Login string `json:"login"`
		} `json:"user"`
	}
	if json.Unmarshal(b, &issue) != nil {
		return nil
	}
	var out []Candidate
	addText := func(text, kind, ts string) {
		text = strings.TrimSpace(text)
		if text == "" {
			return
		}
		dir := directionForLogin(issue.User.Login, opLower)
		out = append(out, Candidate{
			Platform:      "github",
			Source:        "github_archive",
			RawContent:    text,
			ParsedCommand: ParseCommand("github", text),
			Channel:       fmt.Sprintf("issue #%d", issue.Number),
			TimestampUTC:  ts,
			Direction:     dir,
			EvidencePath:  path + "#" + kind,
			ProcessName:   issue.User.Login,
		})
	}
	if t := strings.TrimSpace(issue.Title); t != "" {
		addText(t, "title", issue.CreatedAt)
	}
	addText(issue.Body, "body", issue.CreatedAt)
	return out
}

func parseCommentsFile(path string, m GitHubArchiveManifest, opLower string) []Candidate {
	return parseGenericCommentArray(path, m, "issue", opLower)
}

func parseGenericCommentArray(path string, m GitHubArchiveManifest, ctx string, opLower string) []Candidate {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var comments []struct {
		ID        int64  `json:"id"`
		Body      string `json:"body"`
		CreatedAt string `json:"created_at"`
		User      struct {
			Login string `json:"login"`
		} `json:"user"`
	}
	if json.Unmarshal(b, &comments) != nil {
		return nil
	}
	var out []Candidate
	for _, c := range comments {
		body := strings.TrimSpace(c.Body)
		if body == "" {
			continue
		}
		dir := directionForLogin(c.User.Login, opLower)
		out = append(out, Candidate{
			Platform:      "github",
			Source:        "github_archive",
			RawContent:    body,
			ParsedCommand: ParseCommand("github", body),
			Channel:       ctx,
			TimestampUTC:  c.CreatedAt,
			Direction:     dir,
			EvidencePath:  fmt.Sprintf("%s#comment:%d", path, c.ID),
			ProcessName:   c.User.Login,
		})
	}
	return out
}

func parsePullFile(path string, m GitHubArchiveManifest, opLower string) []Candidate {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var pr struct {
		Number    int    `json:"number"`
		Title     string `json:"title"`
		Body      string `json:"body"`
		CreatedAt string `json:"created_at"`
		User      struct {
			Login string `json:"login"`
		} `json:"user"`
	}
	if json.Unmarshal(b, &pr) != nil {
		return nil
	}
	dir := directionForLogin(pr.User.Login, opLower)
	var out []Candidate
	for _, text := range []struct {
		s, kind string
	}{
		{pr.Title, "title"},
		{pr.Body, "body"},
	} {
		t := strings.TrimSpace(text.s)
		if t == "" {
			continue
		}
		out = append(out, Candidate{
			Platform:      "github",
			Source:        "github_archive",
			RawContent:    t,
			ParsedCommand: ParseCommand("github", t),
			Channel:       fmt.Sprintf("pull #%d", pr.Number),
			TimestampUTC:  pr.CreatedAt,
			Direction:     dir,
			EvidencePath:  path + "#" + text.kind,
			ProcessName:   pr.User.Login,
		})
	}
	return out
}

func parseReleases(path string, m GitHubArchiveManifest) []Candidate {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var releases []struct {
		ID          int64  `json:"id"`
		TagName     string `json:"tag_name"`
		Name        string `json:"name"`
		Body        string `json:"body"`
		PublishedAt string `json:"published_at"`
	}
	if json.Unmarshal(b, &releases) != nil {
		return nil
	}
	var out []Candidate
	for _, r := range releases {
		body := strings.TrimSpace(r.Body)
		if body == "" {
			continue
		}
		out = append(out, Candidate{
			Platform:      "github",
			Source:        "github_archive",
			RawContent:    body,
			ParsedCommand: ParseCommand("github", body),
			Channel:       "release " + r.TagName,
			TimestampUTC:  r.PublishedAt,
			Direction:     "unknown",
			EvidencePath:  fmt.Sprintf("github:%s/%s/release:%d", m.Owner, m.Repo, r.ID),
		})
	}
	return out
}

func parseCommitPages(commitsDir string, m GitHubArchiveManifest) []Candidate {
	entries, err := os.ReadDir(commitsDir)
	if err != nil {
		return nil
	}
	var out []Candidate
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "page_") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(commitsDir, e.Name()))
		if err != nil {
			continue
		}
		var commits []struct {
			SHA    string `json:"sha"`
			Commit struct {
				Message string `json:"message"`
				Author  struct {
					Date string `json:"date"`
				} `json:"author"`
			} `json:"commit"`
		}
		if json.Unmarshal(b, &commits) != nil {
			continue
		}
		for _, c := range commits {
			msg := strings.TrimSpace(c.Commit.Message)
			if msg == "" {
				continue
			}
			out = append(out, Candidate{
				Platform:      "github",
				Source:        "github_archive",
				RawContent:    msg,
				ParsedCommand: ParseCommand("github", msg),
				Channel:       "commits",
				TimestampUTC:  c.Commit.Author.Date,
				Direction:     "unknown",
				EvidencePath:  fmt.Sprintf("github:%s/%s/commit:%s", m.Owner, m.Repo, c.SHA),
			})
		}
	}
	return out
}

func directionForLogin(login, opLower string) string {
	if opLower == "" {
		return "unknown"
	}
	if strings.ToLower(login) == opLower {
		return "inbound_operator"
	}
	return "outbound_implant"
}
