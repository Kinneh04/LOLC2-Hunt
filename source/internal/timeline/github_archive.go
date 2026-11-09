package timeline

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// GitHubArchiveOptions controls breadth of server-side GitHub evidence collection.
type GitHubArchiveOptions struct {
	// OutputRoot is the bundle directory (created if missing).
	OutputRoot string
	// IssueNumbers, when non-empty, limits per-issue API detail (clone remains full repo).
	IssueNumbers []int
	// MaxIssues caps issues fetched from the list endpoint (0 = unlimited).
	MaxIssues int
	// MaxCommentsPerIssue caps comments per issue (0 = unlimited).
	MaxCommentsPerIssue int
	// MaxCommitPages limits commit history pages (100 commits per page).
	MaxCommitPages int
	// SkipClone skips git mirror clone (API-only bundle).
	SkipClone bool
}

// GitHubArchiveManifest describes saved artifacts (also written as api/manifest.json).
type GitHubArchiveManifest struct {
	Owner      string    `json:"owner"`
	Repo       string    `json:"repo"`
	CreatedUTC string    `json:"created_utc"`
	BundlePath string    `json:"bundle_path"`
	ClonePath  string    `json:"clone_path,omitempty"`
	Counts     map[string]int `json:"counts"`
	Errors     []string  `json:"errors,omitempty"`
}

// ArchiveGitHubRepository saves a forensic bundle: REST API snapshots + git mirror clone.
func ArchiveGitHubRepository(token, owner, repo string, opts GitHubArchiveOptions) (GitHubArchiveManifest, error) {
	owner = strings.TrimSpace(owner)
	repo = strings.Trim(strings.TrimSpace(repo), "/")
	if owner == "" || repo == "" {
		return GitHubArchiveManifest{}, fmt.Errorf("github: empty owner or repo")
	}
	root := strings.TrimSpace(opts.OutputRoot)
	if root == "" {
		return GitHubArchiveManifest{}, fmt.Errorf("github: empty output directory")
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		return GitHubArchiveManifest{}, err
	}

	manifest := GitHubArchiveManifest{
		Owner:      owner,
		Repo:       repo,
		CreatedUTC: time.Now().UTC().Format(time.RFC3339),
		BundlePath: root,
		Counts:     map[string]int{},
	}

	apiDir := filepath.Join(root, "api")
	if err := os.MkdirAll(apiDir, 0o755); err != nil {
		return manifest, err
	}

	saveGET := func(rel, path string) error {
		body, err := githubGETBytes(token, path)
		if err != nil {
			manifest.Errors = append(manifest.Errors, rel+": "+err.Error())
			return err
		}
		dest := filepath.Join(apiDir, rel)
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return err
		}
		return os.WriteFile(dest, body, 0o644)
	}

	_ = saveGET("repository.json", fmt.Sprintf("/repos/%s/%s", owner, repo))

	// Issues index (includes pull requests in GitHub's unified issues list).
	issueFilter := map[int]struct{}{}
	for _, n := range opts.IssueNumbers {
		issueFilter[n] = struct{}{}
	}
	allIssueNums, err := archiveIssuesIndex(token, owner, repo, apiDir, opts.MaxIssues, manifest.Counts)
	if err != nil {
		manifest.Errors = append(manifest.Errors, "issues_index: "+err.Error())
	}

	detailNums := allIssueNums
	if len(issueFilter) > 0 {
		detailNums = opts.IssueNumbers
	}
	for _, num := range detailNums {
		if err := archiveIssueDetail(token, owner, repo, apiDir, num, opts.MaxCommentsPerIssue, manifest.Counts); err != nil {
			manifest.Errors = append(manifest.Errors, fmt.Sprintf("issue_%d: %v", num, err))
		}
		time.Sleep(80 * time.Millisecond)
	}

	_ = saveGET("releases.json", fmt.Sprintf("/repos/%s/%s/releases?per_page=100", owner, repo))
	_ = saveGET("tags.json", fmt.Sprintf("/repos/%s/%s/tags?per_page=100", owner, repo))
	_ = archivePullRequests(token, owner, repo, apiDir, opts.MaxIssues, manifest.Counts)
	_ = archiveCommits(token, owner, repo, apiDir, opts.MaxCommitPages, manifest.Counts)
	_ = saveGET("actions_runs.json", fmt.Sprintf("/repos/%s/%s/actions/runs?per_page=100", owner, repo))
	_ = saveGET("contributors.json", fmt.Sprintf("/repos/%s/%s/contributors?per_page=100", owner, repo))

	if !opts.SkipClone {
		clonePath := filepath.Join(root, "clone", "mirror.git")
		if err := os.MkdirAll(filepath.Dir(clonePath), 0o755); err == nil {
			if err := gitMirrorClone(token, owner, repo, clonePath); err != nil {
				manifest.Errors = append(manifest.Errors, "git_clone: "+err.Error())
			} else {
				manifest.ClonePath = clonePath
				manifest.Counts["git_mirror"] = 1
			}
		}
	}

	manifestBytes, _ := json.MarshalIndent(manifest, "", "  ")
	_ = os.WriteFile(filepath.Join(apiDir, "manifest.json"), manifestBytes, 0o644)
	return manifest, nil
}

func archiveIssuesIndex(token, owner, repo, apiDir string, maxIssues int, counts map[string]int) ([]int, error) {
	var numbers []int
	perPage := 100
	issuesDir := filepath.Join(apiDir, "issues")
	_ = os.MkdirAll(issuesDir, 0o755)
	for page := 1; ; page++ {
		if maxIssues > 0 && len(numbers) >= maxIssues {
			break
		}
		body, err := githubGETBytes(token, fmt.Sprintf("/repos/%s/%s/issues?state=all&per_page=%d&page=%d", owner, repo, perPage, page))
		if err != nil {
			return numbers, err
		}
		_ = os.WriteFile(filepath.Join(issuesDir, fmt.Sprintf("list_page_%d.json", page)), body, 0o644)
		var items []githubIssueListItem
		if err := json.Unmarshal(body, &items); err != nil {
			return numbers, err
		}
		if len(items) == 0 {
			break
		}
		for _, it := range items {
			if maxIssues > 0 && len(numbers) >= maxIssues {
				break
			}
			numbers = append(numbers, it.Number)
		}
		counts["issues_listed"] = len(numbers)
		if len(items) < perPage {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	return numbers, nil
}

type githubIssueListItem struct {
	Number int `json:"number"`
}

func archiveIssueDetail(token, owner, repo, apiDir string, issueNumber, maxComments int, counts map[string]int) error {
	dir := filepath.Join(apiDir, "issues", strconv.Itoa(issueNumber))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	base := fmt.Sprintf("/repos/%s/%s/issues/%d", owner, repo, issueNumber)
	if body, err := githubGETBytes(token, base); err == nil {
		_ = os.WriteFile(filepath.Join(dir, "issue.json"), body, 0o644)
		counts["issues_detailed"]++
	} else {
		return err
	}
	if body, err := githubGETBytes(token, base+"/comments?per_page=100"); err == nil {
		_ = os.WriteFile(filepath.Join(dir, "comments_page_1.json"), body, 0o644)
		if maxComments <= 0 {
			for page := 2; ; page++ {
				more, err := githubGETBytes(token, fmt.Sprintf("%s/comments?per_page=100&page=%d", base, page))
				if err != nil {
					break
				}
				var batch []json.RawMessage
				if json.Unmarshal(more, &batch) != nil || len(batch) == 0 {
					break
				}
				_ = os.WriteFile(filepath.Join(dir, fmt.Sprintf("comments_page_%d.json", page)), more, 0o644)
				time.Sleep(60 * time.Millisecond)
			}
		}
	}
	if body, err := githubGETBytes(token, base+"/events?per_page=100"); err == nil {
		_ = os.WriteFile(filepath.Join(dir, "events.json"), body, 0o644)
	}
	if body, err := githubGETBytes(token, fmt.Sprintf("/repos/%s/%s/issues/%d/timeline?per_page=100", owner, repo, issueNumber)); err == nil {
		_ = os.WriteFile(filepath.Join(dir, "timeline.json"), body, 0o644)
	}
	return nil
}

func archivePullRequests(token, owner, repo, apiDir string, maxItems int, counts map[string]int) error {
	dir := filepath.Join(apiDir, "pulls")
	_ = os.MkdirAll(dir, 0o755)
	var numbers []int
	for page := 1; ; page++ {
		body, err := githubGETBytes(token, fmt.Sprintf("/repos/%s/%s/pulls?state=all&per_page=100&page=%d", owner, repo, page))
		if err != nil {
			return err
		}
		_ = os.WriteFile(filepath.Join(dir, fmt.Sprintf("list_page_%d.json", page)), body, 0o644)
		var items []struct {
			Number int `json:"number"`
		}
		if err := json.Unmarshal(body, &items); err != nil {
			return err
		}
		if len(items) == 0 {
			break
		}
		for _, it := range items {
			if maxItems > 0 && len(numbers) >= maxItems {
				break
			}
			numbers = append(numbers, it.Number)
		}
		if len(items) < 100 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	for _, num := range numbers {
		pullDir := filepath.Join(dir, strconv.Itoa(num))
		_ = os.MkdirAll(pullDir, 0o755)
		base := fmt.Sprintf("/repos/%s/%s/pulls/%d", owner, repo, num)
		if b, err := githubGETBytes(token, base); err == nil {
			_ = os.WriteFile(filepath.Join(pullDir, "pull.json"), b, 0o644)
		}
		if b, err := githubGETBytes(token, base+"/comments?per_page=100"); err == nil {
			_ = os.WriteFile(filepath.Join(pullDir, "comments.json"), b, 0o644)
		}
		if b, err := githubGETBytes(token, fmt.Sprintf("/repos/%s/%s/pulls/%d/reviews", owner, repo, num)); err == nil {
			_ = os.WriteFile(filepath.Join(pullDir, "reviews.json"), b, 0o644)
		}
		if b, err := githubGETBytes(token, fmt.Sprintf("/repos/%s/%s/pulls/%d/comments", owner, repo, num)); err == nil {
			_ = os.WriteFile(filepath.Join(pullDir, "review_comments.json"), b, 0o644)
		}
		counts["pulls_detailed"]++
		time.Sleep(80 * time.Millisecond)
	}
	return nil
}

func archiveCommits(token, owner, repo, apiDir string, maxPages int, counts map[string]int) error {
	if maxPages <= 0 {
		maxPages = 50
	}
	dir := filepath.Join(apiDir, "commits")
	_ = os.MkdirAll(dir, 0o755)
	for page := 1; page <= maxPages; page++ {
		body, err := githubGETBytes(token, fmt.Sprintf("/repos/%s/%s/commits?per_page=100&page=%d", owner, repo, page))
		if err != nil {
			return err
		}
		_ = os.WriteFile(filepath.Join(dir, fmt.Sprintf("page_%d.json", page)), body, 0o644)
		var items []json.RawMessage
		if json.Unmarshal(body, &items) != nil || len(items) == 0 {
			break
		}
		counts["commit_pages"] = page
		if len(items) < 100 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil
}

func gitMirrorClone(token, owner, repo, dest string) error {
	if _, err := exec.LookPath("git"); err != nil {
		return fmt.Errorf("git not found in PATH")
	}
	if err := os.RemoveAll(dest); err != nil && !os.IsNotExist(err) {
		return err
	}
	// x-access-token works for HTTPS PAT auth on github.com.
	u := fmt.Sprintf("https://x-access-token:%s@github.com/%s/%s.git",
		url.PathEscape(strings.TrimSpace(token)), owner, repo)
	cmd := exec.Command("git", "clone", "--mirror", u, dest)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		// Redact token if leaked in output
		s := strings.ReplaceAll(string(out), token, "[REDACTED]")
		return fmt.Errorf("git clone: %v: %s", err, s)
	}
	return nil
}
