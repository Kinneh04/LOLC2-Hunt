package timeline

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const githubAPIv3 = "https://api.github.com"

// GitHub timeline: read issue comments (issue-centric C2 pattern per LOLC2 / operator reference).
// Uses GitHub REST API v3 with a PAT; analyst/server only.

type githubIssue struct {
	Number      int             `json:"number"`
	State       string          `json:"state"`
	Title       string          `json:"title"`
	PullRequest json.RawMessage `json:"pull_request"` // present for PRs; omit or null for plain issues
}

type githubComment struct {
	ID        int64 `json:"id"`
	Body      string `json:"body"`
	CreatedAt string `json:"created_at"`
	User      struct {
		Login string `json:"login"`
	} `json:"user"`
}

// FetchGitHubIssuesTimeline lists repository issues (excluding pull requests) and appends issue comments as Candidates.
func FetchGitHubIssuesTimeline(token, owner, repo string, maxIssues, maxCommentsPerIssue int, operatorLogin string) ([]Candidate, error) {
	owner = strings.TrimSpace(owner)
	repo = strings.Trim(strings.TrimSpace(repo), "/")
	if owner == "" || repo == "" {
		return nil, fmt.Errorf("github: empty owner or repo")
	}
	if maxIssues <= 0 {
		maxIssues = 100
	}
	if maxCommentsPerIssue <= 0 {
		maxCommentsPerIssue = 100
	}
	opLower := strings.ToLower(strings.TrimSpace(operatorLogin))

	var all []Candidate
	issuesSeen := 0
	perPage := 100
	for page := 1; issuesSeen < maxIssues; page++ {
		path := fmt.Sprintf("/repos/%s/%s/issues?state=all&per_page=%d&page=%d&sort=updated&direction=desc",
			owner, repo, perPage, page)
		issues, err := githubGET[[]githubIssue](token, path)
		if err != nil {
			return all, err
		}
		if len(issues) == 0 {
			break
		}
		for _, iss := range issues {
			if issuesSeen >= maxIssues {
				break
			}
			if len(iss.PullRequest) > 0 {
				continue
			}
			issuesSeen++
			comments, err := fetchIssueComments(token, owner, repo, iss.Number, maxCommentsPerIssue)
			if err != nil {
				continue
			}
			ch := fmt.Sprintf("issue #%d", iss.Number)
			if strings.TrimSpace(iss.Title) != "" {
				ch += " — " + strings.TrimSpace(iss.Title)
			}
			for _, c := range comments {
				body := strings.TrimSpace(c.Body)
				if body == "" {
					continue
				}
				dir := "unknown"
				if opLower != "" {
					if strings.ToLower(c.User.Login) == opLower {
						dir = "inbound_operator"
					} else {
						dir = "outbound_implant"
					}
				}
				ev := fmt.Sprintf("github:%s/%s/issue:%d/comment:%d", owner, repo, iss.Number, c.ID)
				all = append(all, Candidate{
					Platform:      "github",
					Source:        "github_api_issues",
					RawContent:    body,
					ParsedCommand: ParseCommand("github", body),
					Channel:       ch,
					TimestampUTC:  c.CreatedAt,
					Direction:     dir,
					EvidencePath:  ev,
					ProcessName:   c.User.Login,
				})
			}
		}
		if issuesSeen >= maxIssues {
			break
		}
		if len(issues) < perPage {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	return all, nil
}

func fetchIssueComments(token, owner, repo string, issueNumber, maxComments int) ([]githubComment, error) {
	var out []githubComment
	perPage := 100
	if maxComments < perPage {
		perPage = maxComments
	}
	for page := 1; len(out) < maxComments; page++ {
		need := maxComments - len(out)
		if need < perPage {
			perPage = need
		}
		if perPage <= 0 {
			break
		}
		path := fmt.Sprintf("/repos/%s/%s/issues/%d/comments?per_page=%d&page=%d",
			owner, repo, issueNumber, perPage, page)
		batch, err := githubGET[[]githubComment](token, path)
		if err != nil {
			return out, err
		}
		if len(batch) == 0 {
			break
		}
		out = append(out, batch...)
		if len(batch) < perPage {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	return out, nil
}

func githubAuthHeader(token string) string {
	t := strings.TrimSpace(token)
	if t == "" {
		return ""
	}
	// GitHub documents Bearer for PATs (classic and fine-grained) and OAuth tokens.
	return "Bearer " + t
}

func githubGET[T any](token, path string) (T, error) {
	var zero T
	body, err := githubGETBytes(token, path)
	if err != nil {
		return zero, err
	}
	var out T
	if err := json.Unmarshal(body, &out); err != nil {
		return zero, err
	}
	return out, nil
}

// SplitGitHubRepo splits "owner/name" into owner, repo.
func SplitGitHubRepo(full string) (owner, repo string, err error) {
	full = strings.Trim(strings.TrimSpace(full), "/")
	parts := strings.SplitN(full, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", fmt.Errorf("github repo must be OWNER/REPO")
	}
	return parts[0], parts[1], nil
}

// ParseGitHubIssueNumbers parses comma-separated issue numbers (e.g. "12,15").
func ParseGitHubIssueNumbers(s string) ([]int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	var nums []int
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		n, err := strconv.Atoi(p)
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("invalid issue number %q", p)
		}
		nums = append(nums, n)
	}
	return nums, nil
}

// FetchGitHubIssueCommentsTimeline loads comments only for the given issue numbers (no full repo issue list).
func FetchGitHubIssueCommentsTimeline(token, owner, repo string, issueNumbers []int, maxCommentsPerIssue int, operatorLogin string) ([]Candidate, error) {
	if len(issueNumbers) == 0 {
		return nil, fmt.Errorf("github: no issue numbers")
	}
	var all []Candidate
	for _, num := range issueNumbers {
		comments, err := fetchIssueComments(token, owner, repo, num, maxCommentsPerIssue)
		if err != nil {
			return all, err
		}
		ch := fmt.Sprintf("issue #%d", num)
		opLower := strings.ToLower(strings.TrimSpace(operatorLogin))
		for _, c := range comments {
			body := strings.TrimSpace(c.Body)
			if body == "" {
				continue
			}
			dir := "unknown"
			if opLower != "" {
				if strings.ToLower(c.User.Login) == opLower {
					dir = "inbound_operator"
				} else {
					dir = "outbound_implant"
				}
			}
			ev := fmt.Sprintf("github:%s/%s/issue:%d/comment:%d", owner, repo, num, c.ID)
			all = append(all, Candidate{
				Platform:      "github",
				Source:        "github_api_issues",
				RawContent:    body,
				ParsedCommand: ParseCommand("github", body),
				Channel:       ch,
				TimestampUTC:  c.CreatedAt,
				Direction:     dir,
				EvidencePath:  ev,
				ProcessName:   c.User.Login,
			})
		}
	}
	return all, nil
}
