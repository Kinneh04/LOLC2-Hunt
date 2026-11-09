package timeline

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

const maxAutoArchiveRepos = 25

type githubRepoListItem struct {
	FullName string `json:"full_name"`
	Private  bool   `json:"private"`
}

// RepoHintsFromFindingsNDJSON reads endpoint hunt stdout saved as a file.
func RepoHintsFromFindingsNDJSON(path string) []string {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	seen := map[string]struct{}{}
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1024*1024), 8*1024*1024)
	for sc.Scan() {
		var row struct {
			RecordType string `json:"record_type"`
			Credential struct {
				Platform       string   `json:"platform"`
				Type           string   `json:"cred_type"`
				RelatedContext []string `json:"related_context"`
			} `json:"credential"`
		}
		if json.Unmarshal(sc.Bytes(), &row) != nil {
			continue
		}
		if row.RecordType != "credential_finding" {
			continue
		}
		if row.Credential.Platform != "github" || row.Credential.Type != "pat" {
			continue
		}
		for _, h := range row.Credential.RelatedContext {
			h = strings.TrimSpace(h)
			if h == "" {
				continue
			}
			if _, ok := seen[h]; ok {
				continue
			}
			seen[h] = struct{}{}
			out = append(out, h)
		}
	}
	return out
}

// ListAccessibleGitHubRepos returns OWNER/REPO names visible to the PAT (paginated, capped).
func ListAccessibleGitHubRepos(token string, maxRepos int) ([]string, error) {
	if maxRepos <= 0 {
		maxRepos = maxAutoArchiveRepos
	}
	var names []string
	for page := 1; len(names) < maxRepos; page++ {
		path := fmt.Sprintf("/user/repos?per_page=100&page=%d&affiliation=owner,collaborator,organization_member", page)
		body, err := githubGETBytes(token, path)
		if err != nil {
			if len(names) > 0 {
				return names, nil
			}
			return nil, err
		}
		var items []githubRepoListItem
		if err := json.Unmarshal(body, &items); err != nil {
			return names, err
		}
		if len(items) == 0 {
			break
		}
		for _, it := range items {
			if len(names) >= maxRepos {
				break
			}
			n := strings.TrimSpace(it.FullName)
			if n != "" {
				names = append(names, n)
			}
		}
		if len(items) < 100 {
			break
		}
	}
	return names, nil
}

// ResolveGitHubRepos picks repositories to archive: explicit > hunt hints > PAT-visible list.
func ResolveGitHubRepos(token, explicitRepo, findingsPath string) ([]string, error) {
	explicitRepo = strings.TrimSpace(explicitRepo)
	if explicitRepo != "" {
		if _, _, err := SplitGitHubRepo(explicitRepo); err != nil {
			return nil, err
		}
		return []string{explicitRepo}, nil
	}
	seen := map[string]struct{}{}
	var out []string
	add := func(r string) {
		r = strings.TrimSpace(r)
		if r == "" {
			return
		}
		if _, _, err := SplitGitHubRepo(r); err != nil {
			return
		}
		if _, ok := seen[r]; ok {
			return
		}
		seen[r] = struct{}{}
		out = append(out, r)
	}
	for _, h := range RepoHintsFromFindingsNDJSON(findingsPath) {
		add(h)
	}
	if len(out) > 0 {
		return out, nil
	}
	listed, err := ListAccessibleGitHubRepos(token, maxAutoArchiveRepos)
	if err != nil {
		return nil, fmt.Errorf("discover repos: %w", err)
	}
	for _, r := range listed {
		add(r)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no github repositories resolved (set --github-repo or pass --findings-file with related_context)")
	}
	return out, nil
}
