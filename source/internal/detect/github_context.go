package detect

import (
	"regexp"
	"strings"
)

var (
	githubURLRepo     = regexp.MustCompile(`(?i)github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)`)
	githubAPIRepo     = regexp.MustCompile(`(?i)api\.github\.com/repos/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)`)
	githubOwnerAssign = regexp.MustCompile(`(?is)owner\s*=\s*["']([A-Za-z0-9_.-]+)["']`)
	githubRepoAssign  = regexp.MustCompile(`(?is)repo\s*=\s*["']([A-Za-z0-9_.-]+)["']`)
)

const githubHintWindow = 8192

// GitHubRepoHintsNearby scans a window around a PAT match for owner/repo strings (implant-specific or generic).
func GitHubRepoHintsNearby(data []byte, matchOffset int) []string {
	if len(data) == 0 {
		return nil
	}
	start := matchOffset - githubHintWindow/2
	if start < 0 {
		start = 0
	}
	end := matchOffset + githubHintWindow/2
	if end > len(data) {
		end = len(data)
	}
	win := string(data[start:end])
	seen := map[string]struct{}{}
	var out []string
	add := func(owner, repo string) {
		owner = strings.TrimSpace(owner)
		repo = strings.Trim(strings.TrimSpace(repo), "/.")
		if owner == "" || repo == "" {
			return
		}
		if strings.EqualFold(repo, "git") || strings.EqualFold(owner, "api") {
			return
		}
		full := owner + "/" + repo
		if _, ok := seen[full]; ok {
			return
		}
		seen[full] = struct{}{}
		out = append(out, full)
	}
	for _, m := range githubURLRepo.FindAllStringSubmatch(win, 16) {
		if len(m) >= 3 {
			add(m[1], m[2])
		}
	}
	for _, m := range githubAPIRepo.FindAllStringSubmatch(win, 16) {
		if len(m) >= 3 {
			add(m[1], m[2])
		}
	}
	owners := githubOwnerAssign.FindAllStringSubmatch(win, 4)
	repos := githubRepoAssign.FindAllStringSubmatch(win, 4)
	if len(owners) > 0 && len(repos) > 0 {
		add(owners[0][1], repos[0][1])
	}
	return out
}
