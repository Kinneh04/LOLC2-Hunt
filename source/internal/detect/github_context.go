package detect

import (
	"regexp"
	"strings"
)

var (
	ghURLRepo   = regexp.MustCompile(`(?i)github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)`)
	ghAPIRepo   = regexp.MustCompile(`(?i)api\.github\.com/repos/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)`)
	ghPathRepo  = regexp.MustCompile(`(?i)/repos/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)`)
	ghOwnerLit  = regexp.MustCompile(`(?i)\bowner\s*=\s*["']([A-Za-z0-9_.-]+)["']`)
	ghRepoLit   = regexp.MustCompile(`(?i)\brepo\s*=\s*["']([A-Za-z0-9_.-]+)["']`)
)

func GitHubRelatedContext(data []byte, offset int) []string {
	start := offset - 4096
	if start < 0 {
		start = 0
	}
	end := offset + 4096
	if end > len(data) {
		end = len(data)
	}
	window := string(data[start:end])
	seen := map[string]struct{}{}
	var out []string
	add := func(o, r string) {
		if o == "" || r == "" {
			return
		}
		key := o + "/" + r
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, key)
	}
	for _, m := range ghURLRepo.FindAllStringSubmatch(window, -1) {
		add(m[1], m[2])
	}
	for _, m := range ghAPIRepo.FindAllStringSubmatch(window, -1) {
		add(m[1], m[2])
	}
	for _, m := range ghPathRepo.FindAllStringSubmatch(window, -1) {
		add(m[1], m[2])
	}
	owners := ghOwnerLit.FindAllStringSubmatch(window, -1)
	repos := ghRepoLit.FindAllStringSubmatch(window, -1)
	if len(owners) > 0 && len(repos) > 0 {
		add(owners[len(owners)-1][1], repos[len(repos)-1][1])
	}
	return out
}

func FindGitHubPATOffset(data []byte) int {
	s := string(data)
	idx := strings.Index(s, "github_pat_")
	if idx >= 0 {
		return idx
	}
	for _, p := range []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_"} {
		if i := strings.Index(s, p); i >= 0 {
			return i
		}
	}
	return -1
}
