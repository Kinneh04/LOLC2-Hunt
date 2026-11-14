package timeline

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"cleanroom/lolc2-hunt/internal/output"
)

type Options struct {
	Provider      string
	TokenFile     string
	FindingsFile  string
	GuildID       string
	RunID         string
	BundleRoot    string
	GitHubRepo    string
	GitHubIssue   int
	MaxRepos      int
}

type Result struct {
	Timeline   []output.CommandTimeline
	Errors     []string
	BundlePath string
	Provider   string
}

type findingHint struct {
	Platform       string
	CredType       string
	RelatedContext []string
	GuildSnowflake string
}

func loadFindingHints(path string) ([]findingHint, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var hints []findingHint
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var row struct {
			RecordType string `json:"record_type"`
			Credential struct {
				Platform       string   `json:"platform"`
				CredType       string   `json:"cred_type"`
				RelatedContext []string `json:"related_context"`
				MaskedValue    string   `json:"masked_value"`
			} `json:"credential"`
		}
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			continue
		}
		if row.RecordType != "credential_finding" {
			continue
		}
		h := findingHint{
			Platform:       row.Credential.Platform,
			CredType:       row.Credential.CredType,
			RelatedContext: row.Credential.RelatedContext,
		}
		for _, c := range row.Credential.RelatedContext {
			if isSnowflake(c) {
				h.GuildSnowflake = c
			}
		}
		_ = row.Credential.MaskedValue
		hints = append(hints, h)
	}
	return hints, sc.Err()
}

func isSnowflake(s string) bool {
	if len(s) < 17 {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func resolveProvider(opt string, hints []findingHint) string {
	if opt != "" && opt != "auto" {
		return opt
	}
	for _, h := range hints {
		if h.Platform == "discord" {
			return "discord"
		}
		if h.Platform == "github" {
			return "github"
		}
	}
	return "github"
}

func repoFromHints(hints []findingHint) string {
	for _, h := range hints {
		for _, ctx := range h.RelatedContext {
			if strings.Contains(ctx, "/") {
				return ctx
			}
		}
	}
	return ""
}

func RunTimeline(opts Options) (Result, error) {
	if opts.TokenFile == "" {
		return Result{}, fmt.Errorf("--token-file is required")
	}
	tokenBytes, err := os.ReadFile(opts.TokenFile)
	if err != nil {
		return Result{}, err
	}
	token := strings.TrimSpace(string(tokenBytes))
	if token == "" {
		return Result{}, fmt.Errorf("token file is empty")
	}

	bundle := opts.BundleRoot
	if bundle == "" {
		bundle = os.Getenv("LOLC2_HUNT_BUNDLE_ROOT")
	}

	hints, err := loadFindingHints(opts.FindingsFile)
	if err != nil {
		return Result{}, err
	}

	provider := resolveProvider(opts.Provider, hints)
	res := Result{Provider: provider}

	if provider == "github" {
		if bundle != "" {
			rows, err := ParseGitHubBundle(bundle)
			if err != nil {
				res.Errors = append(res.Errors, err.Error())
			} else {
				for _, row := range rows {
					res.Timeline = append(res.Timeline, output.CommandTimeline{
						SchemaVersion: output.SchemaVersion,
						RecordType:    "command_timeline",
						RunID:         opts.RunID,
						Platform:      "github",
						Source:        "github_archive",
						ContentMasked: MaskContent(row.Content),
						ContentSHA256: HashContent(row.Content),
						ParsedCommand: row.ParsedCommand,
						EvidencePath:  row.EvidencePath,
					})
				}
				res.BundlePath = bundle
			}
			return res, nil
		}
		repo := opts.GitHubRepo
		if repo == "" {
			repo = repoFromHints(hints)
		}
		if repo == "" {
			repo, err = discoverRepo(token, opts.MaxRepos)
			if err != nil {
				res.Errors = append(res.Errors, err.Error())
				return res, nil
			}
		}
		issue := opts.GitHubIssue
		if issue <= 0 {
			issue, err = discoverGitHubIssue(token, repo)
			if err != nil {
				res.Errors = append(res.Errors, err.Error())
				return res, nil
			}
		}
		rows, bundlePath, err := fetchGitHubComments(token, repo, issue, opts.RunID)
		if err != nil {
			res.Errors = append(res.Errors, err.Error())
			return res, nil
		}
		res.Timeline = rows
		res.BundlePath = bundlePath
		return res, nil
	}

	if provider == "discord" {
		guild := opts.GuildID
		if guild == "" {
			for _, h := range hints {
				if h.GuildSnowflake != "" {
					guild = h.GuildSnowflake
				}
			}
		}
		rows, err := fetchDiscordMessages(token, guild)
		if err != nil {
			res.Errors = append(res.Errors, err.Error())
			return res, nil
		}
		for _, row := range rows {
			res.Timeline = append(res.Timeline, output.CommandTimeline{
				SchemaVersion: output.SchemaVersion,
				RecordType:    "command_timeline",
				RunID:         opts.RunID,
				Platform:      "discord",
				Source:        "discord_api",
				ContentMasked: MaskContent(row.Content),
				ContentSHA256: HashContent(row.Content),
				ParsedCommand: row.ParsedCommand,
				EvidencePath:  row.EvidencePath,
				TimestampUTC:  row.TimestampUTC,
			})
		}
	}

	return res, nil
}

func discoverRepo(token string, max int) (string, error) {
	if max <= 0 {
		max = 30
	}
	req, _ := http.NewRequest(http.MethodGet, "https://api.github.com/user/repos?per_page="+fmt.Sprint(max), nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("github repos: %s", string(body))
	}
	var repos []struct {
		FullName string `json:"full_name"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&repos); err != nil {
		return "", err
	}
	if len(repos) == 0 {
		return "", fmt.Errorf("no visible repos for token")
	}
	return repos[0].FullName, nil
}

func discoverGitHubIssue(token, repo string) (int, error) {
	host, err := os.Hostname()
	if err != nil {
		host = ""
	}
	req, _ := http.NewRequest(http.MethodGet, "https://api.github.com/repos/"+repo+"/issues?state=all&per_page=30", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		return 0, fmt.Errorf("github issues: %s", string(body))
	}
	var issues []struct {
		Number int    `json:"number"`
		Title  string `json:"title"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&issues); err != nil {
		return 0, err
	}
	best := 0
	for _, iss := range issues {
		t := strings.ToLower(iss.Title)
		if host != "" && strings.Contains(t, strings.ToLower(host)) {
			if iss.Number > best {
				best = iss.Number
			}
		}
	}
	if best > 0 {
		return best, nil
	}
	if len(issues) == 0 {
		return 0, fmt.Errorf("no issues in repo %s", repo)
	}
	maxN := issues[0].Number
	for _, iss := range issues[1:] {
		if iss.Number > maxN {
			maxN = iss.Number
		}
	}
	return maxN, nil
}

func fetchGitHubComments(token, repo string, issue int, runID string) ([]output.CommandTimeline, string, error) {
	root := filepath.Join(os.TempDir(), "lolc2-hunt-bundle-"+runID)
	apiDir := filepath.Join(root, "api", "issues", fmt.Sprint(issue))
	_ = os.MkdirAll(apiDir, 0o755)

	url := fmt.Sprintf("https://api.github.com/repos/%s/issues/%d/comments", repo, issue)
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	_ = os.WriteFile(filepath.Join(apiDir, "comments_page_1.json"), body, 0o644)

	rows, err := ParseGitHubBundle(root)
	if err != nil {
		return nil, root, err
	}
	var out []output.CommandTimeline
	for _, row := range rows {
		out = append(out, output.CommandTimeline{
			SchemaVersion: output.SchemaVersion,
			RecordType:    "command_timeline",
			RunID:         runID,
			Platform:      "github",
			Source:        "github_api",
			ContentMasked: MaskContent(row.Content),
			ContentSHA256: HashContent(row.Content),
			ParsedCommand: row.ParsedCommand,
			EvidencePath:  row.EvidencePath,
		})
	}
	return out, root, nil
}

func fetchDiscordMessages(token, guildID string) ([]LocalRow, error) {
	if guildID == "" {
		return nil, fmt.Errorf("discord timeline requires --guild-id or guild in findings")
	}
	url := fmt.Sprintf("https://discord.com/api/v10/guilds/%s/channels", guildID)
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	req.Header.Set("Authorization", "Bot "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("discord channels: status %d", resp.StatusCode)
	}
	var channels []struct {
		ID   string `json:"id"`
		Type int    `json:"type"`
		Name string `json:"name"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&channels); err != nil {
		return nil, err
	}
	var rows []LocalRow
	for _, ch := range channels {
		if ch.Type != 0 {
			continue
		}
		msgURL := fmt.Sprintf("https://discord.com/api/v10/channels/%s/messages?limit=50", ch.ID)
	req2, _ := http.NewRequest(http.MethodGet, msgURL, nil)
	req2.Header.Set("Authorization", "Bot "+token)
		resp2, err := http.DefaultClient.Do(req2)
		if err != nil {
			continue
		}
	var messages []struct {
		Content   string `json:"content"`
		ID        string `json:"id"`
		Timestamp string `json:"timestamp"`
	}
		decErr := json.NewDecoder(resp2.Body).Decode(&messages)
		resp2.Body.Close()
		if decErr != nil {
			continue
		}
		for _, m := range messages {
			row, ok := ParseStagingLine(m.Content, "discord:"+ch.Name+":"+m.ID)
			if !ok {
				continue
			}
			row.TimestampUTC = m.Timestamp
			rows = append(rows, row)
		}
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("no discord commands in recent messages")
	}
	return rows, nil
}
