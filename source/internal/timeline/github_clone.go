package timeline

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"cleanroom/lolc2-hunt/internal/output"
)

const (
	githubMaxRepos       = 5
	githubMaxIssuePages  = 20
	githubMaxCommentPage = 10
	githubMaxCommitPages = 5
	githubMaxBranchZip   = 3
	githubMaxTreeFiles   = 500
)

type ghIssueComment struct {
	ID        int64  `json:"id"`
	Body      string `json:"body"`
	CreatedAt string `json:"created_at"`
	User      struct {
		Type string `json:"type"`
	} `json:"user"`
}

func pullGitHubFull(token, preferredRepo string, bundle *BundleWriter) ([]LocalRow, error) {
	repos := []string{}
	seen := map[string]struct{}{}
	add := func(r string) {
		r = strings.TrimSpace(r)
		if r == "" {
			return
		}
		if _, ok := seen[r]; ok {
			return
		}
		seen[r] = struct{}{}
		repos = append(repos, r)
	}
	if preferredRepo != "" {
		add(preferredRepo)
	}
	discovered, err := discoverRepos(token, 30)
	if err != nil && len(repos) == 0 {
		return nil, err
	}
	for _, r := range discovered {
		add(r)
		if len(repos) >= githubMaxRepos {
			break
		}
	}
	if len(repos) == 0 {
		return nil, fmt.Errorf("no visible repos for token")
	}
	var all []LocalRow
	var lastErr error
	for _, repo := range repos {
		rows, err := cloneOneRepo(token, repo, bundle)
		if err != nil {
			lastErr = err
			continue
		}
		all = append(all, rows...)
	}
	if len(all) == 0 {
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, fmt.Errorf("no github timeline from cloned repos")
	}
	return all, nil
}

func cloneOneRepo(token, fullName string, bundle *BundleWriter) ([]LocalRow, error) {
	parts := strings.SplitN(fullName, "/", 2)
	if len(parts) != 2 {
		return nil, fmt.Errorf("invalid repo %q", fullName)
	}
	owner, repo := parts[0], parts[1]
	prefix := "github/" + sanitizeRepoDir(owner) + "__" + sanitizeRepoDir(repo)

	repoMeta, err := githubGET(token, "/repos/"+owner+"/"+repo)
	if err != nil {
		return nil, err
	}
	if bundle != nil {
		_ = bundle.WriteBytes(prefix+"/repo.json", repoMeta)
	}

	branches, err := githubGETPaginated(token, "/repos/"+owner+"/"+repo+"/branches?per_page=100", 5)
	if err == nil && bundle != nil {
		_ = bundle.WriteBytes(prefix+"/branches.json", branches)
	}

	var defaultBranch string
	var branchNames []string
	if len(branches) > 0 {
		var brList []struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(branches, &brList)
		for _, b := range brList {
			if b.Name != "" {
				branchNames = append(branchNames, b.Name)
			}
		}
	}
	var repoObj struct {
		DefaultBranch string `json:"default_branch"`
	}
	_ = json.Unmarshal(repoMeta, &repoObj)
	defaultBranch = repoObj.DefaultBranch
	if defaultBranch == "" && len(branchNames) > 0 {
		defaultBranch = branchNames[0]
	}

	zipBranches := []string{}
	if defaultBranch != "" {
		zipBranches = append(zipBranches, defaultBranch)
	}
	for _, b := range branchNames {
		if b != defaultBranch && len(zipBranches) < githubMaxBranchZip {
			zipBranches = append(zipBranches, b)
		}
	}
	for _, branch := range zipBranches {
		zipData, err := githubGETBytes(token, "/repos/"+owner+"/"+repo+"/zipball/"+branch)
		if err != nil {
			continue
		}
		if bundle != nil {
			_ = bundle.ExtractZipballForRepo(prefix, branch, zipData, githubMaxTreeFiles)
		}
		for page := 1; page <= githubMaxCommitPages; page++ {
			path := fmt.Sprintf("/repos/%s/%s/commits?sha=%s&per_page=100&page=%d", owner, repo, branch, page)
			body, err := githubGET(token, path)
			if err != nil || len(body) < 3 {
				break
			}
			if bundle != nil {
				_ = bundle.WriteBytes(fmt.Sprintf("%s/commits/%s_page_%d.json", prefix, sanitizeRepoDir(branch), page), body)
			}
			var commits []json.RawMessage
			if json.Unmarshal(body, &commits) != nil || len(commits) < 100 {
				break
			}
		}
	}

	issuesBody, err := githubGETPaginated(token,
		"/repos/"+owner+"/"+repo+"/issues?state=all&sort=created&direction=asc&per_page=100",
		githubMaxIssuePages)
	if err != nil {
		return nil, err
	}
	if bundle != nil {
		_ = bundle.WriteBytes(prefix+"/issues.json", issuesBody)
	}

	pullsBody, _ := githubGETPaginated(token, "/repos/"+owner+"/"+repo+"/pulls?state=all&per_page=100", 10)
	if bundle != nil && len(pullsBody) > 0 {
		_ = bundle.WriteBytes(prefix+"/pulls.json", pullsBody)
	}
	releasesBody, _ := githubGET(token, "/repos/"+owner+"/"+repo+"/releases?per_page=100")
	budget := newAttachmentBudget(maxAttachmentsPerPlatform)
	if bundle != nil && len(releasesBody) > 0 {
		_ = bundle.WriteBytes(prefix+"/releases.json", releasesBody)
		downloadGitHubReleaseAssets(token, prefix, releasesBody, bundle, budget)
	}
	prReviewBody, _ := githubGETPaginated(token, "/repos/"+owner+"/"+repo+"/pulls/comments?per_page=100", 5)
	if bundle != nil && len(prReviewBody) > 0 {
		_ = bundle.WriteBytes(prefix+"/pulls_review_comments.json", prReviewBody)
	}

	var issues []struct {
		Number int    `json:"number"`
		Title  string `json:"title"`
	}
	if err := json.Unmarshal(issuesBody, &issues); err != nil {
		return nil, err
	}

	var rows []LocalRow
	for _, iss := range issues {
		if iss.Number == 0 {
			continue
		}
		commentsJSON, err := githubGETPaginated(token,
			fmt.Sprintf("/repos/%s/%s/issues/%d/comments?per_page=100", owner, repo, iss.Number),
			githubMaxCommentPage)
		if err != nil {
			continue
		}
		if bundle != nil {
			rel := fmt.Sprintf("%s/issues/%d/comments.json", prefix, iss.Number)
			_ = bundle.WriteBytes(rel, commentsJSON)
		}
		var comments []ghIssueComment
		if json.Unmarshal(commentsJSON, &comments) != nil {
			continue
		}
		issueRows := timelineFromGitHubCommentsWithBundle(token, prefix, fullName, iss.Number, comments, bundle, budget)
		rows = append(rows, issueRows...)
	}
	return rows, nil
}

func downloadGitHubReleaseAssets(token, prefix string, releasesBody []byte, bundle *BundleWriter, budget *attachmentBudget) {
	var releases []struct {
		Assets []struct {
			ID                 int64  `json:"id"`
			Name               string `json:"name"`
			ContentType        string `json:"content_type"`
			Size               int64  `json:"size"`
			BrowserDownloadURL string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if json.Unmarshal(releasesBody, &releases) != nil {
		return
	}
	headers := map[string]string{
		"Authorization": "Bearer " + token,
		"User-Agent":    "lolc2-hunt/1.0",
	}
	for _, rel := range releases {
		for _, a := range rel.Assets {
			if a.BrowserDownloadURL == "" || (a.Size > 0 && a.Size > maxAttachmentBytes) {
				continue
			}
			fname := sanitizeFilename(a.Name)
			relPath := fmt.Sprintf("%s/releases/%d_%s", prefix, a.ID, fname)
			_, _ = saveAttachmentToBundle(bundle, budget, relPath, fname, a.ContentType, a.BrowserDownloadURL, headers)
		}
	}
}

func timelineFromGitHubComments(repo string, issue int, comments []ghIssueComment) []LocalRow {
	return timelineFromGitHubCommentsWithBundle("", "", repo, issue, comments, nil, nil)
}

func timelineFromGitHubCommentsWithBundle(token, prefix, repo string, issue int, comments []ghIssueComment, bundle *BundleWriter, budget *attachmentBudget) []LocalRow {
	var rows []LocalRow
	usedReply := map[int]bool{}
	ghHeaders := map[string]string{"User-Agent": "lolc2-hunt/1.0"}
	if token != "" {
		ghHeaders["Authorization"] = "Bearer " + token
	}
	collectCommentURLs := func(c ghIssueComment) []output.Attachment {
		urls := extractCommentAttachmentURLs(c.Body)
		if len(urls) == 0 {
			return nil
		}
		var atts []output.Attachment
		for idx, u := range urls {
			fname := filenameFromURL(u, fmt.Sprintf("comment_%d_%d.bin", c.ID, idx))
			relPath := ""
			if prefix != "" {
				relPath = fmt.Sprintf("%s/issues/%d/attachments/%d_%s", prefix, issue, c.ID, fname)
			}
			att, ok := saveAttachmentToBundle(bundle, budget, relPath, fname, "", u, ghHeaders)
			if ok {
				atts = append(atts, att)
			}
		}
		return atts
	}
	for i := 0; i < len(comments); i++ {
		c := comments[i]
		body := strings.TrimSpace(c.Body)
		row, ok := ParseGitHubOperatorComment(body)
		if !ok {
			continue
		}
		evidence := fmt.Sprintf("github:%s#issue-%d/comment-%d", repo, issue, c.ID)
		row.EvidencePath = evidence
		row.TimestampUTC = c.CreatedAt
		row.Direction = "inbound_operator"
		if atts := collectCommentURLs(c); len(atts) > 0 {
			row.Attachments = append(row.Attachments, atts...)
		}
		if reply, replyAtts := collectGitHubImplantReplyAndAttachments(comments, i, usedReply, collectCommentURLs); reply != "" || len(replyAtts) > 0 {
			if reply != "" {
				row.ShellReply = reply
				row.ShellReplySHA256 = HashContent(reply)
			}
			if len(replyAtts) > 0 {
				row.Attachments = append(row.Attachments, replyAtts...)
			}
		}
		rows = append(rows, row)
	}
	for i, c := range comments {
		if usedReply[i] {
			continue
		}
		if _, isOp := ParseGitHubOperatorComment(strings.TrimSpace(c.Body)); isOp {
			continue
		}
		atts := collectCommentURLs(c)
		if len(atts) == 0 {
			continue
		}
		rows = append(rows, LocalRow{
			Platform:      "github",
			ParsedCommand: "[attachment] " + atts[0].Filename,
			Content:       strings.TrimSpace(c.Body),
			EvidencePath:  fmt.Sprintf("github:%s#issue-%d/comment-%d", repo, issue, c.ID),
			TimestampUTC:  c.CreatedAt,
			Direction:     "outbound_implant",
			Attachments:   atts,
		})
	}
	return rows
}

func collectGitHubImplantReplyAndAttachments(
	comments []ghIssueComment,
	operatorIdx int,
	usedReply map[int]bool,
	collectURLs func(ghIssueComment) []output.Attachment,
) (string, []output.Attachment) {
	var parts []string
	var atts []output.Attachment
	for j := operatorIdx + 1; j < len(comments); j++ {
		body := strings.TrimSpace(comments[j].Body)
		if body == "" {
			continue
		}
		if _, ok := ParseGitHubOperatorComment(body); ok {
			break
		}
		cAtts := collectURLs(comments[j])
		if len(cAtts) > 0 {
			atts = append(atts, cAtts...)
			usedReply[j] = true
		}
		if !isGitHubImplantReply(body) {
			continue
		}
		usedReply[j] = true
		parts = append(parts, normalizeImplantReplyBody(body))
	}
	return strings.Join(parts, "\n"), atts
}

func isGitHubImplantReply(body string) bool {
	b := strings.TrimSpace(body)
	if strings.HasPrefix(b, "```") {
		return true
	}
	switch strings.ToLower(b) {
	case "done screenshot", "uploaded. check your repo", "file not found",
		"failed to execute process", "screenshot failed", "screenshot upload failed",
		"new one", "back online", "failed to open file":
		return true
	}
	return false
}

func normalizeImplantReplyBody(body string) string {
	return NormalizeImplantReply(body)
}

func sanitizeRepoDir(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "/", "_")
	s = strings.ReplaceAll(s, "\\", "_")
	return s
}

func githubGET(token, path string) ([]byte, error) {
	return githubGETBytes(token, path)
}

func githubGETBytes(token, path string) ([]byte, error) {
	url := githubAPIBase + path
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	setGitHubHeaders(req, token)
	resp, err := pullHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("github %s: status %d: %s", path, resp.StatusCode, truncate(string(body), 200))
	}
	return body, nil
}

func githubGETPaginated(token, path string, maxPages int) ([]byte, error) {
	if maxPages <= 0 {
		maxPages = 1
	}
	var merged []json.RawMessage
	for page := 1; page <= maxPages; page++ {
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		pagePath := path + sep + "page=" + strconv.Itoa(page)
		body, err := githubGET(token, pagePath)
		if err != nil {
			if page == 1 {
				return nil, err
			}
			break
		}
		var chunk []json.RawMessage
		if err := json.Unmarshal(body, &chunk); err != nil {
			if page == 1 {
				return body, nil
			}
			break
		}
		if len(chunk) == 0 {
			break
		}
		merged = append(merged, chunk...)
		if len(chunk) < 100 {
			break
		}
	}
	if len(merged) == 0 {
		return []byte("[]"), nil
	}
	out, err := json.Marshal(merged)
	if err != nil {
		return nil, err
	}
	return out, nil
}