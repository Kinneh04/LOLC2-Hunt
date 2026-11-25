package timeline

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"cleanroom/lolc2-hunt/internal/discordapi"
	"cleanroom/lolc2-hunt/internal/githubapi"
	"cleanroom/lolc2-hunt/internal/hunt"
	"cleanroom/lolc2-hunt/internal/output"
	"cleanroom/lolc2-hunt/internal/telegramapi"
	"cleanroom/lolc2-hunt/internal/telegramsession"
)

var (
	discordAPIBase        = "https://discord.com/api/v10"
	githubAPIBase         = "https://api.github.com"
	telegramAPIBase       = "https://api.telegram.org"
	discordBotAuthorized  = discordapi.BotTokenAuthorized
	githubPATAuthorized   = githubapi.PATAuthorized
	telegramBotAuthorized = telegramapi.BotTokenAuthorized
)

type Result struct {
	Timeline    []output.CommandTimeline
	Errors      []string
	BundlePath  string
	BundleFiles []output.ArtifactFile
	Provider    string
}

// PullFromRecovered uses in-memory recovered secrets to pull C2 command history.
// Raw secret values are never written to disk or stdout.
func PullFromRecovered(runID string, secrets []hunt.RecoveredSecret) (res Result, retErr error) {
	if len(secrets) == 0 {
		return res, nil
	}
	bundle := NewBundleWriter(runID)
	defer func() {
		p, err := bundle.Close()
		if p != "" && res.BundlePath == "" {
			res.BundlePath = p
		}
		if files := bundle.Files(); len(files) > 0 {
			res.BundleFiles = files
		}
		if err != nil {
			res.Errors = append(res.Errors, "bundle: "+err.Error())
		}
	}()

	type discordTry struct {
		secret hunt.RecoveredSecret
		pri    int
	}
	var discordCandidates []discordTry
	for _, s := range secrets {
		if s.Platform != "discord" || s.CredType != "bot_token" {
			continue
		}
		pri := 0
		switch s.Source {
		case "winsta_dll_image_scan":
			pri = -20
		}
		if pri >= 0 && strings.EqualFold(s.ProcessName, "Discord.exe") && s.Source != "winsta_dll_image_scan" {
			pri = 100
		}
		discordCandidates = append(discordCandidates, discordTry{secret: s, pri: pri})
	}
	sort.SliceStable(discordCandidates, func(i, j int) bool {
		return discordCandidates[i].pri < discordCandidates[j].pri
	})
	seenDiscord := map[string]struct{}{}
	seenEvidence := map[string]struct{}{}
	discordPullOK := false
	for _, cand := range discordCandidates {
		s := cand.secret
		if _, ok := seenDiscord[s.Value]; ok {
			continue
		}
		seenDiscord[s.Value] = struct{}{}
		if !discordBotAuthorized(s.Value) {
			continue
		}
		rows, err := pullDiscordWithBundle(s.Value, guildFromContext(s.RelatedContext), bundle)
		if err != nil {
			errMsg := err.Error()
			res.Errors = append(res.Errors, "discord: "+errMsg)
			continue
		}
		if len(rows) > 0 {
			res.Provider = "discord"
			discordPullOK = true
		}
		for _, row := range rows {
			dedupeKey := row.EvidencePath
			if dedupeKey == "" {
				dedupeKey = row.TimestampUTC + "|" + row.Content
			}
			if _, ok := seenEvidence[dedupeKey]; ok {
				continue
			}
			seenEvidence[dedupeKey] = struct{}{}
			res.Timeline = append(res.Timeline, output.CommandTimeline{
				SchemaVersion:    output.SchemaVersion,
				RecordType:       "command_timeline",
				RunID:            runID,
				Platform:         "discord",
				Source:           "discord_api",
				Content:          row.Content,
				ContentSHA256:    HashContent(row.Content),
				ParsedCommand:    row.ParsedCommand,
				EvidencePath:     row.EvidencePath,
				TimestampUTC:     row.TimestampUTC,
				Direction:        row.Direction,
				ShellReply:       row.ShellReply,
				ShellReplySHA256: row.ShellReplySHA256,
				Attachments:      row.Attachments,
			})
		}
	}
	if !discordPullOK && len(discordCandidates) > 0 {
		res.Errors = append(res.Errors, "discord: bot token failed @me precheck")
	}

	seenGitHub := map[string]struct{}{}

	for _, s := range secrets {
		switch {
		case s.Platform == "github" && s.CredType == "pat":
			token := strings.TrimPrefix(strings.TrimSpace(s.Value), "Bearer ")
			token = strings.TrimSpace(token)
			if _, ok := seenGitHub[token]; ok {
				continue
			}
			seenGitHub[token] = struct{}{}
			if !githubPATAuthorized(token) {
				res.Errors = append(res.Errors, "github: pat failed /user precheck")
				continue
			}
			rows, err := pullGitHubFull(token, repoFromContext(s.RelatedContext), bundle)
			if err != nil {
				res.Errors = append(res.Errors, "github: "+err.Error())
				continue
			}
			res.Provider = "github"
			for _, row := range rows {
				dedupeKey := row.EvidencePath
				if dedupeKey != "" {
					if _, ok := seenEvidence[dedupeKey]; ok {
						continue
					}
					seenEvidence[dedupeKey] = struct{}{}
				}
				res.Timeline = append(res.Timeline, output.CommandTimeline{
					SchemaVersion:    output.SchemaVersion,
					RecordType:       "command_timeline",
					RunID:            runID,
					Platform:         "github",
					Source:           "github_api",
					Content:          row.Content,
					ContentSHA256:    HashContent(row.Content),
					ParsedCommand:    row.ParsedCommand,
					EvidencePath:     row.EvidencePath,
					TimestampUTC:     row.TimestampUTC,
					Direction:        row.Direction,
					ShellReply:       row.ShellReply,
					ShellReplySHA256: row.ShellReplySHA256,
					Attachments:      row.Attachments,
				})
			}
		}
	}

	seenTelegramBot := map[string]struct{}{}
	for _, s := range secrets {
		if s.Platform != "telegram" || s.CredType != "bot_token" {
			continue
		}
		token := strings.TrimSpace(s.Value)
		if token == "" {
			continue
		}
		if _, ok := seenTelegramBot[token]; ok {
			continue
		}
		seenTelegramBot[token] = struct{}{}
		if !telegramBotAuthorized(token) {
			res.Errors = append(res.Errors, "telegram: bot token failed getMe precheck")
			continue
		}
		rows, err := pullTelegramWithBundle(token, bundle)
		if err != nil {
			res.Errors = append(res.Errors, "telegram: "+err.Error())
			continue
		}
		if len(rows) > 0 {
			res.Provider = "telegram"
		}
		for _, row := range rows {
			dedupeKey := row.EvidencePath
			if dedupeKey == "" {
				dedupeKey = row.TimestampUTC + "|" + row.Content
			}
			if _, ok := seenEvidence[dedupeKey]; ok {
				continue
			}
			seenEvidence[dedupeKey] = struct{}{}
			res.Timeline = append(res.Timeline, output.CommandTimeline{
				SchemaVersion:    output.SchemaVersion,
				RecordType:       "command_timeline",
				RunID:            runID,
				Platform:         "telegram",
				Source:           "telegram_api",
				Content:          row.Content,
				ContentSHA256:    HashContent(row.Content),
				ParsedCommand:    row.ParsedCommand,
				EvidencePath:     row.EvidencePath,
				TimestampUTC:     row.TimestampUTC,
				Direction:        row.Direction,
				ShellReply:       row.ShellReply,
				ShellReplySHA256: row.ShellReplySHA256,
				Attachments:      row.Attachments,
			})
		}
	}

	tgRows, tgErrs := telegramsession.PullFromRecoveredSessions(runID, secrets, bundle)
	if len(tgRows) > 0 {
		res.Provider = "telegram"
	}
	res.Errors = append(res.Errors, tgErrs...)
	for _, row := range tgRows {
		dedupeKey := row.EvidencePath
		if dedupeKey == "" {
			dedupeKey = row.TimestampUTC + "|" + row.Content
		}
		if _, ok := seenEvidence[dedupeKey]; ok {
			continue
		}
		seenEvidence[dedupeKey] = struct{}{}
		res.Timeline = append(res.Timeline, output.CommandTimeline{
			SchemaVersion:    output.SchemaVersion,
			RecordType:       "command_timeline",
			RunID:            runID,
			Platform:         "telegram",
			Source:           "telegram_session",
			Content:          row.Content,
			ContentSHA256:    HashContent(row.Content),
			ParsedCommand:    row.ParsedCommand,
			EvidencePath:     row.EvidencePath,
			TimestampUTC:     row.TimestampUTC,
			Direction:        row.Direction,
			ShellReply:       row.ShellReply,
			ShellReplySHA256: row.ShellReplySHA256,
			Attachments:      row.Attachments,
		})
	}

	sortTimelineNewestFirst(res.Timeline)
	return res, nil
}

func sortTimelineNewestFirst(rows []output.CommandTimeline) {
	if len(rows) <= 1 {
		return
	}
	type item struct {
		row   output.CommandTimeline
		ts    time.Time
		valid bool
	}
	items := make([]item, len(rows))
	for i, r := range rows {
		items[i] = item{row: r}
		if r.TimestampUTC == "" {
			continue
		}
		if t, err := time.Parse(time.RFC3339Nano, r.TimestampUTC); err == nil {
			items[i].ts = t
			items[i].valid = true
		}
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].valid && items[j].valid {
			if !items[i].ts.Equal(items[j].ts) {
				return items[i].ts.After(items[j].ts)
			}
		} else if items[i].valid != items[j].valid {
			return items[i].valid
		}
		if items[i].row.TimestampUTC != items[j].row.TimestampUTC {
			return items[i].row.TimestampUTC > items[j].row.TimestampUTC
		}
		return items[i].row.EvidencePath > items[j].row.EvidencePath
	})
	for i, it := range items {
		rows[i] = it.row
	}
}

func guildFromContext(ctx []string) string {
	for _, c := range ctx {
		if isSnowflake(c) {
			return c
		}
	}
	return ""
}

func repoFromContext(ctx []string) string {
	for _, c := range ctx {
		if strings.Count(c, "/") == 1 && !strings.Contains(c, " ") {
			return c
		}
	}
	return ""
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

func pullDiscord(token, preferredGuild string) ([]LocalRow, error) {
	return pullDiscordWithBundle(token, preferredGuild, nil)
}

func pullDiscordWithBundle(token, preferredGuild string, bundle *BundleWriter) ([]LocalRow, error) {
	guilds := []string{}
	if preferredGuild != "" {
		guilds = append(guilds, preferredGuild)
	}
	discovered, err := discordGuilds(token)
	if err != nil && preferredGuild == "" {
		return nil, err
	}
	for _, g := range discovered {
		dup := false
		for _, existing := range guilds {
			if existing == g {
				dup = true
				break
			}
		}
		if !dup {
			guilds = append(guilds, g)
		}
	}
	if len(guilds) == 0 {
		return nil, fmt.Errorf("no guilds for bot token")
	}
	budget := newAttachmentBudget(maxAttachmentsPerPlatform)
	var all []LocalRow
	var lastErr error
	for _, guild := range guilds {
		rows, err := fetchDiscordMessagesWithBundle(token, guild, bundle, budget)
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
		return nil, fmt.Errorf("no discord commands in recent messages")
	}
	return all, nil
}

func discordGuilds(token string) ([]string, error) {
	req, _ := http.NewRequest(http.MethodGet, discordAPIBase+"/users/@me/guilds", nil)
	setDiscordBotHeaders(req, token)
	resp, err := pullHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("guilds status %d: %s", resp.StatusCode, truncate(string(body), 200))
	}
	var guilds []struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&guilds); err != nil {
		return nil, err
	}
	var out []string
	for _, g := range guilds {
		if g.ID != "" {
			out = append(out, g.ID)
		}
	}
	return out, nil
}

type discordChan struct {
	ID   string `json:"id"`
	Type int    `json:"type"`
	Name string `json:"name"`
}

func fetchDiscordActiveThreads(token, guildID string) []discordChan {
	url := fmt.Sprintf("%s/guilds/%s/threads/active", discordAPIBase, guildID)
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	setDiscordBotHeaders(req, token)
	resp, err := pullHTTPClient.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil
	}
	var payload struct {
		Threads []discordChan `json:"threads"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil
	}
	return payload.Threads
}

func fetchDiscordMessages(token, guildID string) ([]LocalRow, error) {
	return fetchDiscordMessagesWithBundle(token, guildID, nil, nil)
}

func fetchDiscordMessagesWithBundle(token, guildID string, bundle *BundleWriter, budget *attachmentBudget) ([]LocalRow, error) {
	url := fmt.Sprintf("%s/guilds/%s/channels", discordAPIBase, guildID)
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	setDiscordBotHeaders(req, token)
	resp, err := pullHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("discord channels: status %d", resp.StatusCode)
	}
	var rawChannels []discordChan
	if err := json.NewDecoder(resp.Body).Decode(&rawChannels); err != nil {
		return nil, err
	}

	seenChan := map[string]struct{}{}
	var targets []discordChan
	for _, ch := range rawChannels {
		if ch.Type != 0 && ch.Type != 5 {
			continue
		}
		if _, ok := seenChan[ch.ID]; ok {
			continue
		}
		seenChan[ch.ID] = struct{}{}
		targets = append(targets, ch)
	}
	for _, th := range fetchDiscordActiveThreads(token, guildID) {
		if th.ID == "" {
			continue
		}
		if _, ok := seenChan[th.ID]; ok {
			continue
		}
		seenChan[th.ID] = struct{}{}
		targets = append(targets, th)
	}
	if len(targets) == 0 {
		return nil, nil
	}

	perChan := make([][]LocalRow, len(targets))
	const maxWorkers = 8
	sem := make(chan struct{}, maxWorkers)
	var wg sync.WaitGroup
	for idx, ch := range targets {
		wg.Add(1)
		go func(i int, c discordChan) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			perChan[i] = fetchSingleDiscordChannel(token, guildID, c, bundle, budget)
		}(idx, ch)
	}
	wg.Wait()

	var rows []LocalRow
	for _, sub := range perChan {
		rows = append(rows, sub...)
	}
	return rows, nil
}

type discordAttachment struct {
	ID          string `json:"id"`
	Filename    string `json:"filename"`
	Size        int64  `json:"size"`
	URL         string `json:"url"`
	ContentType string `json:"content_type"`
}

type discordEmbedMedia struct {
	URL string `json:"url"`
}

type discordEmbed struct {
	Image     *discordEmbedMedia `json:"image,omitempty"`
	Thumbnail *discordEmbedMedia `json:"thumbnail,omitempty"`
}

type discordMsg struct {
	Content   string `json:"content"`
	ID        string `json:"id"`
	Timestamp string `json:"timestamp"`
	Author    struct {
		Bot bool `json:"bot"`
	} `json:"author"`
	Attachments []discordAttachment `json:"attachments,omitempty"`
	Embeds      []discordEmbed      `json:"embeds,omitempty"`
}

func fetchDiscordMessagePage(token, chanID, before string) ([]discordMsg, bool) {
	msgURL := fmt.Sprintf("%s/channels/%s/messages?limit=100", discordAPIBase, chanID)
	if before != "" {
		msgURL += "&before=" + before
	}
	req, _ := http.NewRequest(http.MethodGet, msgURL, nil)
	setDiscordBotHeaders(req, token)
	resp, err := pullHTTPClient.Do(req)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, false
	}
	var messages []discordMsg
	if err := json.NewDecoder(resp.Body).Decode(&messages); err != nil {
		return nil, false
	}
	return messages, true
}

func collectDiscordMsgAttachments(guildID string, ch discordChan, m discordMsg, bundle *BundleWriter, budget *attachmentBudget) []output.Attachment {
	var atts []output.Attachment
	chanSlug := sanitizeFilename(ch.Name)
	if chanSlug == "file.bin" && ch.ID != "" {
		chanSlug = ch.ID
	}
	prefix := fmt.Sprintf("discord/%s/%s", sanitizeFilename(guildID), chanSlug)
	headers := map[string]string{"User-Agent": "DiscordBot (https://discord.com, 1.0)"}

	for _, a := range m.Attachments {
		if a.URL == "" || (a.Size > 0 && a.Size > maxAttachmentBytes) {
			continue
		}
		fname := sanitizeFilename(a.Filename)
		if fname == "file.bin" {
			fname = filenameFromURL(a.URL, m.ID+".bin")
		}
		relPath := fmt.Sprintf("%s/%s_%s", prefix, m.ID, fname)
		att, ok := saveAttachmentToBundle(bundle, budget, relPath, fname, a.ContentType, a.URL, headers)
		if ok {
			if att.SizeBytes == 0 && a.Size > 0 {
				att.SizeBytes = a.Size
			}
			atts = append(atts, att)
		}
	}
	for ei, emb := range m.Embeds {
		for _, media := range []*discordEmbedMedia{emb.Image, emb.Thumbnail} {
			if media == nil || strings.TrimSpace(media.URL) == "" {
				continue
			}
			fname := filenameFromURL(media.URL, fmt.Sprintf("embed_%d.png", ei))
			relPath := fmt.Sprintf("%s/%s_embed%d_%s", prefix, m.ID, ei, fname)
			if att, ok := saveAttachmentToBundle(bundle, budget, relPath, fname, "", media.URL, headers); ok {
				atts = append(atts, att)
			}
		}
	}
	return atts
}

func parseDiscordMessageBatch(ch discordChan, messages []discordMsg) []LocalRow {
	return parseDiscordMessageBatchWithBundle("", ch, messages, nil, nil)
}

func parseDiscordMessageBatchWithBundle(guildID string, ch discordChan, messages []discordMsg, bundle *BundleWriter, budget *attachmentBudget) []LocalRow {
	isAgentChan := DiscordAgentChannel(ch.Name) || ch.Type == 11 || ch.Type == 12
	var rows []LocalRow
	pairedBotIdx := map[int]bool{}
	for idx, m := range messages {
		if m.Author.Bot {
			continue
		}
		evidence := "discord:" + ch.Name + ":" + m.ID
		row, ok := ParseStagingLine(m.Content, evidence)
		if ok {
			row.Platform = "discord"
		} else if isAgentChan {
			row, ok = ParseDiscordAgentCommand(m.Content, evidence)
		}
		opAtts := collectDiscordMsgAttachments(guildID, ch, m, bundle, budget)
		if !ok && len(opAtts) == 0 {
			continue
		}
		if !ok {
			row = LocalRow{
				Platform:      "discord",
				ParsedCommand: "[attachment] " + opAtts[0].Filename,
				Content:       strings.TrimSpace(m.Content),
				EvidencePath:  evidence,
			}
		}
		row.TimestampUTC = m.Timestamp
		row.Direction = "inbound_operator"
		if len(opAtts) > 0 {
			row.Attachments = append(row.Attachments, opAtts...)
		}
		reply, botAtts := discordShellReplyAndAttachmentsAfter(guildID, ch, messages, idx, pairedBotIdx, bundle, budget)
		if reply != "" {
			row.ShellReply = reply
			row.ShellReplySHA256 = HashContent(reply)
		}
		if len(botAtts) > 0 {
			row.Attachments = append(row.Attachments, botAtts...)
		}
		rows = append(rows, row)
	}
	// Standalone bot attachments (e.g., exfiltrated files/screenshots without a parsed operator command).
	for idx, m := range messages {
		if !m.Author.Bot || pairedBotIdx[idx] {
			continue
		}
		if len(m.Attachments) == 0 && len(m.Embeds) == 0 {
			continue
		}
		botAtts := collectDiscordMsgAttachments(guildID, ch, m, bundle, budget)
		if len(botAtts) == 0 {
			continue
		}
		rows = append(rows, LocalRow{
			Platform:      "discord",
			ParsedCommand: "[attachment] " + botAtts[0].Filename,
			Content:       strings.TrimSpace(m.Content),
			EvidencePath:  "discord:" + ch.Name + ":" + m.ID,
			TimestampUTC:  m.Timestamp,
			Direction:     "outbound_implant",
			Attachments:   botAtts,
		})
	}
	return rows
}

// discordShellReplyAndAttachmentsAfter collects implant bot output and attachments posted after operatorIdx (Discord returns newest-first).
func discordShellReplyAndAttachmentsAfter(
	guildID string,
	ch discordChan,
	messages []discordMsg,
	operatorIdx int,
	pairedBotIdx map[int]bool,
	bundle *BundleWriter,
	budget *attachmentBudget,
) (string, []output.Attachment) {
	if operatorIdx <= 0 {
		return "", nil
	}
	var chunks []string
	var atts []output.Attachment
	for j := operatorIdx - 1; j >= 0; j-- {
		if !messages[j].Author.Bot {
			break
		}
		pairedBotIdx[j] = true
		if part := NormalizeImplantReply(messages[j].Content); part != "" {
			chunks = append(chunks, part)
		}
		if len(messages[j].Attachments) > 0 || len(messages[j].Embeds) > 0 {
			atts = append(atts, collectDiscordMsgAttachments(guildID, ch, messages[j], bundle, budget)...)
		}
	}
	for i, j := 0, len(chunks)-1; i < j; i, j = i+1, j-1 {
		chunks[i], chunks[j] = chunks[j], chunks[i]
	}
	return strings.Join(chunks, "\n"), atts
}

func fetchSingleDiscordChannel(token, guildID string, ch discordChan, bundle *BundleWriter, budget *attachmentBudget) []LocalRow {
	messages, ok := fetchDiscordMessagePage(token, ch.ID, "")
	if !ok || len(messages) == 0 {
		return nil
	}
	// Fallback one page if first 100 messages were flooded by bot output.
	if len(messages) == 100 {
		oldestID := messages[len(messages)-1].ID
		if oldestID != "" {
			if prevMsgs, ok2 := fetchDiscordMessagePage(token, ch.ID, oldestID); ok2 && len(prevMsgs) > 0 {
				messages = append(messages, prevMsgs...)
			}
		}
	}
	rows := parseDiscordMessageBatchWithBundle(guildID, ch, messages, bundle, budget)
	if bundle != nil && len(rows) > 0 {
		chanSlug := sanitizeFilename(ch.Name)
		if chanSlug == "file.bin" && ch.ID != "" {
			chanSlug = ch.ID
		}
		_ = bundle.WriteJSON(fmt.Sprintf("discord/%s/%s/messages.json", sanitizeFilename(guildID), chanSlug), messages)
	}
	return rows
}

func setGitHubHeaders(req *http.Request, token string) {
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "lolc2-hunt/1.0")
}

func pullGitHub(token, preferredRepo string) ([]LocalRow, error) {
	repos := []string{}
	seenRepo := map[string]struct{}{}
	addRepo := func(r string) {
		r = strings.TrimSpace(r)
		if r == "" {
			return
		}
		if _, ok := seenRepo[r]; ok {
			return
		}
		seenRepo[r] = struct{}{}
		repos = append(repos, r)
	}
	if preferredRepo != "" {
		addRepo(preferredRepo)
	}
	discovered, err := discoverRepos(token, 5)
	if err != nil && len(repos) == 0 {
		return nil, err
	}
	for _, r := range discovered {
		addRepo(r)
		if len(repos) >= 5 {
			break
		}
	}
	if len(repos) == 0 {
		return nil, fmt.Errorf("no visible repos for token")
	}

	var all []LocalRow
	var lastErr error
	for _, repo := range repos {
		issues, err := discoverGitHubIssues(token, repo, 5)
		if err != nil {
			lastErr = err
			continue
		}
		for _, issue := range issues {
			rows, err := fetchGitHubComments(token, repo, issue)
			if err != nil {
				lastErr = err
				continue
			}
			all = append(all, rows...)
		}
	}
	if len(all) == 0 {
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, fmt.Errorf("no github command comments found")
	}
	return all, nil
}

func discoverRepos(token string, max int) ([]string, error) {
	if max <= 0 {
		max = 5
	}
	req, _ := http.NewRequest(http.MethodGet, githubAPIBase+"/user/repos?sort=updated&per_page="+fmt.Sprint(max), nil)
	setGitHubHeaders(req, token)
	resp, err := pullHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("github repos: %s", truncate(string(body), 200))
	}
	var repos []struct {
		FullName string `json:"full_name"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&repos); err != nil {
		return nil, err
	}
	if len(repos) == 0 {
		return nil, fmt.Errorf("no visible repos for token")
	}
	out := make([]string, 0, len(repos))
	for _, r := range repos {
		if r.FullName != "" {
			out = append(out, r.FullName)
		}
	}
	return out, nil
}

func discoverGitHubIssues(token, repo string, max int) ([]int, error) {
	if max <= 0 {
		max = 5
	}
	req, _ := http.NewRequest(http.MethodGet, githubAPIBase+"/repos/"+repo+"/issues?state=all&sort=updated&direction=desc&per_page=30", nil)
	setGitHubHeaders(req, token)
	resp, err := pullHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("github issues: %s", truncate(string(body), 200))
	}
	var issues []struct {
		Number int    `json:"number"`
		Title  string `json:"title"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&issues); err != nil {
		return nil, err
	}
	if len(issues) == 0 {
		return nil, fmt.Errorf("no issues in repo %s", repo)
	}
	sort.Slice(issues, func(i, j int) bool {
		return issues[i].Number > issues[j].Number
	})
	if len(issues) > max {
		issues = issues[:max]
	}
	out := make([]int, 0, len(issues))
	for _, iss := range issues {
		out = append(out, iss.Number)
	}
	return out, nil
}

func fetchGitHubComments(token, repo string, issue int) ([]LocalRow, error) {
	url := fmt.Sprintf("%s/repos/%s/issues/%d/comments?per_page=100", githubAPIBase, repo, issue)
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	setGitHubHeaders(req, token)
	resp, err := pullHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("github comments: %s", truncate(string(body), 200))
	}
	var comments []struct {
		ID        int64  `json:"id"`
		Body      string `json:"body"`
		CreatedAt string `json:"created_at"`
	}
	if err := json.Unmarshal(body, &comments); err != nil {
		return nil, err
	}
	var rows []LocalRow
	for _, c := range comments {
		body := strings.TrimSpace(c.Body)
		if body == "" {
			continue
		}
		evidence := fmt.Sprintf("github:%s#issue-%d/comment-%d", repo, issue, c.ID)
		if row, ok := ParseStagingLine(body, evidence); ok {
			row.Platform = "github"
			row.TimestampUTC = c.CreatedAt
			rows = append(rows, row)
			continue
		}
		norm := strings.TrimSpace(body)
		if strings.HasPrefix(strings.ToLower(norm), "cmd ") {
			rows = append(rows, LocalRow{
				Platform:      "github",
				ParsedCommand: norm,
				Content:       body,
				EvidencePath:  evidence,
				TimestampUTC:  c.CreatedAt,
			})
		}
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("no command comments in %s#%d", repo, issue)
	}
	return rows, nil
}

type telegramDocument struct {
	FileID   string `json:"file_id"`
	FileName string `json:"file_name"`
	MimeType string `json:"mime_type"`
	FileSize int64  `json:"file_size"`
}

type telegramPhotoSize struct {
	FileID   string `json:"file_id"`
	FileSize int64  `json:"file_size"`
	Width    int    `json:"width"`
	Height   int    `json:"height"`
}

type telegramUpdatesPayload struct {
	OK     bool `json:"ok"`
	Result []struct {
		UpdateID int `json:"update_id"`
		Message  *struct {
			MessageID int    `json:"message_id"`
			Date      int64  `json:"date"`
			Text      string `json:"text"`
			Caption   string `json:"caption"`
			Chat      struct {
				ID int64 `json:"id"`
			} `json:"chat"`
			Document *telegramDocument   `json:"document,omitempty"`
			Photo    []telegramPhotoSize `json:"photo,omitempty"`
		} `json:"message"`
	} `json:"result"`
}

func fetchTelegramBotFile(token, fileID, fallbackName, mimeType string, chatID int64, msgID int, bundle *BundleWriter, budget *attachmentBudget) (output.Attachment, bool) {
	if fileID == "" {
		return output.Attachment{}, false
	}
	getFileURL := fmt.Sprintf("%s/bot%s/getFile?file_id=%s", telegramAPIBase, token, fileID)
	resp, err := pullHTTPClient.Get(getFileURL)
	if err != nil {
		return output.Attachment{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return output.Attachment{}, false
	}
	var payload struct {
		OK     bool `json:"ok"`
		Result struct {
			FilePath string `json:"file_path"`
			FileSize int64  `json:"file_size"`
		} `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil || !payload.OK || payload.Result.FilePath == "" {
		return output.Attachment{}, false
	}
	if payload.Result.FileSize > maxAttachmentBytes {
		return output.Attachment{}, false
	}
	fname := sanitizeFilename(fallbackName)
	if fallbackName == "" {
		fname = filenameFromURL(payload.Result.FilePath, fmt.Sprintf("msg_%d.bin", msgID))
	}
	dlURL := fmt.Sprintf("%s/file/bot%s/%s", telegramAPIBase, token, strings.TrimPrefix(payload.Result.FilePath, "/"))
	relPath := fmt.Sprintf("telegram/bot/attachments/chat_%d_msg_%d_%s", chatID, msgID, fname)
	att, ok := saveAttachmentToBundle(bundle, budget, relPath, fname, mimeType, dlURL, nil)
	if ok {
		// Never expose raw bot token in SourceURL on stdout.
		att.SourceURL = ""
	}
	return att, ok
}

func fetchTelegramUpdates(token, query string) (telegramUpdatesPayload, error) {
	url := telegramAPIBase + "/bot" + token + "/getUpdates?" + query
	resp, err := pullHTTPClient.Get(url)
	if err != nil {
		return telegramUpdatesPayload{}, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return telegramUpdatesPayload{}, fmt.Errorf("telegram getUpdates: %s", truncate(string(body), 200))
	}
	var payload telegramUpdatesPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		return telegramUpdatesPayload{}, err
	}
	if !payload.OK {
		return telegramUpdatesPayload{}, fmt.Errorf("telegram getUpdates not ok")
	}
	return payload, nil
}

func pullTelegram(token string) ([]LocalRow, error) {
	return pullTelegramWithBundle(token, nil)
}

func pullTelegramWithBundle(token string, bundle *BundleWriter) ([]LocalRow, error) {
	payload, err := fetchTelegramUpdates(token, "offset=-100&limit=100")
	if err != nil {
		return nil, err
	}
	if len(payload.Result) == 0 {
		payload, err = fetchTelegramUpdates(token, "limit=100")
		if err != nil {
			return nil, err
		}
	}
	budget := newAttachmentBudget(maxAttachmentsPerPlatform)
	var rows []LocalRow
	for _, u := range payload.Result {
		if u.Message == nil {
			continue
		}
		msgText := strings.TrimSpace(u.Message.Text)
		if msgText == "" {
			msgText = strings.TrimSpace(u.Message.Caption)
		}
		var atts []output.Attachment
		if u.Message.Document != nil && u.Message.Document.FileID != "" && u.Message.Document.FileSize <= maxAttachmentBytes {
			if att, ok := fetchTelegramBotFile(token, u.Message.Document.FileID, u.Message.Document.FileName, u.Message.Document.MimeType, u.Message.Chat.ID, u.Message.MessageID, bundle, budget); ok {
				atts = append(atts, att)
			}
		}
		if len(u.Message.Photo) > 0 {
			best := u.Message.Photo[len(u.Message.Photo)-1]
			if best.FileID != "" && best.FileSize <= maxAttachmentBytes {
				if att, ok := fetchTelegramBotFile(token, best.FileID, "", "image/jpeg", u.Message.Chat.ID, u.Message.MessageID, bundle, budget); ok {
					atts = append(atts, att)
				}
			}
		}
		if msgText == "" && len(atts) == 0 {
			continue
		}
		ts := ""
		if u.Message.Date > 0 {
			ts = time.Unix(u.Message.Date, 0).UTC().Format(time.RFC3339)
		}
		evidence := fmt.Sprintf("telegram:chat-%d:msg-%d", u.Message.Chat.ID, u.Message.MessageID)
		if msgText != "" {
			if row, ok := ParseStagingLine(msgText, evidence); ok {
				row.Platform = "telegram"
				row.TimestampUTC = ts
				row.Attachments = atts
				rows = append(rows, row)
				continue
			}
			text := NormalizeTelegramCommand(msgText)
			if strings.HasPrefix(text, "/") || strings.HasPrefix(text, ".") ||
				strings.HasPrefix(strings.ToLower(text), "cmd ") ||
				strings.HasPrefix(strings.ToLower(text), "!cmd") || strings.HasPrefix(strings.ToLower(text), "!shell") {
				rows = append(rows, LocalRow{
					Platform:      "telegram",
					ParsedCommand: text,
					Content:       msgText,
					EvidencePath:  evidence,
					TimestampUTC:  ts,
					Attachments:   atts,
				})
				continue
			}
		}
		if len(atts) > 0 {
			rows = append(rows, LocalRow{
				Platform:      "telegram",
				ParsedCommand: "[attachment] " + atts[0].Filename,
				Content:       msgText,
				EvidencePath:  evidence,
				TimestampUTC:  ts,
				Attachments:   atts,
			})
		}
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("no telegram commands in recent updates")
	}
	return rows, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
