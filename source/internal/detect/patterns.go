package detect

import "regexp"

type Match struct {
	Platform       string
	CredType       string
	Value          string
	RelatedContext []string
	Offset         int
}

var rules = []struct {
	Platform string
	CredType string
	Re       *regexp.Regexp
	Context  bool
}{
	{
		Platform: "discord",
		CredType: "webhook",
		Re: regexp.MustCompile(
			`https?://(?:discord(?:app)?\.com)/api(?:/v\d+)?/webhooks/\d{17,20}/[A-Za-z0-9_-]{20,}`,
		),
	},
	{
		Platform: "discord",
		CredType: "bot_token",
		Re: regexp.MustCompile(
			`([A-Za-z0-9_-]{23,32}\.[A-Za-z0-9_-]{4,12}\.[A-Za-z0-9_-]{20,50})`,
		),
	},
	{
		Platform: "telegram",
		CredType: "bot_token",
		Re:       regexp.MustCompile(`\d{8,12}:[A-Za-z0-9_-]{25,48}`),
	},
	{
		Platform: "github",
		CredType: "pat",
		Re:       regexp.MustCompile(`(?:Bearer\s+)?github_pat_[A-Za-z0-9_]{22,}`),
		Context:  true,
	},
	{
		Platform: "github",
		CredType: "pat",
		Re:       regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{36}`),
		Context:  true,
	},
}

var (
	tgAPIID   = regexp.MustCompile(`(?i)(?:api_id|app_id)\s*[=:]\s*["']?(\d{5,10})["']?`)
	tgAPIHash = regexp.MustCompile(`(?i)api_hash\s*[=:]\s*["']?([a-fA-F0-9]{32})["']?`)
	tgPhone   = regexp.MustCompile(`\+[1-9]\d{7,14}\b`)
)

func ScanBuffer(data []byte, signals []string) []Match {
	text := string(data)
	var matches []Match
	for _, rule := range rules {
		locs := rule.Re.FindAllStringIndex(text, -1)
		if rule.Platform == "discord" && rule.CredType == "bot_token" {
			for _, loc := range rule.Re.FindAllStringSubmatchIndex(text, -1) {
				if len(loc) < 4 {
					continue
				}
				val := text[loc[2]:loc[3]]
				if !validDiscordBotToken(val) {
					continue
				}
				matches = append(matches, Match{
					Platform: rule.Platform,
					CredType: rule.CredType,
					Value:    val,
					Offset:   loc[2],
				})
			}
			continue
		}
		for _, loc := range locs {
			val := text[loc[0]:loc[1]]
			m := Match{
				Platform: rule.Platform,
				CredType: rule.CredType,
				Value:    val,
				Offset:   loc[0],
			}
			if rule.Context {
				m.RelatedContext = GitHubRelatedContext(data, loc[0])
			}
			if rule.Platform == "telegram" && rule.CredType == "bot_token" {
				if !telegramBotTokenPlausible(val) {
					continue
				}
				if localPrintableRatio(data, loc[0], len(val)+8) < 0.92 {
					continue
				}
			}
			matches = append(matches, m)
		}
	}
	matches = append(matches, scanTelegramContextFields(data)...)
	matches = append(matches, ScanSessionRefs(data)...)
	matches = append(matches, ScanDiscordContext(data)...)
	matches = append(matches, ScanTelegramContext(data)...)
	matches = append(matches, ScanRawContext(data)...)
	return dedupeMatches(matches)
}

func dedupeMatches(in []Match) []Match {
	seen := map[string]struct{}{}
	var out []Match
	for _, m := range in {
		k := m.Platform + "\x00" + m.CredType + "\x00" + m.Value
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, m)
	}
	return out
}

func scanTelegramContextFields(data []byte) []Match {
	var out []Match
	for _, run := range PrintableRuns(data, 8) {
		if tgAPIID.MatchString(run.Text) {
			for _, loc := range tgAPIID.FindAllStringSubmatchIndex(run.Text, -1) {
				if len(loc) < 4 {
					continue
				}
				val := run.Text[loc[2]:loc[3]]
				out = append(out, Match{
					Platform: "telegram",
					CredType: "api_id",
					Value:    val,
					Offset:   run.Offset + loc[2],
				})
			}
		}
		if tgAPIHash.MatchString(run.Text) {
			for _, loc := range tgAPIHash.FindAllStringSubmatchIndex(run.Text, -1) {
				if len(loc) < 4 {
					continue
				}
				val := run.Text[loc[2]:loc[3]]
				out = append(out, Match{
					Platform: "telegram",
					CredType: "api_hash",
					Value:    val,
					Offset:   run.Offset + loc[2],
				})
			}
		}
		if tgPhone.MatchString(run.Text) {
			for _, loc := range tgPhone.FindAllStringIndex(run.Text, -1) {
				val := run.Text[loc[0]:loc[1]]
				abs := run.Offset + loc[0]
				if localPrintableRatio(data, abs, 24) < 0.9 {
					continue
				}
				out = append(out, Match{
					Platform: "telegram",
					CredType: "phone",
					Value:    val,
					Offset:   abs,
				})
			}
		}
	}
	return out
}
