package detect

import (
	"regexp"
	"strings"
)

// EmbeddedRulesYAR is populated at link time from rules/LOLC2_Rules.yar via go:generate or release pipeline.
// Runtime scanning uses the equivalent Go regex rules below until libyara integration is wired.
var EmbeddedRulesYAR []byte

type Match struct {
	RuleName string
	Platform string
	CredType string
	Raw      string
	Offset   int
}

type Rule struct {
	Name     string
	Platform string
	CredType string
	Pattern  *regexp.Regexp
}

func Rules() []Rule {
	return []Rule{
		{
			Name:     "LOLC2_Telegram_BotToken",
			Platform: "telegram",
			CredType: "bot_token",
			// id:secret — secret length varies (often ~35); allow 25–48 for packed/obfuscated borders
			Pattern: regexp.MustCompile(`[0-9]{6,12}:[A-Za-z0-9_-]{25,48}`),
		},
		{
			Name:     "LOLC2_Telegram_API_ID",
			Platform: "telegram",
			CredType: "api_id",
			Pattern:  regexp.MustCompile(`(?i)(api_id|app_id|appid)\s*[=:]\s*"?[0-9]{5,10}"?`),
		},
		{
			Name:     "LOLC2_Telegram_API_ID_JSON",
			Platform: "telegram",
			CredType: "api_id",
			Pattern:  regexp.MustCompile(`(?i)"(api_id|app_id|appid)"\s*:\s*[0-9]{5,10}`),
		},
		{
			Name:     "LOLC2_Telegram_API_Hash",
			Platform: "telegram",
			CredType: "api_hash",
			Pattern:  regexp.MustCompile(`(?i)(api_hash|apihash)\s*[=:]\s*"?[0-9a-fA-F]{32}"?`),
		},
		{
			Name:     "LOLC2_Telegram_API_Hash_JSON",
			Platform: "telegram",
			CredType: "api_hash",
			Pattern:  regexp.MustCompile(`(?i)"(api_hash|apihash)"\s*:\s*"[0-9a-fA-F]{32}"`),
		},
		{
			Name:     "LOLC2_Telegram_Phone",
			Platform: "telegram",
			CredType: "phone",
			// E.164-ish (avoids short false positives)
			Pattern: regexp.MustCompile(`\+[1-9][0-9]{7,14}`),
		},
		{
			Name:     "LOLC2_Telegram_Session_Keyword",
			Platform: "telegram",
			CredType: "session_ref",
			Pattern:  regexp.MustCompile(`(?i)(string_session|\.session\b|session\.dat|telethon|pyrogram|mtproto|tdesktop|tdata)`),
		},
		{
			Name:     "LOLC2_Discord_Webhook",
			Platform: "discord",
			CredType: "webhook",
			Pattern:  regexp.MustCompile(`(?i)discord(app)?\.com/api/(v\d+/)?webhooks/[0-9]{17,20}/[A-Za-z0-9_-]{60,70}`),
		},
		{
			Name:     "LOLC2_Discord_BotToken",
			Platform: "discord",
			CredType: "bot_token",
			Pattern:  regexp.MustCompile(`[MNO][A-Za-z0-9_-]{23,27}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,40}`),
		},
		{
			Name:     "LOLC2_GitHub_Token_Classic",
			Platform: "github",
			CredType: "pat",
			Pattern:  regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{36}`),
		},
		{
			Name:     "LOLC2_GitHub_Token_Fine",
			Platform: "github",
			CredType: "pat",
			Pattern:  regexp.MustCompile(`github_pat_[A-Za-z0-9_]{82}`),
		},
	}
}

// ScanBytes runs each rule with up to maxPerRule matches per rule (not a global cap).
// It scans raw bytes and a UTF-16-LE ASCII projection (common in Windows PE resources).
func ScanBytes(data []byte, maxPerRule int) []Match {
	if maxPerRule <= 0 {
		maxPerRule = 32
	}
	out := scanBuffer(data, maxPerRule, 0)
	out = append(out, telegramStringSessionMatches(data, maxPerRule)...)
	wide := utf16LEASCII(data)
	if len(wide) > 200 {
		out = append(out, scanBuffer(wide, maxPerRule, 0)...)
		out = append(out, telegramStringSessionMatches(wide, maxPerRule)...)
	}
	return dedupeMatches(out)
}

var (
	// RE2 disallows {n,m} when m > 1000; use {80,} and clamp in telethonStringSessionLooksValid.
	telethonSessionAssign = regexp.MustCompile(`(?i)SESSION\s*=\s*["']([0-9A-Za-z_+/=-]{80,})["']`)
	telethonStringSession = regexp.MustCompile(`(?i)StringSession\s*\(\s*["']([0-9A-Za-z_+/=-]{80,})["']`)
)

func telegramStringSessionMatches(buf []byte, max int) []Match {
	if max <= 0 {
		max = 8
	}
	var out []Match
	for _, re := range []*regexp.Regexp{telethonSessionAssign, telethonStringSession} {
		count := 0
		for _, loc := range re.FindAllSubmatchIndex(buf, -1) {
			if len(loc) < 4 {
				continue
			}
			inner := string(buf[loc[2]:loc[3]])
			if !telethonStringSessionLooksValid(inner) {
				continue
			}
			out = append(out, Match{
				RuleName: "LOLC2_Telegram_StringSession",
				Platform: "telegram",
				CredType: "string_session",
				Raw:      inner,
				Offset:   loc[2],
			})
			count++
			if count >= max {
				break
			}
		}
	}
	return out
}

func telethonStringSessionLooksValid(s string) bool {
	if len(s) < 80 || len(s) > 4000 {
		return false
	}
	digits := 0
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] >= '0' && s[i] <= '9':
			digits++
		case s[i] >= 'a' && s[i] <= 'z':
		case s[i] >= 'A' && s[i] <= 'Z':
		case s[i] == '_' || s[i] == '-' || s[i] == '+' || s[i] == '/' || s[i] == '=':
		default:
			return false
		}
	}
	// avoid low-entropy runs
	return digits*2 < len(s)
}

func scanBuffer(buf []byte, maxPerRule int, offsetBase int) []Match {
	var out []Match
	for _, r := range Rules() {
		locs := r.Pattern.FindAllIndex(buf, maxPerRule)
		for _, loc := range locs {
			raw := string(buf[loc[0]:loc[1]])
			if !validateStructure(r.Name, raw) {
				continue
			}
			out = append(out, Match{
				RuleName: r.Name,
				Platform: r.Platform,
				CredType: r.CredType,
				Raw:      raw,
				Offset:   offsetBase + loc[0],
			})
		}
	}
	return out
}

func dedupeMatches(in []Match) []Match {
	seen := make(map[string]struct{})
	var out []Match
	for _, m := range in {
		v := CredentialValue(m)
		key := m.RuleName + ":" + Digest(v)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, m)
	}
	return out
}

// CredentialValue returns the normalized secret for hashing/masking (e.g. api_id digits only).
func CredentialValue(m Match) string {
	switch m.RuleName {
	case "LOLC2_Telegram_API_Hash", "LOLC2_Telegram_API_Hash_JSON":
		if h := telegramExtractHexHash(m.Raw); h != "" {
			return h
		}
	case "LOLC2_Telegram_API_ID", "LOLC2_Telegram_API_ID_JSON":
		if id := telegramExtractDigits(m.Raw); id != "" {
			return id
		}
	case "LOLC2_Telegram_StringSession":
		return m.Raw
	}
	return m.Raw
}

func validateStructure(ruleName, raw string) bool {
	switch ruleName {
	case "LOLC2_Discord_BotToken":
		parts := splitDot(raw)
		return len(parts) == 3
	case "LOLC2_Telegram_BotToken":
		return telegramTokenLooksValid(raw)
	case "LOLC2_Telegram_API_Hash", "LOLC2_Telegram_API_Hash_JSON":
		return telegramExtractHexHash(raw) != ""
	case "LOLC2_Telegram_API_ID", "LOLC2_Telegram_API_ID_JSON":
		return telegramExtractDigits(raw) != ""
	case "LOLC2_Telegram_Phone":
		return len(raw) >= 10 && len(raw) <= 16 && raw[0] == '+'
	case "LOLC2_Telegram_StringSession":
		return telethonStringSessionLooksValid(raw)
	default:
		return len(raw) >= 4
	}
}

func telegramExtractHexHash(s string) string {
	re := regexp.MustCompile(`(?i)(?:"(?:api_hash|apihash)"\s*:\s*"|(?:api_hash|apihash)\s*[=:]\s*"?)([0-9a-fA-F]{32})"?`)
	if m := re.FindStringSubmatch(s); len(m) >= 2 {
		return strings.ToLower(m[1])
	}
	return ""
}

func telegramExtractDigits(s string) string {
	re := regexp.MustCompile(`(?i)(?:"(?:api_id|app_id|appid)"\s*:\s*|(?:api_id|app_id|appid)\s*[=:]\s*"?)([0-9]{5,10})`)
	if m := re.FindStringSubmatch(s); len(m) >= 2 {
		return m[1]
	}
	return ""
}

func telegramTokenLooksValid(raw string) bool {
	parts := strings.Split(raw, ":")
	if len(parts) != 2 {
		return false
	}
	idPart, secret := parts[0], parts[1]
	if len(idPart) < 6 || len(idPart) > 12 {
		return false
	}
	for i := 0; i < len(idPart); i++ {
		if idPart[i] < '0' || idPart[i] > '9' {
			return false
		}
	}
	if len(secret) < 25 || len(secret) > 48 {
		return false
	}
	return true
}

func splitDot(s string) []string {
	var p []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '.' {
			p = append(p, s[start:i])
			start = i + 1
		}
	}
	p = append(p, s[start:])
	return p
}
