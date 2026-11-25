package timeline

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"

	"cleanroom/lolc2-hunt/internal/output"
)

var (
	cmdBang        = regexp.MustCompile(`(?i)^\s*!cmd(?:\s+\d+)?\s+(.+)$`)
	shellBang      = regexp.MustCompile(`(?i)^\s*!shell(?:\s+\d+)?\s+(.+)$`)
	shellPlain     = regexp.MustCompile(`(?i)^\s*shell\s+(.+)$`)
	cmdPlain       = regexp.MustCompile(`(?i)^\s*cmd\s+(.+)$`)
	cerberosBang   = regexp.MustCompile(`(?i)^\s*!(info|screenshot|download|upload|cd|taskkill|persist|persistcheck|persistdelete|wifipw|chromecred|chromehistory|clipboard|admincheck|terminate|destruct|mkdir|reboot|shutdown|time)(?:\s+\d+)?(?:\s+(.*))?$`)
	discordMention = regexp.MustCompile(`<@!?\d+>|<@&\d+>`)
)

func maskContent(s string) string {
	return s
}

func hashContent(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

type LocalRow struct {
	Platform         string
	ParsedCommand    string
	Content          string
	EvidencePath     string
	TimestampUTC     string
	ShellReply       string
	ShellReplySHA256 string
	Direction        string
	Attachments      []output.Attachment
}

func ParseStagingLine(line, path string) (LocalRow, bool) {
	raw := strings.TrimSpace(line)
	if raw == "" || strings.HasPrefix(raw, "#") || strings.HasPrefix(raw, "```") {
		return LocalRow{}, false
	}
	cleaned := strings.TrimSpace(discordMention.ReplaceAllString(raw, ""))
	if cleaned == "" {
		return LocalRow{}, false
	}
	var parsed string
	var platform = "unknown"
	if m := cmdBang.FindStringSubmatch(cleaned); len(m) == 2 {
		parsed = "!cmd " + strings.TrimSpace(m[1])
		platform = "discord"
	} else if m := shellBang.FindStringSubmatch(cleaned); len(m) == 2 {
		parsed = "!shell " + strings.TrimSpace(m[1])
		platform = "discord"
	} else if m := shellPlain.FindStringSubmatch(cleaned); len(m) == 2 {
		parsed = "shell " + strings.TrimSpace(m[1])
		platform = "discord"
	} else if m := cmdPlain.FindStringSubmatch(cleaned); len(m) == 2 {
		parsed = "cmd " + strings.TrimSpace(m[1])
		platform = "github"
	} else if m := cerberosBang.FindStringSubmatch(cleaned); len(m) >= 2 {
		verb := strings.ToLower(strings.TrimSpace(m[1]))
		rest := ""
		if len(m) >= 3 {
			rest = strings.TrimSpace(m[2])
		}
		if rest != "" {
			parsed = "!" + verb + " " + rest
		} else {
			parsed = "!" + verb
		}
		platform = "discord"
	} else {
		return LocalRow{}, false
	}
	return LocalRow{
		Platform:      platform,
		ParsedCommand: parsed,
		Content:       raw,
		EvidencePath:  path,
	}, true
}

// ParseDiscordAgentCommand handles DiscordGo / discord-l3 / Python-Trojan operator messages.
func ParseDiscordAgentCommand(line, path string) (LocalRow, bool) {
	raw := strings.TrimSpace(line)
	if raw == "" {
		return LocalRow{}, false
	}
	if row, ok := ParseStagingLine(raw, path); ok {
		row.Platform = "discord"
		return row, true
	}
	cleaned := strings.TrimSpace(discordMention.ReplaceAllString(raw, ""))
	if cleaned == "" {
		return LocalRow{}, false
	}
	low := strings.ToLower(cleaned)
	switch low {
	case "ping", "kill", "clean", "help", "exit":
		return LocalRow{}, false
	}
	if strings.HasPrefix(cleaned, "!") {
		return LocalRow{}, false
	}
	if strings.HasPrefix(cleaned, "```") {
		return LocalRow{}, false
	}
	if len(cleaned) < 2 || len(cleaned) > 512 {
		return LocalRow{}, false
	}
	return LocalRow{
		Platform:      "discord",
		ParsedCommand: cleaned,
		Content:       cleaned,
		EvidencePath:  path,
	}, true
}

// DiscordAgentChannel names agent sessions (DiscordGo IP channels, l3-*, hex session IDs, etc.), not casual chat.
func DiscordAgentChannel(chName string) bool {
	n := strings.TrimSpace(chName)
	if n == "" {
		return false
	}
	low := strings.ToLower(n)
	switch low {
	case "general", "welcome", "rules", "announcements", "chat", "off-topic", "lobby", "moderator-only":
		return false
	}
	for _, pfx := range []string{"l3-", "session-", "agent-", "bot-", "implant-", "c2-", "desktop-", "win-", "host-"} {
		if strings.HasPrefix(low, pfx) {
			return true
		}
	}
	// Python-Trojan style hex session IDs (e.g., os.urandom(8).hex() -> 16 hex chars).
	if len(low) >= 8 && len(low) <= 32 && isHexChannelID(low) {
		return true
	}
	// DiscordGo IP channels ("10012684112", "192.168.1.10", "192-168-1-10", "10-0-0-5").
	digits := 0
	sep := 0
	allIPChars := true
	for _, c := range low {
		switch {
		case c >= '0' && c <= '9':
			digits++
		case c == '.' || c == '-':
			sep++
		default:
			allIPChars = false
		}
	}
	if allIPChars && (digits >= 8 || (digits >= 4 && sep >= 2)) {
		return true
	}
	return false
}

func isHexChannelID(s string) bool {
	hasDigit := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			hasDigit = true
			continue
		}
		if c >= 'a' && c <= 'f' {
			continue
		}
		return false
	}
	return hasDigit
}

// NormalizeTelegramCommand strips @botname suffixes on /cmd@botname messages.
func NormalizeTelegramCommand(text string) string {
	text = strings.TrimSpace(text)
	if !strings.HasPrefix(text, "/") {
		return text
	}
	parts := strings.SplitN(text, " ", 2)
	cmd := parts[0]
	if at := strings.IndexByte(cmd, '@'); at > 1 {
		cmd = cmd[:at]
	}
	if len(parts) == 2 {
		return cmd + " " + strings.TrimSpace(parts[1])
	}
	return cmd
}

// ParseGitHubOperatorComment recognizes gitcy / gitC2 issue comment commands.
func ParseGitHubOperatorComment(body string) (LocalRow, bool) {
	raw := strings.TrimSpace(body)
	if raw == "" || strings.HasPrefix(raw, "```") {
		return LocalRow{}, false
	}
	if row, ok := ParseStagingLine(raw, ""); ok {
		row.Platform = "github"
		return row, true
	}
	parts := strings.Fields(raw)
	if len(parts) == 0 {
		return LocalRow{}, false
	}
	verb := strings.ToLower(parts[0])
	switch verb {
	case "cmd", "persist", "screenshot", "download":
		parsed := raw
		if verb == "cmd" && len(parts) > 1 {
			parsed = "cmd " + strings.Join(parts[1:], " ")
		}
		return LocalRow{
			Platform:      "github",
			ParsedCommand: parsed,
			Content:       raw,
		}, true
	default:
		return LocalRow{}, false
	}
}

func MaskContent(s string) string { return maskContent(s) }
func HashContent(s string) string { return hashContent(s) }

// NormalizeImplantReply strips Discord/GitHub code fences from bot output chunks.
func NormalizeImplantReply(raw string) string {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "```") && strings.HasSuffix(s, "```") && len(s) >= 6 {
		inner := strings.TrimSpace(s[3 : len(s)-3])
		if !strings.Contains(inner, "```") {
			return inner
		}
	}
	for strings.HasPrefix(s, "```") {
		s = strings.TrimPrefix(s, "```")
		if nl := strings.IndexByte(s, '\n'); nl >= 0 {
			s = s[nl+1:]
		}
		s = strings.TrimSpace(s)
	}
	if strings.HasSuffix(s, "```") {
		s = strings.TrimSpace(strings.TrimSuffix(s, "```"))
	}
	return strings.TrimSpace(s)
}
