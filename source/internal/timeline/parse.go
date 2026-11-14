package timeline

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
)

var (
	cmdBang  = regexp.MustCompile(`(?i)^\s*!cmd(?:\s+\d+)?\s+(.+)$`)
	shellBang = regexp.MustCompile(`(?i)^\s*!shell(?:\s+\d+)?\s+(.+)$`)
	cmdPlain = regexp.MustCompile(`(?i)^\s*cmd\s+(.+)$`)
)

func maskContent(s string) string {
	if len(s) <= 8 {
		return "****"
	}
	return s[:4] + "..." + s[len(s)-4:]
}

func hashContent(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

type LocalRow struct {
	Platform      string
	ParsedCommand string
	Content       string
	EvidencePath  string
	TimestampUTC  string
}

func ParseStagingLine(line, path string) (LocalRow, bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return LocalRow{}, false
	}
	var parsed string
	var platform = "unknown"
	if m := cmdBang.FindStringSubmatch(line); len(m) == 2 {
		parsed = "!cmd " + strings.TrimSpace(m[1])
		platform = "discord"
	} else if m := shellBang.FindStringSubmatch(line); len(m) == 2 {
		parsed = "!shell " + strings.TrimSpace(m[1])
		platform = "discord"
	} else if m := cmdPlain.FindStringSubmatch(line); len(m) == 2 {
		parsed = "cmd " + strings.TrimSpace(m[1])
		platform = "github"
	} else {
		return LocalRow{}, false
	}
	return LocalRow{
		Platform:      platform,
		ParsedCommand: parsed,
		Content:       line,
		EvidencePath:  path,
	}, true
}

func MaskContent(s string) string  { return maskContent(s) }
func HashContent(s string) string   { return hashContent(s) }
