package timeline

import (
	"regexp"
	"strings"

	"lolc2-hunt/internal/detect"
)

var (
	cerberosCmd = regexp.MustCompile(`(?mi)^!([a-zA-Z]+)\s+\d+\s+(.*)$`)
	cerberosSimple = regexp.MustCompile(`(?mi)^!([a-zA-Z]+)\s+\d+\s*$`)
	cerberosInBlob = regexp.MustCompile(`![a-zA-Z]+\s+\d+\s+[^\x00\r\n]{2,200}`)
	pythonTrojanCmd = regexp.MustCompile(`(?mi)^(help|ping|cwd|ls|download|upload|shell|run|exit|screenshot|tokens|passwords|history|startup)\b(.*)$`)
	discordGoCmd = regexp.MustCompile(`(?mi)^(ping|kill|clean|export|shell|cd|download|upload)\b(.*)$`)
	discordContentJSON = regexp.MustCompile(`"content"\s*:\s*"([^"\\]{4,800})"`)
)

func ParseCommand(platform, line string) string {
	line = strings.TrimSpace(line)
	if line == "" {
		return ""
	}
	if m := cerberosCmd.FindStringSubmatch(line); len(m) >= 3 {
		return "!" + m[1] + " " + strings.TrimSpace(m[2])
	}
	if m := cerberosSimple.FindStringSubmatch(line); len(m) >= 2 {
		return "!" + m[1]
	}
	if m := pythonTrojanCmd.FindStringSubmatch(line); len(m) >= 2 {
		return strings.TrimSpace(m[1] + m[2])
	}
	if m := discordGoCmd.FindStringSubmatch(line); len(m) >= 2 {
		return strings.TrimSpace(m[1] + m[2])
	}
	_ = platform
	return line
}

func ExtractFromText(platform, text, evidencePath, processName string) []Candidate {
	var out []Candidate
	seen := make(map[string]struct{})

	add := func(line, source string) {
		line = strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
		if len(line) < 3 || len(line) > 2000 {
			return
		}
		if !looksLikeC2Command(line) {
			return
		}
		key := detect.Digest(line)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, Candidate{
			Platform:      platform,
			Source:        source,
			RawContent:    line,
			ParsedCommand: ParseCommand(platform, line),
			EvidencePath:  evidencePath,
			ProcessName:   processName,
			Direction:     "inbound_operator",
		})
	}

	for _, line := range strings.Split(text, "\n") {
		add(line, "local_file")
	}
	return out
}

func looksLikeC2Command(s string) bool {
	if !isMostlyPrintableASCII(s) {
		return false
	}
	lower := strings.ToLower(strings.TrimSpace(s))
	if strings.HasPrefix(lower, "!") && len(lower) > 2 {
		return true
	}
	if cerberosCmd.MatchString(s) || cerberosSimple.MatchString(s) {
		return true
	}
	if pythonTrojanCmd.MatchString(s) || discordGoCmd.MatchString(s) {
		return true
	}
	return false
}

func isMostlyPrintableASCII(s string) bool {
	if len(s) < 3 || len(s) > 800 {
		return false
	}
	if strings.IndexByte(s, 0) >= 0 {
		return false
	}
	printable := 0
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b == '\n' || b == '\r' || b == '\t' || (b >= 32 && b < 127) {
			printable++
		}
	}
	return printable*4 >= len(s)*3
}

// ExtractFromMemory scans implant process memory for Cerberos-style lines and Discord JSON content fields.
func ExtractFromMemory(platform, text, evidencePath, processName string) []Candidate {
	var out []Candidate
	seen := make(map[string]struct{})
	add := func(line, source string) {
		line = strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
		if !looksLikeC2Command(line) {
			return
		}
		key := detect.Digest(line)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, Candidate{
			Platform:      platform,
			Source:        source,
			RawContent:    line,
			ParsedCommand: ParseCommand(platform, line),
			EvidencePath:  evidencePath,
			ProcessName:   processName,
			Direction:     "inbound_operator",
		})
	}
	for _, m := range cerberosInBlob.FindAllString(text, 32) {
		add(m, "process_memory")
	}
	for _, m := range discordContentJSON.FindAllStringSubmatch(text, 32) {
		if len(m) >= 2 {
			unescaped := strings.ReplaceAll(m[1], `\"`, `"`)
			add(unescaped, "process_memory")
		}
	}
	return out
}

type Candidate struct {
	Platform      string
	Source        string
	RawContent    string
	ParsedCommand string
	EvidencePath  string
	ProcessName   string
	Direction     string
	Channel       string
	TimestampUTC  string
}
