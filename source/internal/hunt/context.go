package hunt

import "strings"

const (
	ContextHigh   = "high"
	ContextMedium = "medium"
	ContextLow    = "low"
)

func isBrowserName(nl string) bool {
	return strings.HasPrefix(nl, "chrome") || nl == "msedge.exe" || nl == "firefox.exe" || nl == "brave.exe"
}

func isNoiseHost(procName string) bool {
	nl := strings.ToLower(strings.TrimSpace(procName))
	switch nl {
	case "discord.exe", "slack.exe", "telegram.exe":
		return true
	}
	return isBrowserName(nl)
}

func isHighPriorityHost(name, path string) bool {
	nl := strings.ToLower(name)
	pl := strings.ToLower(path)
	if strings.Contains(nl, "mini_host") || strings.Contains(nl, "gitc2") || strings.Contains(nl, "gitcy") {
		return true
	}
	if strings.Contains(pl, "eval-lab") || strings.Contains(pl, "lolc2") {
		return true
	}
	switch nl {
	case "rundll32.exe", "regsvr32.exe", "dllhost.exe":
		return true
	}
	return false
}

func classifyCredentialContext(procName, platform string) string {
	nl := strings.ToLower(procName)
	p := strings.ToLower(platform)

	switch p {
	case "discord":
		if nl == "discord.exe" {
			return ContextLow
		}
		if isBrowserName(nl) {
			return ContextMedium
		}
		if nl == "explorer.exe" || strings.HasPrefix(nl, "svchost") {
			return ContextHigh
		}
	case "github":
		if strings.Contains(nl, "git") {
			return ContextMedium
		}
		if isBrowserName(nl) {
			return ContextMedium
		}
		if nl == "explorer.exe" {
			return ContextHigh
		}
		if isHighPriorityHost(procName, "") {
			return ContextHigh
		}
	case "telegram":
		if nl == "telegram.exe" {
			return ContextLow
		}
		if nl == "explorer.exe" {
			return ContextHigh
		}
	}
	if isHighPriorityHost(procName, "") {
		return ContextHigh
	}
	return ContextMedium
}

func appendContextSignals(signals []string, procName, platform string) []string {
	tier := classifyCredentialContext(procName, platform)
	out := append([]string{}, signals...)
	out = append(out, "context_tier:"+tier)
	switch tier {
	case ContextHigh:
		out = append(out, "unexpected_process_context")
	case ContextLow:
		out = append(out, "expected_process_context")
	}
	return out
}
