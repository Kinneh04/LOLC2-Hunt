package detect

import "strings"

func validDiscordBotToken(val string) bool {
	parts := strings.Split(val, ".")
	if len(parts) != 3 {
		return false
	}
	if len(parts[0]) < 23 || len(parts[2]) < 20 {
		return false
	}
	if len(parts[1]) < 4 || len(parts[1]) > 12 {
		return false
	}
	for _, p := range parts {
		for _, r := range p {
			if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
				continue
			}
			return false
		}
	}
	return true
}
