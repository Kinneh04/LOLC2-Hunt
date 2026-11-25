package detect

import (
	"encoding/base64"
	"strings"
)

// ValidDiscordBotToken reports whether val matches Discord bot token shape.
func ValidDiscordBotToken(val string) bool {
	return validDiscordBotToken(val)
}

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
	// Real bot tokens encode a numeric user id in base64; first char is usually M/N/O.
	if parts[0][0] < 'M' || parts[0][0] > 'Z' {
		return false
	}
	if distinctCharCount(parts[2]) < 10 {
		return false
	}
	return discordTokenUserIDPart(parts[0])
}

func discordTokenUserIDPart(part0 string) bool {
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
	} {
		raw, err := enc.DecodeString(part0)
		if err != nil || len(raw) < 5 || len(raw) > 24 {
			continue
		}
		allDigits := true
		for _, b := range raw {
			if b < '0' || b > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			return true
		}
	}
	return false
}
