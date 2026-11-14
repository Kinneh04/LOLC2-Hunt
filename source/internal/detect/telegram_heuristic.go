package detect

import (
	"regexp"
	"strings"
)

func telegramBotTokenPlausible(val string) bool {
	parts := strings.SplitN(val, ":", 2)
	if len(parts) != 2 {
		return false
	}
	id, secret := parts[0], parts[1]
	if len(id) < 8 || len(id) > 12 {
		return false
	}
	for _, c := range id {
		if c < '0' || c > '9' {
			return false
		}
	}
	if len(secret) < 30 || len(secret) > 80 {
		return false
	}
	return true
}

var telegramKW = regexp.MustCompile(`(?i)\b(api\.telegram\.org|t\.me/|telegram\.org|telethon|pyrogram)\b`)

func ScanTelegramContext(data []byte) []Match {
	var out []Match
	for _, run := range PrintableRuns(data, 12) {
		if !telegramKW.MatchString(run.Text) {
			continue
		}
		for _, loc := range telegramKW.FindAllStringIndex(run.Text, -1) {
			val := run.Text[loc[0]:loc[1]]
			if localPrintableRatio(data, run.Offset+loc[0], 32) < 0.85 {
				continue
			}
			out = append(out, Match{
				Platform: "telegram",
				CredType: "session_ref",
				Value:    val,
				Offset:   run.Offset + loc[0],
			})
		}
	}
	return out
}
