package detect

import (
	"encoding/base64"
	"regexp"
)

var telethonSessionRe = regexp.MustCompile(`1[A-Za-z0-9_-]{350,370}=?`)

// ValidTelethonStringSession reports whether s is a structural Telethon StringSession (v1).
func ValidTelethonStringSession(s string) bool {
	return validTelethonStringSession(s)
}

func validTelethonStringSession(s string) bool {
	if len(s) < 353 || s[0] != '1' {
		return false
	}
	payload := s[1:]
	var decoded []byte
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	} {
		b, err := enc.DecodeString(payload)
		if err == nil && (len(b) == 263 || len(b) == 275) {
			decoded = b
			break
		}
	}
	if len(decoded) != 263 && len(decoded) != 275 {
		return false
	}
	dc := decoded[0]
	if dc < 1 || dc > 5 {
		return false
	}
	authKey := decoded[len(decoded)-256:]
	if len(authKey) != 256 {
		return false
	}
	return uniqueByteCount(authKey) >= 64
}

func scanTelethonStringSessions(data []byte) []Match {
	text := string(data)
	var out []Match
	seen := map[string]struct{}{}
	for _, loc := range telethonSessionRe.FindAllStringIndex(text, -1) {
		val := text[loc[0]:loc[1]]
		if !validTelethonStringSession(val) {
			continue
		}
		if _, ok := seen[val]; ok {
			continue
		}
		seen[val] = struct{}{}
		out = append(out, Match{
			Platform: "telegram",
			CredType: "string_session",
			Value:    val,
			Offset:   loc[0],
		})
	}
	for _, run := range PrintableRuns(data, 80) {
		for _, loc := range telethonSessionRe.FindAllStringIndex(run.Text, -1) {
			val := run.Text[loc[0]:loc[1]]
			if !validTelethonStringSession(val) {
				continue
			}
			if _, ok := seen[val]; ok {
				continue
			}
			seen[val] = struct{}{}
			out = append(out, Match{
				Platform: "telegram",
				CredType: "string_session",
				Value:    val,
				Offset:   run.Offset + loc[0],
			})
		}
	}
	return out
}