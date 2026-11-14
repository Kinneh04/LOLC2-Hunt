package detect

import (
	"regexp"
	"strings"
)

var sessionKW = regexp.MustCompile(`(?i)\b(string_session|\.session|telethon|pyrogram|mtproto)\b`)
var sessionBlob = regexp.MustCompile(`\b[A-Za-z0-9+/=]{40,200}\b`)

func ScanSessionRefs(data []byte) []Match {
	var out []Match
	seen := map[string]struct{}{}
	for _, run := range PrintableRuns(data, 12) {
		if !sessionKW.MatchString(run.Text) {
			continue
		}
		for _, loc := range sessionKW.FindAllStringIndex(run.Text, -1) {
			val := strings.TrimSpace(run.Text[loc[0]:loc[1]])
			abs := run.Offset + loc[0]
			if localPrintableRatio(data, abs, 32) < 0.85 {
				continue
			}
			key := "ref:" + val
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, Match{
				Platform: "telegram",
				CredType: "session_ref",
				Value:    val,
				Offset:   abs,
			})
		}
		if blob := sessionBlob.FindString(run.Text); len(blob) >= 40 {
			abs := strings.Index(run.Text, blob) + run.Offset
			if localPrintableRatio(data, abs, 32) < 0.85 {
				continue
			}
			key := "sess:" + blob[:16]
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, Match{
				Platform: "telegram",
				CredType: "string_session",
				Value:    blob,
				Offset:   abs,
			})
		}
	}
	return out
}
