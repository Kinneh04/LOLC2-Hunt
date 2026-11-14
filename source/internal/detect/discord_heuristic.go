package detect

import "regexp"

var discordKW = regexp.MustCompile(`(?i)\b(discord\.com/api|discordapp\.com/api|discord\.gg/)\b`)

// ScanDiscordContext flags Discord API configuration strings in printable runs.
func ScanDiscordContext(data []byte) []Match {
	var out []Match
	for _, run := range PrintableRuns(data, 16) {
		if !discordKW.MatchString(run.Text) {
			continue
		}
		for _, loc := range discordKW.FindAllStringIndex(run.Text, -1) {
			val := run.Text[loc[0]:loc[1]]
			if localPrintableRatio(data, run.Offset+loc[0], 32) < 0.85 {
				continue
			}
			out = append(out, Match{
				Platform: "discord",
				CredType: "webhook",
				Value:    val,
				Offset:   run.Offset + loc[0],
			})
		}
	}
	return out
}
