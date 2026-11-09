package timeline

import (
	"lolc2-hunt/internal/detect"
	"lolc2-hunt/internal/output"
)

func WriteCandidates(w *output.Writer, host, runID string, candidates []Candidate) (int, error) {
	written := 0
	seen := map[string]struct{}{}
	for _, c := range candidates {
		key := detect.Digest(c.RawContent + c.EvidencePath + c.TimestampUTC)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		rec := output.CommandTimeline{
			RunID:            runID,
			Host:             host,
			Platform:         c.Platform,
			Source:           c.Source,
			ChannelOrContext: c.Channel,
			TimestampUTC:     c.TimestampUTC,
			Direction:        c.Direction,
			ContentMasked:    detect.MaskToken(c.RawContent),
			ContentSHA256:    detect.Digest(c.RawContent),
			ParsedCommand:    c.ParsedCommand,
			EvidencePath:     c.EvidencePath,
			ProcessName:      c.ProcessName,
			Signals:          []string{"timeline_extraction"},
		}
		if len(c.RawContent) > 120 {
			rec.ContentMasked = detect.MaskToken(c.RawContent[:80]) + "…"
		}
		if err := w.WriteTimeline(rec); err != nil {
			return written, err
		}
		written++
	}
	return written, nil
}
