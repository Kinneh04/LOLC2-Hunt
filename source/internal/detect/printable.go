package detect

// PrintableRun is a contiguous ASCII-ish span in a buffer.
type PrintableRun struct {
	Text   string
	Offset int
}

func PrintableRuns(data []byte, minLen int) []PrintableRun {
	var out []PrintableRun
	start := -1
	isPrint := func(b byte) bool {
		return b == '\t' || b == '\n' || b == '\r' || (b >= 32 && b < 127)
	}
	flush := func(end int) {
		if start < 0 || end-start < minLen {
			start = -1
			return
		}
		out = append(out, PrintableRun{
			Text:   string(data[start:end]),
			Offset: start,
		})
		start = -1
	}
	for i, b := range data {
		if isPrint(b) {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			flush(i)
		}
	}
	if start >= 0 {
		flush(len(data))
	}
	return out
}

func localPrintableRatio(data []byte, offset, radius int) float64 {
	start := offset - radius
	if start < 0 {
		start = 0
	}
	end := offset + radius
	if end > len(data) {
		end = len(data)
	}
	if end <= start {
		return 0
	}
	printable := 0
	for _, b := range data[start:end] {
		if b == '\t' || b == '\n' || b == '\r' || (b >= 32 && b < 127) {
			printable++
		}
	}
	return float64(printable) / float64(end-start)
}
