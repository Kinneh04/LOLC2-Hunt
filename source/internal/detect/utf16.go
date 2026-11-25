package detect

// UTF16LEBytes decodes interleaved UTF-16LE content into a byte slice suitable for regex scanning.
func UTF16LEBytes(data []byte) []byte {
	if len(data) < 4 {
		return nil
	}
	var out []byte
	for i := 0; i+1 < len(data); i += 2 {
		lo := data[i]
		hi := data[i+1]
		if hi != 0 {
			continue
		}
		if lo == 0 {
			if len(out) > 0 && out[len(out)-1] != '\n' {
				out = append(out, '\n')
			}
			continue
		}
		if lo < 32 || lo >= 127 {
			if len(out) > 0 && out[len(out)-1] != '\n' {
				out = append(out, '\n')
			}
			continue
		}
		out = append(out, lo)
	}
	if len(out) < 8 {
		return nil
	}
	return out
}

// ScanAll encodings runs credential rules on raw and UTF-16–derived views.
func ScanAll(data []byte, signals []string) []Match {
	seen := map[string]struct{}{}
	var all []Match
	add := func(batch []Match) {
		for _, m := range batch {
			key := m.Platform + "|" + m.CredType + "|" + m.Value
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			all = append(all, m)
		}
	}
	u := UTF16LEBytes(data)
	add(ScanBuffer(data, signals))
	if len(u) > 0 {
		add(ScanBuffer(u, signals))
	}
	add(ScanRawGitHubPATs(data, u))
	return all
}
