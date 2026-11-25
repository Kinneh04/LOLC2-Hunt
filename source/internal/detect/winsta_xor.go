package detect

// ScanWinstaSleepMaskTokens preserves the original entry point while using universal 1-byte XOR recovery.
func ScanWinstaSleepMaskTokens(data []byte) []Match {
	return ScanSleepMaskXOR(data)
}

// ScanSleepMaskXOR finds single-byte XOR-masked Discord, Telegram, and GitHub tokens
// using structural anchor deduction (handles any key 1..255 and any valid token length).
func ScanSleepMaskXOR(data []byte) []Match {
	if len(data) < 40 {
		return nil
	}
	var out []Match
	seen := map[string]struct{}{}
	add := func(m Match) {
		k := m.Platform + "\x00" + m.CredType + "\x00" + m.Value
		if _, ok := seen[k]; ok {
			return
		}
		seen[k] = struct{}{}
		out = append(out, m)
	}

	scanDiscordXOR(data, add)
	scanTelegramXOR(data, add)
	scanTelethonSessionXOR(data, add)
	scanGitHubXOR(data, add)
	return out
}

func scanDiscordXOR(data []byte, add func(Match)) {
	n := len(data)
	for p1 := 23; p1+26 <= n; p1++ {
		k := data[p1] ^ '.'
		if k == 0 {
			continue
		}
		if !isB64URLByte(data[p1-1]^k) || !isB64URLByte(data[p1+1]^k) {
			continue
		}
		p2 := -1
		maxP2 := p1 + 13
		if maxP2 >= n-20 {
			maxP2 = n - 21
		}
		for q := p1 + 5; q <= maxP2; q++ {
			if data[q] == data[p1] {
				if isB64URLByte(data[q-1]^k) && isB64URLByte(data[q+1]^k) {
					p2 = q
					break
				}
			}
			if !isB64URLByte(data[q] ^ k) {
				break
			}
		}
		if p2 < 0 {
			continue
		}

		start := p1
		for start > 0 && p1-start < 32 && isB64URLByte(data[start-1]^k) {
			start--
		}
		for p1-start >= 23 {
			first := data[start] ^ k
			if first >= 'M' && first <= 'Z' {
				break
			}
			start++
		}
		if p1-start < 23 || p1-start > 32 {
			continue
		}

		end := p2 + 1
		for end < n && end-(p2+1) < 50 && isB64URLByte(data[end]^k) {
			if isNullBoundary(data, end, k) {
				break
			}
			end++
		}
		if end-(p2+1) < 20 {
			continue
		}

		buf := make([]byte, end-start)
		for i := start; i < end; i++ {
			buf[i-start] = data[i] ^ k
		}
		val := string(buf)
		if !validDiscordBotToken(val) {
			continue
		}
		add(Match{
			Platform: "discord",
			CredType: "bot_token",
			Value:    val,
			Offset:   start,
		})
	}
}

func scanTelethonSessionXOR(data []byte, add func(Match)) {
	const minLen = 353
	const maxLen = 380
	n := len(data)
	for i := 0; i+minLen <= n; i++ {
		xorAB := data[i] ^ data[i+1]
		if xorAB != 0x70 && xorAB != 0x73 {
			continue
		}
		k := data[i] ^ '1'
		if k == 0 {
			continue
		}
		second := data[i+1] ^ k
		if second != 'A' && second != 'B' {
			continue
		}
		end := i + 1
		for end < n && end-i < maxLen && isB64SessionByte(data[end]^k) {
			if isNullBoundary(data, end, k) {
				break
			}
			end++
		}
		if end-i < minLen {
			continue
		}
		buf := make([]byte, end-i)
		for j := i; j < end; j++ {
			buf[j-i] = data[j] ^ k
		}
		val := string(buf)
		if !validTelethonStringSession(val) {
			continue
		}
		add(Match{
			Platform: "telegram",
			CredType: "string_session",
			Value:    val,
			Offset:   i,
		})
	}
}

func isB64SessionByte(b byte) bool {
	return isB64URLByte(b) || b == '='
}

func scanTelegramXOR(data []byte, add func(Match)) {
	n := len(data)
	for c := 8; c+34 <= n; c++ {
		k := data[c] ^ ':'
		if k == 0 {
			continue
		}
		if !isDigitByte(data[c-1]^k) || !isB64URLByte(data[c+1]^k) {
			continue
		}
		start := c
		for start > 0 && c-start < 12 && isDigitByte(data[start-1]^k) {
			start--
		}
		for start < c && (data[start]^k) == '0' {
			start++
		}
		if c-start < 8 {
			continue
		}
		end := c + 1
		for end < n && end-(c+1) < 48 && isB64URLByte(data[end]^k) {
			if isNullBoundary(data, end, k) {
				break
			}
			end++
		}
		if end-(c+1) < 33 {
			continue
		}

		buf := make([]byte, end-start)
		for i := start; i < end; i++ {
			buf[i-start] = data[i] ^ k
		}
		val := string(buf)
		if !telegramBotTokenPlausible(val) {
			continue
		}
		add(Match{
			Platform: "telegram",
			CredType: "bot_token",
			Value:    val,
			Offset:   start,
		})
	}
}

func scanGitHubXOR(data []byte, add func(Match)) {
	n := len(data)
	for u := 3; u+26 <= n; u++ {
		k := data[u] ^ '_'
		if k == 0 {
			continue
		}
		// Classic PAT: gh[pousr]_[A-Za-z0-9]{36}
		if u+37 <= n && (data[u-3]^k) == 'g' && (data[u-2]^k) == 'h' {
			t := data[u-1] ^ k
			if t == 'p' || t == 'o' || t == 'u' || t == 's' || t == 'r' {
				ok := true
				for i := 1; i <= 36; i++ {
					if !isAlnumByte(data[u+i]^k) || isNullBoundary(data, u+i, k) {
						ok = false
						break
					}
				}
				if ok {
					buf := make([]byte, 40)
					for i := 0; i < 40; i++ {
						buf[i] = data[u-3+i] ^ k
					}
					val := string(buf)
					if githubPATPlausible(val) {
						add(Match{
							Platform: "github",
							CredType: "pat",
							Value:    val,
							Offset:   u - 3,
						})
					}
				}
			}
		}
		// Fine-grained PAT: github_pat_[A-Za-z0-9_]{22,}
		if u >= 6 && u+27 <= n {
			const hdr = "github_pat_"
			match := true
			for i := 0; i < len(hdr); i++ {
				if (data[u-6+i] ^ k) != hdr[i] {
					match = false
					break
				}
			}
			if match {
				end := u + 5
				for end < n && end-(u-6) < 120 {
					c := data[end] ^ k
					if (!isAlnumByte(c) && c != '_') || isNullBoundary(data, end, k) {
						break
					}
					end++
				}
				if end-(u+5) >= 22 {
					buf := make([]byte, end-(u-6))
					for i := u - 6; i < end; i++ {
						buf[i-(u-6)] = data[i] ^ k
					}
					val := string(buf)
					if githubPATPlausible(val) {
						add(Match{
							Platform: "github",
							CredType: "pat",
							Value:    val,
							Offset:   u - 6,
						})
					}
				}
			}
		}
	}
}

func isNullBoundary(data []byte, idx int, k byte) bool {
	if data[idx] != 0 {
		return false
	}
	if idx+1 < len(data) && data[idx+1] == 0 {
		// Allow runs of identical chars inside a token (e.g. "11", "AA", or IPv6 "AAA..." in Telethon)
		// when XOR key equals that char, as long as valid token bytes follow within 24 bytes.
		limit := idx + 24
		if limit > len(data) {
			limit = len(data)
		}
		for j := idx + 2; j < limit; j++ {
			if data[j] != 0 {
				return !isB64URLByte(data[j] ^ k)
			}
		}
		return true
	}
	return false
}

func isDigitByte(b byte) bool {
	return b >= '0' && b <= '9'
}

func isAlnumByte(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

func isB64URLByte(b byte) bool {
	return isAlnumByte(b) || b == '_' || b == '-'
}
