package detect

import (
	"bytes"
	"unicode/utf16"
)

func decodeUTF16LE(b []byte) []byte {
	if len(b) < 4 || len(b)%2 != 0 {
		return nil
	}
	u16 := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u16 = append(u16, uint16(b[i])|uint16(b[i+1])<<8)
	}
	runes := utf16.Decode(u16)
	out := make([]byte, 0, len(runes))
	for _, r := range runes {
		if r < 32 || r > 126 {
			continue
		}
		out = append(out, byte(r))
	}
	return out
}

func extractGitHubPATAt(data []byte, start int) (string, bool) {
	if start < 0 || start >= len(data) {
		return "", false
	}
	rest := data[start:]
	end := 0
	for end < len(rest) {
		c := rest[end]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			end++
			continue
		}
		break
	}
	if end < 8 {
		return "", false
	}
	val := string(rest[:end])
	if bytes.HasPrefix(rest, []byte("github_pat_")) && len(val) >= 30 {
		return val, true
	}
	if len(val) == 40 && (bytes.HasPrefix(rest, []byte("ghp_")) || bytes.HasPrefix(rest, []byte("gho_"))) {
		return val, true
	}
	return "", false
}

// ScanRawGitHubPATs finds PAT-shaped secrets in binary buffers (process memory).
func ScanRawGitHubPATs(data []byte) []Match {
	var out []Match
	needles := [][]byte{[]byte("github_pat_"), []byte("ghp_"), []byte("gho_")}
	seen := map[string]struct{}{}
	scan := func(buf []byte, base int) {
		for _, n := range needles {
			off := 0
			for {
				i := bytes.Index(buf[off:], n)
				if i < 0 {
					break
				}
				abs := base + off + i
				val, ok := extractGitHubPATAt(buf, off+i)
				if !ok {
					off += i + 1
					continue
				}
				if _, dup := seen[val]; dup {
					off += i + len(n)
					continue
				}
				seen[val] = struct{}{}
				out = append(out, Match{
					Platform:       "github",
					CredType:       "pat",
					Value:          val,
					Offset:         abs,
					RelatedContext: GitHubRelatedContext(data, abs),
				})
				off += i + len(n)
			}
		}
	}
	scan(data, 0)
	if u := decodeUTF16LE(data); len(u) > 0 {
		scan(u, 0)
	}
	if u := UTF16LEBytes(data); len(u) > 0 {
		scan(u, 0)
	}
	return out
}
