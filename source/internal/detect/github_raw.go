package detect

import (
	"bytes"
)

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
		if githubPATPlausible(val) {
			return val, true
		}
		return "", false
	}
	if len(val) == 40 && (bytes.HasPrefix(rest, []byte("ghp_")) || bytes.HasPrefix(rest, []byte("gho_"))) {
		if githubPATPlausible(val) {
			return val, true
		}
		return "", false
	}
	return "", false
}

// ScanRawGitHubPATs finds PAT-shaped secrets in binary buffers (process memory).
// utf16View is optional pre-decoded UTF-16LE printable view (same as ScanAll produces).
func ScanRawGitHubPATs(data []byte, utf16View []byte) []Match {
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
	if len(utf16View) > 0 {
		scan(utf16View, 0)
	}
	return out
}