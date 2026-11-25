package detect

import "strings"

func distinctCharCount(s string) int {
	seen := map[rune]struct{}{}
	for _, r := range s {
		seen[r] = struct{}{}
	}
	return len(seen)
}

func uniqueByteCount(b []byte) int {
	seen := map[byte]struct{}{}
	for _, c := range b {
		seen[c] = struct{}{}
	}
	return len(seen)
}

// botIDDigitPatternReject reports bot IDs built from fewer than 3 distinct digits (repeating noise).
func botIDDigitPatternReject(id string) bool {
	if len(id) == 0 {
		return true
	}
	seen := map[rune]struct{}{}
	for _, c := range id {
		seen[c] = struct{}{}
	}
	return len(seen) < 3
}

func apiIDPlausible(id string) bool {
	if len(id) < 5 || len(id) > 10 {
		return false
	}
	return !botIDDigitPatternReject(id)
}

func apiHashPlausible(hash string) bool {
	if len(hash) != 32 {
		return false
	}
	hasDigit := false
	hasLetter := false
	for _, c := range hash {
		switch {
		case c >= '0' && c <= '9':
			hasDigit = true
		case (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'):
			hasLetter = true
		default:
			return false
		}
	}
	return hasDigit && hasLetter && distinctCharCount(hash) >= 8
}

func githubPATPlausible(val string) bool {
	if len(val) < 30 {
		return false
	}
	if distinctCharCount(val) < 10 {
		return false
	}
	v := strings.TrimSpace(strings.TrimPrefix(val, "Bearer "))
	body := v
	fineGrained := strings.HasPrefix(v, "github_pat_")
	if fineGrained {
		body = strings.TrimPrefix(v, "github_pat_")
	} else if idx := strings.IndexByte(v, '_'); idx >= 0 && idx+1 < len(v) {
		body = v[idx+1:]
	}
	var hasUpper, hasLower, hasDigit bool
	for i := 0; i < len(body); i++ {
		c := body[i]
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= '0' && c <= '9':
			hasDigit = true
		}
	}
	if fineGrained {
		return hasUpper && (hasLower || hasDigit)
	}
	return (hasUpper && hasLower) || hasDigit
}