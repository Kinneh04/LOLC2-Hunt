package detect

import (
	"crypto/sha256"
	"encoding/hex"
)

func Digest(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func MaskToken(raw string) string {
	if len(raw) <= 8 {
		return "****"
	}
	prefix := raw[:4]
	suffixLen := 4
	if len(raw) < 12 {
		suffixLen = len(raw) - 4
	}
	suffix := raw[len(raw)-suffixLen:]
	return prefix + "..." + suffix
}
