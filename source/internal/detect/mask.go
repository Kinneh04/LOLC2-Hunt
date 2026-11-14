package detect

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

func SHA256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func MaskSecret(s string) string {
	if len(s) <= 8 {
		return "****"
	}
	return s[:4] + "..." + s[len(s)-4:]
}

func DedupeKey(sha string, procPath string) string {
	return sha + "\x00" + strings.ToLower(procPath)
}
