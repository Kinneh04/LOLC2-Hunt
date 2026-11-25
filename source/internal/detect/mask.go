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

func DedupeKey(sha string, procPath string) string {
	return sha + "\x00" + strings.ToLower(procPath)
}
