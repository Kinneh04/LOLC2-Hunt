package hunt

import (
	"path/filepath"
	"strings"
	"sync"

	"cleanroom/lolc2-hunt/internal/output"
)

type signedCacheEntry struct {
	signed bool
	status string
}

var (
	moduleSignedCache sync.Map
	moduleStaticCreds sync.Map
)

func cachedAuthenticodeSigned(path string) (bool, string) {
	key := strings.ToLower(filepath.Clean(path))
	if v, ok := moduleSignedCache.Load(key); ok {
		e := v.(signedCacheEntry)
		return e.signed, e.status
	}
	signed, status := fileAuthenticodeSigned(path)
	moduleSignedCache.Store(key, signedCacheEntry{signed: signed, status: status})
	return signed, status
}

func cachedStaticCredentialCount(runID, host string, proc output.ProcessInfo, modulePath string) int {
	key := strings.ToLower(filepath.Clean(modulePath))
	if v, ok := moduleStaticCreds.Load(key); ok {
		return v.(int)
	}
	n := staticCredentialCount(runID, host, proc, modulePath)
	moduleStaticCreds.Store(key, n)
	return n
}
