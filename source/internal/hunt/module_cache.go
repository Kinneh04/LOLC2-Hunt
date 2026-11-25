package hunt

import (
	"os"
	"path/filepath"
	"strings"
	"sync"

	"cleanroom/lolc2-hunt/internal/output"
)

type signedCacheEntry struct {
	signed bool
	status string
}

type staticCredCacheEntry struct {
	count   int
	creds   []output.CredentialFinding
	secrets []RecoveredSecret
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

func cachedStaticCredentials(runID, host string, proc output.ProcessInfo, modulePath string) ([]output.CredentialFinding, []RecoveredSecret, int) {
	key := strings.ToLower(filepath.Clean(modulePath))
	if v, ok := moduleStaticCreds.Load(key); ok {
		e := v.(staticCredCacheEntry)
		return cloneStaticFindings(e.creds, runID, host, proc), e.secrets, e.count
	}
	if st, err := os.Stat(modulePath); err == nil && st.Size() > maxStaticModuleBytes {
		moduleStaticCreds.Store(key, staticCredCacheEntry{})
		return nil, nil, 0
	}
	data, err := ReadFile(modulePath)
	if err != nil {
		moduleStaticCreds.Store(key, staticCredCacheEntry{})
		return nil, nil, 0
	}
	src := ScanSource{
		Path:   modulePath,
		PID:    proc.PID,
		PPID:   proc.PPID,
		Name:   proc.Name,
		State:  "static_file",
		Signal: []string{"loaded_module_static_scan"},
	}
	creds, secrets, actionable := FindingsFromBytes(runID, host, src, data)
	moduleStaticCreds.Store(key, staticCredCacheEntry{
		count:   actionable,
		creds:   creds,
		secrets: secrets,
	})
	return creds, secrets, actionable
}

func cloneStaticFindings(creds []output.CredentialFinding, runID, host string, proc output.ProcessInfo) []output.CredentialFinding {
	if len(creds) == 0 {
		return nil
	}
	out := make([]output.CredentialFinding, len(creds))
	for i, c := range creds {
		c.RunID = runID
		c.Host = host
		c.Process.PID = proc.PID
		c.Process.PPID = proc.PPID
		c.Process.Name = proc.Name
		if c.Process.Path == "" {
			c.Process.Path = proc.Path
		}
		out[i] = c
	}
	return out
}
