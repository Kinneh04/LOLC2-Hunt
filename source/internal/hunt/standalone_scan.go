//go:build windows

package hunt

import (
	"os"
	"sort"
	"strings"

	"cleanroom/lolc2-hunt/internal/output"
)

const maxStandaloneImageScans = 4

// scanStandaloneExecutables static-scans suspicious main executables for embedded C2 secrets.
func scanStandaloneExecutables(runID, host string, procs []output.ProcessInfo, c2Net map[int]string) (
	[]output.CredentialFinding, []RecoveredSecret, map[int]struct{},
) {
	confirmed := map[int]struct{}{}
	var creds []output.CredentialFinding
	var secrets []RecoveredSecret
	seenImage := map[string]struct{}{}

	type ranked struct {
		proc output.ProcessInfo
		pri  int
	}
	var candidates []ranked
	for _, p := range procs {
		if p.PID == os.Getpid() || strings.EqualFold(p.Name, "lolc2-hunt.exe") {
			continue
		}
		path := strings.TrimSpace(p.Path)
		if path == "" || !strings.HasSuffix(strings.ToLower(path), ".exe") {
			continue
		}
		_, netHit := c2Net[p.PID]
		script := isScriptHost(p.Name)
		standalone := isStandaloneUserEXE(p.Name, path)
		if !standalone && !script && !netHit {
			continue
		}
		signed, _ := cachedAuthenticodeSigned(path)
		if signed && !netHit && !script {
			continue
		}
		pri := 30
		if standalone && !script && !isC2CarrierHost(p.Name, path) {
			pri = 0
		} else if netHit {
			pri = 5
		} else if isC2CarrierHost(p.Name, path) {
			pri = 10
		} else if script {
			pri = 25
		}
		candidates = append(candidates, ranked{proc: p, pri: pri})
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].pri != candidates[j].pri {
			return candidates[i].pri < candidates[j].pri
		}
		return candidates[i].proc.PID < candidates[j].proc.PID
	})

	n := 0
	for _, r := range candidates {
		if n >= maxStandaloneImageScans {
			break
		}
		p := r.proc
		path := strings.ToLower(strings.TrimSpace(p.Path))
		if _, ok := seenImage[path]; ok {
			continue
		}
		seenImage[path] = struct{}{}
		n++
		c, s, count := cachedStaticCredentials(runID, host, p, p.Path)
		signed, _ := cachedAuthenticodeSigned(p.Path)
		standaloneEXE := isStandaloneUserEXE(p.Name, p.Path)
		if (count > 0 || (standaloneEXE && !signed && !isBenignDevToolPath(p.Path))) && !isScriptHost(p.Name) {
			confirmed[p.PID] = struct{}{}
		}
		if count > 0 {
			creds = append(creds, c...)
			secrets = append(secrets, s...)
		}
	}
	return creds, secrets, confirmed
}