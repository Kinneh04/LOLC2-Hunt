package hunt

import (
	"path/filepath"
	"regexp"
	"strings"

	"cleanroom/lolc2-hunt/internal/output"
)

var scriptPathRe = regexp.MustCompile(`(?i)([a-z]:\\[^\s"']+\.(?:py|ps1|js))`)

const maxScriptFileScans = 12

func skipScriptPath(path string) bool {
	pl := strings.ToLower(filepath.Clean(path))
	if strings.Contains(pl, `\site-packages\`) {
		return true
	}
	if strings.Contains(pl, `\.venv\`) {
		return true
	}
	if strings.Contains(pl, `\cursor\`) || strings.Contains(pl, `\vscode\`) {
		return true
	}
	return strings.Contains(pl, `\windows\`) || strings.Contains(pl, `\program files\`)
}

func extractScriptPaths(commandLine string) []string {
	if commandLine == "" {
		return nil
	}
	seen := map[string]struct{}{}
	var out []string
	for _, m := range scriptPathRe.FindAllStringSubmatch(commandLine, -1) {
		if len(m) < 2 {
			continue
		}
		p := strings.Trim(m[1], `"`)
		if skipScriptPath(p) {
			continue
		}
		key := strings.ToLower(p)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, p)
	}
	return out
}

// scanScriptHostArtifacts static-scans script files referenced on script-host command lines.
func scanScriptHostArtifacts(runID, host string, procs []output.ProcessInfo) (
	[]output.CredentialFinding, []RecoveredSecret, map[int]struct{},
) {
	confirmed := map[int]struct{}{}
	var creds []output.CredentialFinding
	var secrets []RecoveredSecret
	seenScript := map[string]struct{}{}
	n := 0

	for _, p := range procs {
		if !isScriptHost(p.Name) {
			continue
		}
		for _, scriptPath := range extractScriptPaths(p.CommandLine) {
			if n >= maxScriptFileScans {
				break
			}
			key := strings.ToLower(scriptPath)
			if _, ok := seenScript[key]; ok {
				continue
			}
			seenScript[key] = struct{}{}
			n++
			c, s, count := cachedStaticCredentials(runID, host, p, scriptPath)
			if count > 0 {
				confirmed[p.PID] = struct{}{}
				creds = append(creds, c...)
				secrets = append(secrets, s...)
				continue
			}
			if isUserWritablePath(scriptPath) {
				confirmed[p.PID] = struct{}{}
			}
		}
	}
	return creds, secrets, confirmed
}