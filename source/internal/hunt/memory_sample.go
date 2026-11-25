package hunt

import "cleanroom/lolc2-hunt/internal/output"

// hasGitHubPATMemory reports whether a recovered GitHub PAT came from dynamic memory.
func hasGitHubPATMemory(findings []output.CredentialFinding) bool {
	for _, row := range findings {
		if row.Credential.Platform != "github" || row.Credential.CredType != "pat" {
			continue
		}
		if row.Credential.State == "dynamic_memory" {
			return true
		}
	}
	return false
}
