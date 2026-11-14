package hunt

import (
	"fmt"
	"os"
	"strings"

	"cleanroom/lolc2-hunt/internal/detect"
	"cleanroom/lolc2-hunt/internal/output"
)

type ScanSource struct {
	Path   string
	PID    int
	PPID   int
	Name   string
	State  string
	Signal []string
}

func FindingsFromBytes(runID, host string, src ScanSource, data []byte) []output.CredentialFinding {
	seen := map[string]struct{}{}
	var findings []output.CredentialFinding
	all := detect.ScanAll(data, src.Signal)
	for _, m := range all {
		sha := detect.SHA256Hex(m.Value)
		key := detect.DedupeKey(sha, src.Path)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		findings = append(findings, output.CredentialFinding{
			SchemaVersion: output.SchemaVersion,
			RecordType:    "credential_finding",
			RunID:         runID,
			Host:          host,
			Process: output.ProcessInfo{
				PID:  src.PID,
				PPID: src.PPID,
				Name: src.Name,
				Path: src.Path,
			},
			Credential: output.Credential{
				Platform:       m.Platform,
				CredType:       m.CredType,
				State:          src.State,
				MaskedValue:    detect.MaskSecret(m.Value),
				SHA256:         sha,
				RelatedContext: m.RelatedContext,
			},
			Signals: appendContextSignals(src.Signal, src.Name, m.Platform),
		})
	}
	return findings
}

func ReadFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}

func StagingPathsFromEnv() []string {
	raw := os.Getenv("LOLC2_HUNT_TIMELINE_STAGING")
	if raw == "" {
		return nil
	}
	var paths []string
	for _, p := range strings.Split(raw, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			paths = append(paths, p)
		}
	}
	return paths
}

func ProfileLabel(p string) string {
	if p == "" {
		return "standard"
	}
	return p
}

func ValidateMode(mode string) error {
	switch mode {
	case "credentials-only", "credentials-and-timeline":
		return nil
	default:
		return fmt.Errorf("invalid --mode %q", mode)
	}
}
