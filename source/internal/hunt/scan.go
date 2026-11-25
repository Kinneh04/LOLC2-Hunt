package hunt

import (
	"fmt"
	"os"
	"strings"

	"cleanroom/lolc2-hunt/internal/detect"
	"cleanroom/lolc2-hunt/internal/output"
)

// RecoveredSecret holds a raw credential for in-process history pull only.
// Never emit plaintext on stdout.
type RecoveredSecret struct {
	Platform       string
	CredType       string
	Value          string
	RelatedContext []string
	ProcessName    string
	ProcessPID     int
	Source         string
}

type ScanSource struct {
	Path   string
	PID    int
	PPID   int
	Name   string
	State  string
	Signal []string
}

func FindingsFromBytes(runID, host string, src ScanSource, data []byte) ([]output.CredentialFinding, []RecoveredSecret, int) {
	return FindingsFromBytesWithSource(runID, host, src, data, secretRecoverySource(src.Signal))
}

func FindingsFromBytesWithSource(runID, host string, src ScanSource, data []byte, recoverSource string) ([]output.CredentialFinding, []RecoveredSecret, int) {
	seen := map[string]struct{}{}
	var findings []output.CredentialFinding
	var recovered []RecoveredSecret
	all := detect.ScanAll(data, src.Signal)
	actionable := detect.ActionableMatchCount(all)
	for _, m := range all {
		sha := detect.SHA256Hex(m.Value)
		key := detect.DedupeKey(sha, src.Path)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		if secret := maybeRecoverSecret(m.Platform, m.CredType, m.Value, m.RelatedContext, src.Name, src.PID, recoverSource); secret != nil {
			recovered = append(recovered, *secret)
		}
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
				MaskedValue:    m.Value,
				SHA256:         sha,
				RelatedContext: m.RelatedContext,
			},
			Signals: appendContextSignals(src.Signal, src.Name, m.Platform),
		})
	}
	return findings, recovered, actionable
}

func maybeRecoverSecret(platform, credType, value string, ctx []string, processName string, pid int, source string) *RecoveredSecret {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	switch {
	case platform == "discord" && credType == "bot_token":
		if !detect.ValidDiscordBotToken(value) {
			return nil
		}
	case platform == "github" && credType == "pat":
		value = strings.TrimPrefix(value, "Bearer ")
		value = strings.TrimSpace(value)
		if !strings.HasPrefix(value, "github_pat_") && !strings.HasPrefix(value, "ghp_") &&
			!strings.HasPrefix(value, "gho_") && !strings.HasPrefix(value, "ghu_") &&
			!strings.HasPrefix(value, "ghs_") && !strings.HasPrefix(value, "ghr_") {
			return nil
		}
	case platform == "telegram" && credType == "bot_token":
		if !strings.Contains(value, ":") {
			return nil
		}
		if !detect.TelegramBotTokenPlausible(value) {
			return nil
		}
	case platform == "telegram" && credType == "string_session":
		if !detect.ValidTelethonStringSession(value) {
			return nil
		}
	case platform == "telegram" && credType == "api_id":
		if !detect.TelegramAPIIDPlausible(value) {
			return nil
		}
	case platform == "telegram" && credType == "api_hash":
		if !detect.TelegramAPIHashPlausible(value) {
			return nil
		}
	default:
		return nil
	}
	return &RecoveredSecret{
		Platform:       platform,
		CredType:       credType,
		Value:          value,
		RelatedContext: append([]string{}, ctx...),
		ProcessName:    processName,
		ProcessPID:     pid,
		Source:         source,
	}
}

func ReadFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}

func ValidateMode(mode string) error {
	switch NormalizeMode(mode) {
	case "api-key-only", "api-key-and-history":
		return nil
	default:
		return fmt.Errorf("invalid --mode %q (want api-key-only or api-key-and-history)", mode)
	}
}

func NormalizeMode(mode string) string {
	switch mode {
	case "credentials-only":
		return "api-key-only"
	case "credentials-and-timeline":
		return "api-key-and-history"
	default:
		return mode
	}
}
