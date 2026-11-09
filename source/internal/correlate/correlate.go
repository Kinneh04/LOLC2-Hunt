package correlate

import (
	"lolc2-hunt/internal/collect"
	"lolc2-hunt/internal/data"
	"lolc2-hunt/internal/detect"
	"lolc2-hunt/internal/output"
)

type Context struct {
	PlatformDNS string
	Allowlisted bool
}

func BuildFinding(host, runID string, proc collect.Process, ctx Context, match detect.Match, state string, mem *output.MemoryInfo, extraSignals []string, relatedContext []string) output.CredentialFinding {
	signals := append([]string{}, extraSignals...)
	if ctx.Allowlisted {
		signals = append(signals, "allowlisted_process_path")
	}
	if ctx.PlatformDNS != "" {
		signals = append(signals, "platform_network_context")
	}
	if mem != nil && mem.Unbacked && mem.Protection == "RWX" {
		signals = append(signals, "unbacked_private_memory")
	}

	var net *output.NetworkInfo
	if ctx.PlatformDNS != "" {
		net = &output.NetworkInfo{
			RemoteDomain: ctx.PlatformDNS,
			Signals:      []string{"dns_cache"},
		}
	}

	val := detect.CredentialValue(match)
	return output.CredentialFinding{
		RunID: runID,
		Host:  host,
		Process: output.ProcessInfo{
			PID:          proc.PID,
			PPID:         proc.PPID,
			Name:         proc.Name,
			Path:         proc.Path,
			CommandLine:  proc.CommandLine,
			SignerStatus: proc.SignerStatus,
			User:         proc.User,
		},
		Credential: output.CredentialInfo{
			Platform:       match.Platform,
			Type:           match.CredType,
			State:          state,
			MaskedValue:    detect.MaskToken(val),
			SHA256:         detect.Digest(val),
			RuleName:       match.RuleName,
			RelatedContext: relatedContext,
		},
		Memory:  mem,
		Network: net,
		Signals: signals,
	}
}

func SelectTargets(all []collect.Process, includeBrowsers, scanAll bool, dns map[string]struct{}) []collect.Process {
	if scanAll {
		return all
	}
	var out []collect.Process
	for _, p := range all {
		if data.IsAllowlisted(p.Name, p.Path) {
			continue
		}
		// Generic heuristics only — no implant-specific names. Target a known sample with --process-regex or --scan-all.
		candidate := (includeBrowsers && p.IsBrowser)
		candidate = candidate || collect.IsUserWritablePath(p.Path) || p.SignerStatus == "unsigned_or_user_writable"
		if !candidate && dns != nil {
			for host := range dns {
				if plat, ok := data.DomainMatchesHost(host); ok {
					_ = plat
					candidate = true
					break
				}
			}
		}
		if candidate {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return all
	}
	return out
}
