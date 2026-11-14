//go:build windows

package hunt

import (
	"os"
	"strconv"
	"strings"
	"time"

	"cleanroom/lolc2-hunt/internal/output"
)

// defaultIntermittentSampleSec covers ~1 min sleep-mask idle + short API wake (gitcy L3 default).
const defaultIntermittentSampleSec = 75

// memoryScanPlan chooses repeated memory passes for sleep-masked / short-lived credentials.
func memoryScanPlan(opts Options) (passes int, interval time.Duration) {
	interval = 2 * time.Second
	if opts.MemorySampleIntervalSec > 0 {
		interval = time.Duration(opts.MemorySampleIntervalSec) * time.Second
	}
	sampleSec := opts.MemorySampleSec
	if sampleSec == 0 {
		if v := strings.TrimSpace(os.Getenv("LOLC2_HUNT_MEMORY_SAMPLE_SEC")); v != "" {
			sampleSec, _ = strconv.Atoi(v)
		}
	}
	prof := strings.ToLower(strings.TrimSpace(opts.Profile))
	filtered := strings.TrimSpace(opts.ProcessRegex) != ""
	if sampleSec == 0 {
		switch prof {
		case "deep", "standard":
			sampleSec = defaultIntermittentSampleSec
			if prof == "standard" {
				sampleSec = 45
			}
			if !filtered {
				interval = 5 * time.Second // whole-machine sweep: fewer passes, same wall clock
			}
		default:
			if filtered {
				sampleSec = 32
			} else {
				return 1, interval
			}
		}
	}
	sec := int(interval.Seconds())
	if sec < 1 {
		sec = 1
	}
	passes = sampleSec / sec
	if passes < 1 {
		passes = 1
	}
	return passes, interval
}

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
