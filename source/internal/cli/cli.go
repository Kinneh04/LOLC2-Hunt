package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"cleanroom/lolc2-hunt/internal/detect"
	"cleanroom/lolc2-hunt/internal/hunt"
	"cleanroom/lolc2-hunt/internal/output"
	"cleanroom/lolc2-hunt/internal/timeline"
)

const Version = "0.1.1-cleanroom"

func Usage() string {
	return `lolc2-hunt — LOLC2 endpoint hunt and server timeline

Usage:
  lolc2-hunt help
  lolc2-hunt version
  lolc2-hunt self-test
  lolc2-hunt hunt --mode credentials-only|credentials-and-timeline [options]
  lolc2-hunt timeline --provider auto --token-file <path> --findings-file <path> [options]

Hunt options:
  --run-id <id>           correlate NDJSON rows (required)
  --format ndjson         output format (only ndjson supported)
  --profile quick|standard|deep
  --scan-path-only        skip live process/memory enumeration
  --scan-path <file>      static file to scan (repeatable)
  --process-regex <re>    limit memory scan to matching processes
  --wait-for-process-sec <n>  wait for process-regex match before memory scan
  --memory-sample-sec <n>     repeat memory scans for n seconds (intermittent creds)
  --memory-sample-interval-sec <n>  pause between passes (default 2)
  --memory-include-browser-hosts    also scan Discord client + browsers (noisy)
  --no-module-scan                  skip loaded-module placement/signature heuristics
  --module-scan-only                skip process memory (fast module/signature pass)
  --module-recent-hours <n>         flag modules modified within n hours (default 168)

Timeline options:
  --token-file <path>     bot token or GitHub PAT (required)
  --findings-file <path>  hunt export for provider auto
  --guild-id <snowflake>  Discord guild override
  --bundle-root <dir>     local GitHub API bundle (offline parse)
  --github-repo owner/repo
  --github-issue <n>      issue number for GitHub C2 comments (default: auto)

Environment:
  LOLC2_HUNT_TIMELINE_STAGING, LOLC2_HUNT_TIMELINE_PROCESS_REGEX,
  LOLC2_HUNT_MEMORY_SAMPLE_SEC, LOLC2_HUNT_BUNDLE_ROOT, LOLC2_HUNT_GITHUB_MAX_REPOS

Exit codes: 0 success, 1 fatal error, 2 usage error
`
}

func RunSelfTest() int {
	buf := []byte("https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyz0123456789012345678901234567890123456789012345678901234")
	matches := detect.ScanAll(buf, nil)
	if len(matches) == 0 {
		fmt.Fprintln(os.Stderr, "self-test: no rules matched synthetic webhook")
		return 1
	}
	fmt.Fprintf(os.Stderr, "self-test: loaded rules, %d synthetic match(es)\n", len(matches))
	return 0
}

func emit(w *json.Encoder, v any) {
	_ = w.Encode(v)
}

func RunHunt(args []string) int {
	fs := make(map[string][]string)
	var positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "--") {
			key := strings.TrimPrefix(a, "--")
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "--") {
				fs[key] = append(fs[key], args[i+1])
				i++
			} else {
				fs[key] = append(fs[key], "true")
			}
		} else {
			positional = append(positional, a)
		}
	}
	_ = positional

	mode := first(fs, "mode")
	if mode == "" {
		fmt.Fprintln(os.Stderr, "hunt requires --mode")
		return 2
	}
	runID := first(fs, "run-id")
	if runID == "" {
		fmt.Fprintln(os.Stderr, "hunt requires --run-id")
		return 2
	}

	start := time.Now()
	waitSec := 0
	if w := first(fs, "wait-for-process-sec"); w != "" {
		waitSec, _ = strconv.Atoi(w)
	}
	memSec := 0
	if v := first(fs, "memory-sample-sec"); v != "" {
		memSec, _ = strconv.Atoi(v)
	}
	memInterval := 0
	if v := first(fs, "memory-sample-interval-sec"); v != "" {
		memInterval, _ = strconv.Atoi(v)
	}
	modRecent := 0
	if v := first(fs, "module-recent-hours"); v != "" {
		modRecent, _ = strconv.Atoi(v)
	}
	opts := hunt.Options{
		Mode:                      mode,
		RunID:                     runID,
		Profile:                   first(fs, "profile"),
		ScanPathOnly:              has(fs, "scan-path-only"),
		ScanPaths:                 fs["scan-path"],
		ProcessRegex:              first(fs, "process-regex"),
		WaitForProcessSec:         waitSec,
		MemorySampleSec:           memSec,
		MemorySampleIntervalSec:   memInterval,
		MemoryIncludeBrowserHosts: has(fs, "memory-include-browser-hosts"),
		ScanLoadedModules:         !has(fs, "no-module-scan"),
		ModuleScanOnly:            has(fs, "module-scan-only"),
		ModuleRecentHours:         modRecent,
	}
	if opts.ProcessRegex == "" {
		opts.ProcessRegex = os.Getenv("LOLC2_HUNT_TIMELINE_PROCESS_REGEX")
	}

	res, err := hunt.Run(opts)
	enc := json.NewEncoder(os.Stdout)
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 2
	}

	for _, f := range res.Findings {
		emit(enc, f)
	}
	for _, m := range res.ModuleFindings {
		emit(enc, m)
	}
	for _, t := range res.Timeline {
		emit(enc, t)
	}

	summary := output.RunSummary{
		SchemaVersion:  output.SchemaVersion,
		RecordType:     "run_summary",
		RunID:          runID,
		Profile:        hunt.ProfileLabel(opts.Profile),
		ProcessesScanned: res.Procs,
		FindingsCount:       len(res.Findings),
		ModuleFindingsCount: len(res.ModuleFindings),
		TimelineCount:  len(res.Timeline),
		PartialFailure: len(res.Errors) > 0,
		Errors:         res.Errors,
		DurationMS:     time.Since(start).Milliseconds(),
	}
	emit(enc, summary)

	if len(res.Errors) > 0 && len(res.Findings) == 0 && len(res.ModuleFindings) == 0 && len(res.Timeline) == 0 {
		return 1
	}
	return 0
}

func RunTimeline(args []string) int {
	fs := parseFlags(args)
	if !has(fs, "token-file") {
		fmt.Fprintln(os.Stderr, "timeline requires --token-file")
		return 2
	}
	runID := first(fs, "run-id")
	if runID == "" {
		runID = "timeline"
	}
	ghIssue := 0
	if v := first(fs, "github-issue"); v != "" {
		ghIssue, _ = strconv.Atoi(v)
	}
	start := time.Now()
	opts := timeline.Options{
		Provider:     first(fs, "provider"),
		TokenFile:    first(fs, "token-file"),
		FindingsFile: first(fs, "findings-file"),
		GuildID:      first(fs, "guild-id"),
		RunID:        runID,
		BundleRoot:   first(fs, "bundle-root"),
		GitHubRepo:   first(fs, "github-repo"),
		GitHubIssue:  ghIssue,
	}
	res, err := timeline.RunTimeline(opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		if strings.Contains(err.Error(), "required") {
			return 2
		}
		return 1
	}
	enc := json.NewEncoder(os.Stdout)
	for _, t := range res.Timeline {
		emit(enc, t)
	}
	summary := output.RunSummary{
		SchemaVersion:      output.SchemaVersion,
		RecordType:         "run_summary",
		RunID:              runID,
		Profile:            "timeline:" + res.Provider,
		TimelineCount:      len(res.Timeline),
		PartialFailure:     len(res.Errors) > 0 || len(res.Timeline) == 0,
		Errors:             res.Errors,
		DurationMS:         time.Since(start).Milliseconds(),
		ArtifactBundlePath: res.BundlePath,
	}
	emit(enc, summary)
	if len(res.Timeline) == 0 {
		return 1
	}
	return 0
}

func parseFlags(args []string) map[string][]string {
	fs := make(map[string][]string)
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "--") {
			key := strings.TrimPrefix(a, "--")
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "--") {
				fs[key] = append(fs[key], args[i+1])
				i++
			} else {
				fs[key] = append(fs[key], "true")
			}
		}
	}
	return fs
}

func first(m map[string][]string, k string) string {
	if v := m[k]; len(v) > 0 {
		return v[0]
	}
	return ""
}

func has(m map[string][]string, k string) bool {
	_, ok := m[k]
	return ok
}
