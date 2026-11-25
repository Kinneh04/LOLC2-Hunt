package cli

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"cleanroom/lolc2-hunt/internal/hunt"
	"cleanroom/lolc2-hunt/internal/output"
	"cleanroom/lolc2-hunt/internal/timeline"
)

const Version = "1.1.0-cleanroom"

func Usage() string {
	return `lolc2-hunt — automatic LOLC2 credential hunt + optional C2 command history

Usage:
  lolc2-hunt [--mode api-key-only|api-key-and-history]
  lolc2-hunt --help

Modes:
  api-key-only          Find Discord/Telegram/GitHub API credentials (default)
  api-key-and-history   Same, then pull command history with recovered keys

Stdout is NDJSON only. Exit: 0 ok, 1 fatal, 2 usage.
`
}

func Run(args []string) int {
	mode := "api-key-only"
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "-h", "--help", "help":
			fmt.Print(Usage())
			return 0
		case "--mode":
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") {
				fmt.Fprintln(os.Stderr, "--mode requires a value")
				return 2
			}
			mode = args[i+1]
			i++
		default:
			fmt.Fprintf(os.Stderr, "unknown argument %q\n", a)
			fmt.Fprint(os.Stderr, Usage())
			return 2
		}
	}
	mode = hunt.NormalizeMode(mode)
	if err := hunt.ValidateMode(mode); err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 2
	}

	runID := newRunID()
	start := time.Now()
	opts := hunt.Options{
		Mode:  mode,
		RunID: runID,
	}
	res, err := hunt.Run(opts)
	out := bufio.NewWriter(os.Stdout)
	enc := json.NewEncoder(out)
	encode := func(v any) {
		_ = enc.Encode(v)
		_ = out.Flush()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}

	for _, f := range res.Findings {
		encode(f)
	}
	for _, m := range res.ModuleFindings {
		encode(m)
	}
	for _, c := range res.ConnectionFindings {
		encode(c)
	}

	var timelineRows []output.CommandTimeline
	var tlErrors []string
	var bundlePath string
	var bundleFiles []output.ArtifactFile
	var timelinePhaseMS int64
	if mode == "api-key-and-history" {
		tlStart := time.Now()
		tl, tlErr := timeline.PullFromRecovered(runID, res.Recovered)
		timelinePhaseMS = time.Since(tlStart).Milliseconds()
		if tlErr != nil {
			tlErrors = append(tlErrors, tlErr.Error())
		}
		timelineRows = tl.Timeline
		tlErrors = append(tlErrors, tl.Errors...)
		bundlePath = tl.BundlePath
		bundleFiles = tl.BundleFiles
		for _, row := range timelineRows {
			encode(row)
		}
	}

	allErrors := append([]string{}, res.Errors...)
	allErrors = append(allErrors, tlErrors...)
	summary := output.RunSummary{
		SchemaVersion:           output.SchemaVersion,
		RecordType:              "run_summary",
		RunID:                   runID,
		Profile:                 mode,
		ProcessesScanned:        res.Procs,
		MemoryProcessScans:      res.MemoryProcessScans,
		ModuleProcessesScanned:  res.ModuleProcessesScanned,
		FindingsCount:           len(res.Findings),
		ModuleFindingsCount:     len(res.ModuleFindings),
		ConnectionFindingsCount: len(res.ConnectionFindings),
		TimelineCount:           len(timelineRows),
		PartialFailure:          len(allErrors) > 0,
		Errors:                  allErrors,
		DurationMS:              time.Since(start).Milliseconds(),
		ModulePhaseMS:           res.ModulePhaseMS,
		MemoryPhaseMS:           res.MemoryPhaseMS,
		TimelinePhaseMS:         timelinePhaseMS,
		ArtifactBundlePath:      bundlePath,
		ArtifactFiles:           bundleFiles,
	}
	encode(summary)

	if len(res.Findings) == 0 && len(res.ModuleFindings) == 0 && len(timelineRows) == 0 && len(allErrors) > 0 {
		return 1
	}
	return 0
}

func newRunID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("run-%d", time.Now().UnixNano())
	}
	return "run-" + hex.EncodeToString(b[:])
}
