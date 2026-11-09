//go:build windows

package hunt

import (
	"fmt"
	"os"
	"time"

	"lolc2-hunt/internal/cli"
	"lolc2-hunt/internal/collect"
	"lolc2-hunt/internal/correlate"
	"lolc2-hunt/internal/data"
	"lolc2-hunt/internal/detect"
	"lolc2-hunt/internal/output"
	"lolc2-hunt/internal/timeline"
)

func runPlatform(host string, opts cli.HuntOptions, start time.Time) int {
	w := output.NewWriter(os.Stdout)
	var errs []string
	var skipped []string
	partial := false
	findings := 0
	timelineCount := 0
	seen := make(map[string]struct{})

	var targets []collect.Process
	var procs []collect.Process
	platformDNS := ""

	if opts.ScanPathOnly {
		if len(opts.ScanPaths) == 0 {
			fmt.Fprintln(os.Stderr, "scan-path-only requires --scan-path")
			writeSummary(w, host, opts, 0, 0, 0, true, []string{"scan-path-only without scan-path"}, nil, start)
			return 2
		}
		fmt.Fprintln(os.Stderr, "scan-path-only: skipping process enumeration")
	} else {
		var err error
		procs, err = collect.ListProcesses(opts.ProcessRegex)
		if err != nil {
			fmt.Fprintf(os.Stderr, "process enumeration failed: %v\n", err)
			writeSummary(w, host, opts, 0, 0, 0, true, []string{err.Error()}, nil, start)
			return 1
		}

		dns := collect.DNSCacheEntries()
		for h := range dns {
			if p, ok := data.DomainMatchesHost(h); ok {
				platformDNS = p + ":" + h
				break
			}
		}

		targets = correlate.SelectTargets(procs, opts.IncludeBrowsers, opts.ScanAll, dns)
		fmt.Fprintf(os.Stderr, "selected %d/%d processes for scanning\n", len(targets), len(procs))
	}

	for _, proc := range targets {
		ctx := correlate.Context{
			PlatformDNS: platformDNS,
			Allowlisted: data.IsAllowlisted(proc.Name, proc.Path),
		}

		if err := staticScan(w, host, opts.RunID, proc, ctx, seen, &findings); err != nil {
			partial = true
			errs = append(errs, fmt.Sprintf("pid %d static: %v", proc.PID, err))
		}

		if opts.Profile == "standard" || opts.Profile == "deep" {
			if err := memoryScan(w, host, opts.RunID, proc, ctx, seen, &findings); err != nil {
				partial = true
				errs = append(errs, fmt.Sprintf("pid %d memory: %v", proc.PID, err))
			}
		}
	}

	if len(opts.ScanPaths) > 0 {
		if err := scanExtraPaths(w, host, opts.RunID, opts.ScanPaths, seen, &findings); err != nil {
			partial = true
			errs = append(errs, err.Error())
		}
	}

	if opts.Profile == "deep" && opts.ETWDurationSec > 0 {
		skipped = append(skipped, "etw_ephemeral_partial")
		if err := collect.RunETWObservation(opts.ETWDurationSec, func(host string) {}); err != nil {
			fmt.Fprintf(os.Stderr, "etw stage: %v\n", err)
			partial = true
			errs = append(errs, err.Error())
		}
	}

	if opts.CollectTimeline {
		tlProc := opts.TimelineProcessRegex
		candidates, tErr := timeline.CollectLocalStealth(timeline.LocalCollectOptions{
			Platform:     opts.TimelinePlatform,
			ProcessRegex: tlProc,
			StagingPaths: opts.TimelineStagingPaths,
			MemoryOnly:   opts.TimelineMemoryOnly,
		})
		if tErr != nil {
			partial = true
			errs = append(errs, "timeline: "+tErr.Error())
		} else if len(candidates) > 0 {
			n, wErr := timeline.WriteCandidates(w, host, opts.RunID, candidates)
			timelineCount = n
			if wErr != nil {
				partial = true
				errs = append(errs, "timeline write: "+wErr.Error())
			} else {
				fmt.Fprintf(os.Stderr, "timeline: %d local command_timeline records (no network)\n", timelineCount)
			}
		}
	} else {
		skipped = append(skipped, "timeline_disabled")
	}

	writeSummary(w, host, opts, len(targets), findings, timelineCount, partial, errs, skipped, start)
	if partial && findings == 0 {
		return 2
	}
	if partial {
		return 0
	}
	return 0
}

func staticScan(w *output.Writer, host, runID string, proc collect.Process, ctx correlate.Context, seen map[string]struct{}, findings *int) error {
	if proc.Path == "" {
		return nil
	}
	data, err := collect.ReadFileLimited(proc.Path, 16*1024*1024)
	if err != nil {
		return err
	}
		for _, m := range detect.ScanBytes(data, 16) {
			key := proc.Path + ":" + detect.Digest(m.Raw)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			related := githubRelatedContext(data, m)
			f := correlate.BuildFinding(host, runID, proc, ctx, m, "static_file", nil, []string{"static_extraction"}, related)
		if err := w.WriteFinding(f); err != nil {
			return err
		}
		*findings++
	}
	return nil
}

func memoryScan(w *output.Writer, host, runID string, proc collect.Process, ctx correlate.Context, seen map[string]struct{}, findings *int) error {
	return collect.ScanProcessMemory(proc.PID, func(region collect.MemoryRegion, data []byte) error {
		for _, m := range detect.ScanBytes(data, 8) {
			key := fmt.Sprintf("%d:%x:%s", proc.PID, region.Base, detect.Digest(m.Raw))
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			mem := &output.MemoryInfo{
				RegionType: region.RegionType,
				Protection: region.Protection,
				Unbacked:   region.Unbacked,
				Base:       region.Base,
				Size:       region.Size,
			}
			related := githubRelatedContext(data, m)
			f := correlate.BuildFinding(host, runID, proc, ctx, m, "dynamic_memory", mem, []string{"memory_scan"}, related)
			if err := w.WriteFinding(f); err != nil {
				return err
			}
			*findings++
		}
		return nil
	})
}

func scanExtraPaths(w *output.Writer, host, runID string, paths []string, seen map[string]struct{}, findings *int) error {
	expanded, err := collect.ExpandScanPaths(paths)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "static-scanning %d extra paths\n", len(expanded))
	proc := collect.Process{
		Name:         "scan-path",
		Path:         "",
		SignerStatus: "external_path",
	}
	ctx := correlate.Context{}
	for _, path := range expanded {
		proc.Path = path
		data, err := collect.ReadFileForScan(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "skip %s: %v\n", path, err)
			continue
		}
		for _, m := range detect.ScanBytes(data, 32) {
			key := path + ":" + detect.Digest(m.Raw)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			related := githubRelatedContext(data, m)
			f := correlate.BuildFinding(host, runID, proc, ctx, m, "static_file", nil, []string{"scan_path", "static_extraction"}, related)
			if err := w.WriteFinding(f); err != nil {
				return err
			}
			*findings++
		}
	}
	return nil
}

func githubRelatedContext(data []byte, m detect.Match) []string {
	if m.Platform != "github" || m.CredType != "pat" {
		return nil
	}
	return detect.GitHubRepoHintsNearby(data, m.Offset)
}

func writeSummary(w *output.Writer, host string, opts cli.HuntOptions, scanned, findings, timelineCount int, partial bool, errs, skipped []string, start time.Time) {
	_ = w.WriteSummary(output.RunSummary{
		RunID:               opts.RunID,
		Host:                host,
		Profile:             opts.Profile,
		ProcessesScanned:    scanned,
		FindingsCount:       findings,
		TimelineCount:       timelineCount,
		PartialFailure:      partial,
		SkippedCapabilities: skipped,
		Errors:              errs,
		DurationMs:          time.Since(start).Milliseconds(),
	})
}
