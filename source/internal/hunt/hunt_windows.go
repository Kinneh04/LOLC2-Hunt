//go:build windows

package hunt

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"
	"unsafe"

	"cleanroom/lolc2-hunt/internal/output"
	"cleanroom/lolc2-hunt/internal/timeline"
	"golang.org/x/sys/windows"
)

type Options struct {
	Mode                    string
	RunID                   string
	Profile                 string
	ScanPathOnly            bool
	ScanPaths               []string
	ProcessRegex               string
	WaitForProcessSec            int
	MemorySampleSec              int
	MemorySampleIntervalSec      int
	MemoryIncludeBrowserHosts    bool
	ScanLoadedModules            bool
	ModuleScanOnly               bool
	ModuleRecentHours            int
	CollectLocalTL               bool
}

type Result struct {
	Findings       []output.CredentialFinding
	ModuleFindings []output.ModuleFinding
	Timeline       []output.CommandTimeline
	Errors         []string
	Procs          int
}

func hostname() string {
	h, err := os.Hostname()
	if err != nil {
		return "unknown"
	}
	return h
}

func scanStaticFile(runID, path string) ([]output.CredentialFinding, error) {
	data, err := ReadFile(path)
	if err != nil {
		return nil, err
	}
	src := ScanSource{
		Path:   path,
		Name:   "scan-path",
		State:  "static_file",
		Signal: []string{"static_file"},
	}
	return FindingsFromBytes(runID, hostname(), src, data), nil
}

func readProcessMemory(pid uint32, maxBytes int) ([]byte, error) {
	h, err := openProcessForMemory(pid)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h)
	var m windows.MemoryBasicInformation
	addr := uintptr(0)
	var buf []byte
	for len(buf) < maxBytes {
		err := windows.VirtualQueryEx(h, addr, &m, unsafe.Sizeof(m))
		if err != nil {
			break
		}
		if m.State == windows.MEM_COMMIT && (m.Protect&windows.PAGE_GUARD) == 0 &&
			(m.Protect&windows.PAGE_NOACCESS) == 0 {
			region := make([]byte, m.RegionSize)
			var read uintptr
			_ = windows.ReadProcessMemory(h, m.BaseAddress, &region[0], m.RegionSize, &read)
			if read > 0 {
				buf = append(buf, region[:read]...)
				if len(buf) > maxBytes {
					buf = buf[:maxBytes]
					break
				}
			}
		}
		next := m.BaseAddress + m.RegionSize
		if next <= addr {
			break
		}
		addr = next
	}
	return buf, nil
}

func processImagePath(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	var size uint32 = 32768
	buf := make([]uint16, size)
	err = windows.QueryFullProcessImageName(h, 0, &buf[0], &size)
	if err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:size])
}

func enumerateProcesses() ([]output.ProcessInfo, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	var out []output.ProcessInfo
	if err := windows.Process32First(snap, &pe); err != nil {
		return nil, err
	}
	for {
		name := windows.UTF16ToString(pe.ExeFile[:])
		path := processImagePath(pe.ProcessID)
		if path == "" {
			path = name
		}
		out = append(out, output.ProcessInfo{
			PID:  int(pe.ProcessID),
			PPID: int(pe.ParentProcessID),
			Name: name,
			Path: path,
		})
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	return out, nil
}

func processMatches(re *regexp.Regexp, name, path string) bool {
	if re.MatchString(name) || re.MatchString(path) {
		return true
	}
	return re.MatchString(strings.ToLower(name)) || re.MatchString(strings.ToLower(path))
}

func memoryLimit(profile string) int {
	switch strings.ToLower(profile) {
	case "quick":
		return 4 * 1024 * 1024
	case "deep":
		return 64 * 1024 * 1024
	default:
		return 16 * 1024 * 1024
	}
}

func Run(opts Options) (Result, error) {
	if err := ValidateMode(opts.Mode); err != nil {
		return Result{}, err
	}
	opts.CollectLocalTL = opts.Mode == "credentials-and-timeline"
	res := Result{}
	host := hostname()

	seen := map[string]struct{}{}

	addFindings := func(f []output.CredentialFinding) {
		for _, row := range f {
			key := row.Credential.SHA256 + row.Process.Path
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			res.Findings = append(res.Findings, row)
		}
	}

	for _, p := range opts.ScanPaths {
		f, err := scanStaticFile(opts.RunID, p)
		if err != nil {
			res.Errors = append(res.Errors, err.Error())
			continue
		}
		addFindings(f)
	}

	if !opts.ScanPathOnly {
		enableDebugPrivilege()
		procs, err := enumerateProcesses()
		if err != nil {
			res.Errors = append(res.Errors, err.Error())
		} else {
			res.Procs = len(procs)
			var procFilter *regexp.Regexp
			if strings.TrimSpace(opts.ProcessRegex) != "" {
				procFilter = regexp.MustCompile(opts.ProcessRegex)
			}
			if procFilter != nil && opts.WaitForProcessSec > 0 {
				deadline := time.Now().Add(time.Duration(opts.WaitForProcessSec) * time.Second)
				for time.Now().Before(deadline) {
					procs, _ = enumerateProcesses()
					for _, proc := range procs {
						if processMatches(procFilter, proc.Name, proc.Path) {
							goto processReady
						}
					}
					time.Sleep(500 * time.Millisecond)
				}
			processReady:
				procs, _ = enumerateProcesses()
			}
			passes, sampleEvery := memoryScanPlan(opts)
			includeNoise := opts.MemoryIncludeBrowserHosts
			if opts.ScanLoadedModules {
				recentH := opts.ModuleRecentHours
				if recentH <= 0 {
					recentH = 168
				}
				recentCutoff := time.Now().Add(-time.Duration(recentH) * time.Hour)
				ordered := processScanOrder(procs)
				res.ModuleFindings = scanLoadedModules(opts.RunID, host, ordered, includeNoise, procFilter, recentCutoff)
			}
			if !opts.ModuleScanOnly {
				for pass := 0; pass < passes; pass++ {
					procs, _ = enumerateProcesses()
					ordered := processScanOrder(procs)
					for _, proc := range ordered {
						if !shouldScanProcess(proc.Name, proc.Path, includeNoise, procFilter) {
							continue
						}
						addFindings(scanProcessMemory(uint32(proc.PID), opts.Profile, opts.RunID, host, proc))
					}
					if hasGitHubPATMemory(res.Findings) {
						break
					}
					if pass+1 < passes {
						time.Sleep(sampleEvery)
					}
				}
			}
		}
	}

	if opts.CollectLocalTL {
		paths := StagingPathsFromEnv()
		for _, p := range paths {
			data, err := os.ReadFile(p)
			if err != nil {
				res.Errors = append(res.Errors, err.Error())
				continue
			}
			lines := strings.Split(string(data), "\n")
			for i, line := range lines {
				row, ok := timeline.ParseStagingLine(line, fmt.Sprintf("%s:%d", p, i+1))
				if !ok {
					continue
				}
				res.Timeline = append(res.Timeline, output.CommandTimeline{
					SchemaVersion: output.SchemaVersion,
					RecordType:    "command_timeline",
					RunID:         opts.RunID,
					Platform:      row.Platform,
					Source:        "local_file",
					ContentMasked: timeline.MaskContent(row.Content),
					ContentSHA256: timeline.HashContent(row.Content),
					ParsedCommand: row.ParsedCommand,
					EvidencePath:  row.EvidencePath,
				})
			}
		}
		if opts.ProcessRegex != "" {
			re := regexp.MustCompile(opts.ProcessRegex)
			procs, _ := enumerateProcesses()
			for _, proc := range procs {
				if !re.MatchString(proc.Name) {
					continue
				}
				data, err := readProcessMemory(uint32(proc.PID), memoryLimit(opts.Profile))
				if err != nil {
					continue
				}
				text := string(data)
				for _, line := range strings.Split(text, "\n") {
					row, ok := timeline.ParseStagingLine(line, proc.Path)
					if !ok {
						continue
					}
					res.Timeline = append(res.Timeline, output.CommandTimeline{
						SchemaVersion: output.SchemaVersion,
						RecordType:    "command_timeline",
						RunID:         opts.RunID,
						Platform:      row.Platform,
						Source:        "dynamic_memory",
						ContentMasked: timeline.MaskContent(row.Content),
						ContentSHA256: timeline.HashContent(row.Content),
						ParsedCommand: row.ParsedCommand,
						EvidencePath:  proc.Path,
					})
				}
			}
		}
	}

	_ = time.Now()
	return res, nil
}
