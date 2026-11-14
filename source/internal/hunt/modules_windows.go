//go:build windows

package hunt

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unsafe"

	"cleanroom/lolc2-hunt/internal/output"
	"golang.org/x/sys/windows"
)

type moduleEntry struct {
	Name string
	Path string
}

func enumerateProcessModules(pid uint32) ([]moduleEntry, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPMODULE|windows.TH32CS_SNAPMODULE32, pid)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)
	var me windows.ModuleEntry32
	me.Size = uint32(unsafe.Sizeof(me))
	if err := windows.Module32First(snap, &me); err != nil {
		return nil, err
	}
	var out []moduleEntry
	for {
		name := windows.UTF16ToString(me.Module[:])
		path := windows.UTF16ToString(me.ExePath[:])
		if path == "" {
			path = name
		}
		out = append(out, moduleEntry{Name: name, Path: path})
		if err := windows.Module32Next(snap, &me); err != nil {
			break
		}
	}
	return out, nil
}

func scanProcessModules(runID, host string, proc output.ProcessInfo, recentCutoff time.Time) []output.ModuleFinding {
	mods, err := enumerateProcessModules(uint32(proc.PID))
	if err != nil {
		return nil
	}
	seen := map[string]struct{}{}
	var findings []output.ModuleFinding

	for _, m := range mods {
		path := strings.TrimSpace(m.Path)
		if path == "" {
			continue
		}
		key := strings.ToLower(path)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}

		if !moduleWorthInspecting(proc.Name, proc.Path, path) {
			continue
		}

		signed, signer := cachedAuthenticodeSigned(path)
		var modTime time.Time
		if st, err := os.Stat(path); err == nil {
			modTime = st.ModTime()
		}

		signals := analyzeModule(proc.Name, proc.Path, path, signed, modTime, recentCutoff)
		staticN := cachedStaticCredentialCount(runID, host, proc, path)
		if staticN == 0 && !signed && (isVendorInstallTree(path) || isBrowserOrGitHost(proc.Name, proc.Path)) {
			signals = append(signals, "unsigned_module_zero_static_credentials")
		}
		if staticN > 0 {
			signals = append(signals, "static_credentials_on_loaded_module")
		}
		if len(signals) == 0 {
			continue
		}

		findings = append(findings, output.ModuleFinding{
			SchemaVersion: output.SchemaVersion,
			RecordType:    "module_finding",
			RunID:         runID,
			Host:          host,
			Process:       proc,
			Module: output.ModuleInfo{
				Name:         filepath.Base(path),
				Path:         path,
				SignerStatus: signer,
				Signed:       signed,
				ModifiedUTC:  modTime.UTC().Format(time.RFC3339),
				SizeBytes:       moduleSize(path),
				StaticCredCount: staticN,
			},
			Signals: signals,
		})
	}
	return findings
}

func staticCredentialCount(runID, host string, proc output.ProcessInfo, modulePath string) int {
	data, err := ReadFile(modulePath)
	if err != nil {
		return 0
	}
	src := ScanSource{
		Path:  modulePath,
		PID:   proc.PID,
		PPID:  proc.PPID,
		Name:  proc.Name,
		State: "static_file",
		Signal: []string{
			"loaded_module_static_scan",
		},
	}
	return len(FindingsFromBytes(runID, host, src, data))
}

func moduleWorthInspecting(procName, procPath, modulePath string) bool {
	if isUserWritablePath(modulePath) {
		return true
	}
	base := strings.ToLower(filepath.Base(modulePath))
	if _, hijack := hijackBaseNames[base]; hijack {
		imgDir := hostImageDir(procPath)
		modDir := strings.ToLower(filepath.Clean(filepath.Dir(modulePath)))
		if imgDir != "" && modDir == imgDir {
			return true
		}
		if isOSModulePath(modulePath) {
			return false
		}
		return true
	}
	if isOSModulePath(modulePath) {
		return false
	}
	if isBrowserOrGitHost(procName, procPath) {
		return true
	}
	return isHighPriorityHost(procName, procPath)
}

func moduleSize(path string) int64 {
	st, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return st.Size()
}

func scanLoadedModules(
	runID, host string,
	procs []output.ProcessInfo,
	includeNoiseHosts bool,
	procFilter *regexp.Regexp,
	recentCutoff time.Time,
) []output.ModuleFinding {
	var all []output.ModuleFinding
	seen := map[string]struct{}{}
	filterActive := procFilter != nil
	for _, proc := range procs {
		matched := filterActive && processMatches(procFilter, proc.Name, proc.Path)
		if !shouldModuleScanProcess(proc.Name, proc.Path, includeNoiseHosts, matched, filterActive) {
			continue
		}
		for _, row := range scanProcessModules(runID, host, proc, recentCutoff) {
			k := strings.ToLower(row.Module.Path) + "|" + row.Process.Path
			if _, ok := seen[k]; ok {
				continue
			}
			seen[k] = struct{}{}
			all = append(all, row)
		}
	}
	return all
}
