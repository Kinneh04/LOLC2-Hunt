//go:build windows

package hunt

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"cleanroom/lolc2-hunt/internal/output"
	"golang.org/x/sys/windows"
)

const maxStaticModuleBytes = 16 * 1024 * 1024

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

func scanProcessModules(runID, host string, proc output.ProcessInfo, recentCutoff time.Time) (
	[]output.ModuleFinding, []output.CredentialFinding, []RecoveredSecret,
) {
	mods, err := enumerateProcessModules(uint32(proc.PID))
	if err != nil {
		return nil, nil, nil
	}
	seen := map[string]struct{}{}
	var findings []output.ModuleFinding
	var creds []output.CredentialFinding
	var secrets []RecoveredSecret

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

		signed, signer := true, "skipped_vendor_runtime"
		if shouldCheckAuthenticode(path) {
			signed, signer = cachedAuthenticodeSigned(path)
		}
		var modTime time.Time
		if st, err := os.Stat(path); err == nil {
			modTime = st.ModTime()
		}

		signals := analyzeModule(proc.Name, proc.Path, path, signed, modTime, recentCutoff)
		var modCreds []output.CredentialFinding
		var modSecrets []RecoveredSecret
		staticN := 0
		if shouldStaticScanModule(proc.Path, path, signals) {
			modCreds, modSecrets, staticN = cachedStaticCredentials(runID, host, proc, path)
		}
		if staticN == 0 && !signed && (isVendorInstallTree(path) || isBrowserOrGitHost(proc.Name, proc.Path)) {
			if !isLargeBenignRuntimeModule(proc.Name, path) {
				signals = append(signals, "unsigned_module_zero_static_credentials")
			}
		}
		if staticN > 0 {
			signals = append(signals, "static_credentials_on_loaded_module")
			creds = append(creds, modCreds...)
			secrets = append(secrets, modSecrets...)
		}
		if len(signals) == 0 {
			continue
		}
		if !moduleFindingWorthEmitting(proc.Name, path, signals, staticN) {
			continue
		}

		procOut := proc
		procOut.CommandLine = ""

		findings = append(findings, output.ModuleFinding{
			SchemaVersion: output.SchemaVersion,
			RecordType:    "module_finding",
			RunID:         runID,
			Host:          host,
			Process:       procOut,
			Module: output.ModuleInfo{
				Name:            filepath.Base(path),
				Path:            path,
				SignerStatus:    signer,
				Signed:          signed,
				ModifiedUTC:     modTime.UTC().Format(time.RFC3339),
				SizeBytes:       moduleSize(path),
				StaticCredCount: staticN,
			},
			Signals: signals,
		})
	}
	return findings, creds, secrets
}

func moduleWorthInspecting(procName, procPath, modulePath string) bool {
	if isOSModulePath(modulePath) {
		return false
	}
	if isPythonHostName(procName) && isPythonStdlibModule(modulePath) {
		base := strings.ToLower(filepath.Base(modulePath))
		if _, hijack := hijackBaseNames[base]; !hijack {
			return false
		}
	}
	if isDiscordNativeAddon(modulePath) || isLargeBenignRuntimeModule(procName, modulePath) {
		return false
	}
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
		return true
	}
	return moduleColocatedOrForeign(procName, procPath, modulePath)
}

// moduleColocatedOrForeign: Discord/browser C2 is usually a DLL beside the host EXE, not every System32 import.
func moduleColocatedOrForeign(procName, procPath, modulePath string) bool {
	imgDir := hostImageDir(procPath)
	modDir := strings.ToLower(filepath.Clean(filepath.Dir(modulePath)))
	if imgDir != "" && modDir == imgDir {
		return true
	}
	if isBrowserOrGitHost(procName, procPath) || isC2CarrierHost(procName, procPath) || isHighPriorityHost(procName, procPath) {
		if isUserWritablePath(modulePath) {
			return true
		}
		if isVendorInstallTree(modulePath) {
			return false
		}
		base := strings.ToLower(filepath.Base(modulePath))
		if _, hijack := hijackBaseNames[base]; hijack {
			return true
		}
	}
	return false
}

func shouldStaticScanModule(procPath, modulePath string, signals []string) bool {
	base := strings.ToLower(filepath.Base(modulePath))
	_, hijack := hijackBaseNames[base]
	if !hijack {
		if sz := moduleSize(modulePath); sz > 4*1024*1024 && (isVendorInstallTree(modulePath) || isDiscordRuntimeModule(modulePath)) {
			return false
		}
	}
	if len(signals) > 0 {
		return true
	}
	imgDir := hostImageDir(procPath)
	modDir := strings.ToLower(filepath.Clean(filepath.Dir(modulePath)))
	return imgDir != "" && modDir == imgDir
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
	recentCutoff time.Time,
) ([]output.ModuleFinding, int, []output.CredentialFinding, []RecoveredSecret) {
	var selected []output.ProcessInfo
	perImage := map[string]int{}
	for _, proc := range procs {
		if proc.PID <= 4 {
			continue
		}
		if !shouldModuleScanProcess(proc.Name, proc.Path) {
			continue
		}
		img := imageKey(proc.Name, proc.Path)
		if !shouldModuleScanProcessCount(proc.Name, perImage[img]) {
			continue
		}
		perImage[img]++
		selected = append(selected, proc)
	}

	type procResult struct {
		mods    []output.ModuleFinding
		creds   []output.CredentialFinding
		secrets []RecoveredSecret
	}
	results := make([]procResult, len(selected))
	const workers = 4
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for idx, proc := range selected {
		wg.Add(1)
		go func(i int, p output.ProcessInfo) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			m, c, s := scanProcessModules(runID, host, p, recentCutoff)
			results[i] = procResult{mods: m, creds: c, secrets: s}
		}(idx, proc)
	}
	wg.Wait()

	var all []output.ModuleFinding
	var allCreds []output.CredentialFinding
	var allSecrets []RecoveredSecret
	seen := map[string]struct{}{}
	for _, r := range results {
		allCreds = append(allCreds, r.creds...)
		allSecrets = append(allSecrets, r.secrets...)
		for _, row := range r.mods {
			k := strings.ToLower(row.Module.Path) + "|" + row.Process.Path
			if _, ok := seen[k]; ok {
				continue
			}
			seen[k] = struct{}{}
			all = append(all, row)
		}
	}
	return all, len(selected), allCreds, allSecrets
}
