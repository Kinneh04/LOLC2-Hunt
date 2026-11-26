//go:build windows

package hunt

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"cleanroom/lolc2-hunt/internal/discordapi"
	"cleanroom/lolc2-hunt/internal/githubapi"
	"cleanroom/lolc2-hunt/internal/output"
	"cleanroom/lolc2-hunt/internal/telegramapi"
	"golang.org/x/sys/windows"
)

const (
	// Memory is only for key recovery on already-confirmed C2 hosts.
	maxMemoryTargets     = 10
	maxDiscordMemoryPIDs = 4
	sleepMaskPollPasses  = 6
	autoSampleInterval   = time.Second
	sleepMaskPassBudget  = 16 * 1024 * 1024
	winstaPollPasses     = 40
	winstaPollInterval   = 250 * time.Millisecond
)

func hostname() string {
	h, err := os.Hostname()
	if err != nil {
		return "unknown"
	}
	return h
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

func Run(opts Options) (Result, error) {
	opts.Mode = NormalizeMode(opts.Mode)
	if err := ValidateMode(opts.Mode); err != nil {
		return Result{}, err
	}
	res := Result{}
	host := hostname()
	seen := map[string]struct{}{}
	secretSeen := map[string]struct{}{}
	authCache := map[string]bool{}

	var skipDiscordClientRecover bool
	addFindings := func(f []output.CredentialFinding, secrets []RecoveredSecret) {
		for _, row := range f {
			key := fmt.Sprintf("%d|%s|%s", row.Process.PID, row.Credential.SHA256, row.Credential.State)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			res.Findings = append(res.Findings, row)
		}
		for _, s := range secrets {
			if skipDiscordClientRecover && s.Platform == "discord" && s.CredType == "bot_token" &&
				strings.EqualFold(s.ProcessName, "Discord.exe") && s.Source != "winsta_dll_image_scan" {
				continue
			}
			key := s.Platform + "|" + s.CredType + "|" + s.Value
			if _, ok := secretSeen[key]; ok {
				continue
			}
			secretSeen[key] = struct{}{}
			res.Recovered = append(res.Recovered, s)
		}
	}

	enableDebugPrivilege()
	procs, err := enumerateProcesses()
	if err != nil {
		res.Errors = append(res.Errors, err.Error())
		return res, nil
	}
	selfPID := os.Getpid()
	filteredProcs := procs[:0]
	for _, p := range procs {
		if p.PID == selfPID || strings.EqualFold(p.Name, "lolc2-hunt.exe") {
			continue
		}
		filteredProcs = append(filteredProcs, p)
	}
	procs = filteredProcs
	enrichProcessCommandLines(procs)
	res.Procs = len(procs)

	recentCutoff := time.Now().Add(-168 * time.Hour)
	ordered := processScanOrder(procs)
	moduleStart := time.Now()
	var modProcs int
	var staticCreds []output.CredentialFinding
	var staticSecrets []RecoveredSecret
	res.ModuleFindings, modProcs, staticCreds, staticSecrets = scanLoadedModules(opts.RunID, host, ordered, recentCutoff)
	res.ModuleProcessesScanned = modProcs
	res.ModulePhaseMS = time.Since(moduleStart).Milliseconds()
	addFindings(staticCreds, staticSecrets)

	injectPIDs := sweepUnbackedExec(procs)
	var c2NetPIDs map[int]string
	res.ConnectionFindings, c2NetPIDs = triageOutboundConns(opts.RunID, host, procs)
	imgCreds, imgSecrets, imgConfirm := scanStandaloneExecutables(opts.RunID, host, procs, c2NetPIDs)
	addFindings(imgCreds, imgSecrets)

	scriptCreds, scriptSecrets, scriptConfirm := scanScriptHostArtifacts(opts.RunID, host, procs)
	addFindings(scriptCreds, scriptSecrets)

	confirmed := mergeConfirmedPIDs(res.ModuleFindings, res.ConnectionFindings, c2NetPIDs, injectPIDs, imgConfirm, scriptConfirm)
	winstaHosts := mergeWinstaHosts(res.ModuleFindings, procs)
	winstaByPID := map[int][]WinstaHost{}
	for _, wh := range winstaHosts {
		winstaByPID[wh.PID] = append(winstaByPID[wh.PID], wh)
		confirmed[wh.PID] = struct{}{}
	}
	targets := memoryScanTargets(procs, confirmed, res.ModuleFindings, c2NetPIDs)

	skipDiscordClientRecover = len(winstaHosts) > 0
	if skipDiscordClientRecover {
		filtered := res.Recovered[:0]
		for _, s := range res.Recovered {
			if s.Platform == "discord" && s.CredType == "bot_token" &&
				strings.EqualFold(s.ProcessName, "Discord.exe") && s.Source != "winsta_dll_image_scan" {
				continue
			}
			filtered = append(filtered, s)
		}
		res.Recovered = filtered
	}

	wantHistory := strings.EqualFold(opts.Mode, "api-key-and-history")
	totalPasses := 1 + sleepMaskPollPasses
	memoryStart := time.Now()
	byPID := map[int]output.ProcessInfo{}
	for _, p := range procs {
		byPID[p.PID] = p
	}
	if len(winstaHosts) > 0 {
		passes := winstaPollPasses
		activeHosts := winstaHosts
		for pass := 0; pass < passes; pass++ {
			if pass > 0 && pass%8 == 0 {
				if fresh, err := enumerateProcesses(); err == nil {
					procs = fresh
					byPID = map[int]output.ProcessInfo{}
					for _, p := range procs {
						byPID[p.PID] = p
					}
					activeHosts = mergeWinstaHosts(res.ModuleFindings, procs)
				}
			}
			scanned := 0
			for _, wh := range activeHosts {
				if hijackHostResolved(wh, activeHosts, res.Recovered, wantHistory, authCache) {
					continue
				}
				proc, ok := byPID[wh.PID]
				if !ok {
					continue
				}
				findings, secrets := scanWinstaDLLMemory(uint32(proc.PID), wh.DLLPath, opts.RunID, host, proc)
				addFindings(findings, secrets)
				res.MemoryProcessScans++
				scanned++
			}
			if allHijackHostsResolved(activeHosts, res.Recovered, wantHistory, authCache) {
				break
			}
			if scanned == 0 && pass%8 != 0 {
				if fresh, err := enumerateProcesses(); err == nil {
					procs = fresh
					byPID = map[int]output.ProcessInfo{}
					for _, p := range procs {
						byPID[p.PID] = p
					}
					activeHosts = mergeWinstaHosts(res.ModuleFindings, procs)
				}
			}
			if pass+1 >= passes {
				break
			}
			time.Sleep(winstaPollInterval)
		}
	}
	for pass := 0; pass < totalPasses; pass++ {
		if pass == 1 || (pass > 1 && pass%4 == 0) {
			if fresh, err := enumerateProcesses(); err == nil {
				procs = fresh
				enrichProcessCommandLines(procs)
				byPID = map[int]output.ProcessInfo{}
				for _, p := range procs {
					byPID[p.PID] = p
				}
			}
		}
		scanPIDs := targets
		budget := uint64(64 * 1024 * 1024)
		if pass > 0 {
			scanPIDs = sleepPollTargetList(targets, byPID, res.Recovered, res.ModuleFindings, c2NetPIDs, injectPIDs, imgConfirm, skipDiscordClientRecover, wantHistory, authCache)
			budget = sleepMaskPassBudget
			if len(scanPIDs) == 0 {
				break
			}
		}
		scannedThisPass := 0
		for _, pid := range scanPIDs {
			proc, ok := byPID[pid]
			if !ok {
				continue
			}
			var findings []output.CredentialFinding
			var secrets []RecoveredSecret
			if whs, winsta := winstaByPID[pid]; winsta {
				if pass == 0 && len(winstaHosts) > 0 {
					continue
				}
				for _, wh := range whs {
					f, s := scanWinstaDLLMemory(uint32(proc.PID), wh.DLLPath, opts.RunID, host, proc)
					findings = append(findings, f...)
					secrets = append(secrets, s...)
				}
			} else if skipDiscordClientRecover && strings.EqualFold(proc.Name, "Discord.exe") {
				continue
			} else {
				if _, isStandalone := imgConfirm[pid]; isStandalone && pass == 0 {
					fImg, sImg := scanWinstaDLLMemory(uint32(proc.PID), proc.Path, opts.RunID, host, proc)
					addFindings(fImg, sImg)
					if pidResolvedForMemoryPollCached(res.Recovered, pid, wantHistory, authCache) {
						res.MemoryProcessScans++
						scannedThisPass++
						continue
					}
				}
				procBudget := budget
				if pass == 0 && isScriptHost(proc.Name) && c2NetPIDs[pid] != "" {
					procBudget = 128 * 1024 * 1024
				}
				findings, secrets = scanProcessMemoryBudget(uint32(proc.PID), opts.RunID, host, proc, procBudget)
			}
			addFindings(findings, secrets)
			res.MemoryProcessScans++
			scannedThisPass++
		}
		if scannedThisPass == 0 || pass+1 >= totalPasses {
			break
		}
		if pass > 0 {
			time.Sleep(autoSampleInterval)
		}
	}
	res.MemoryPhaseMS = time.Since(memoryStart).Milliseconds()

	return res, nil
}

func secretAuthorizedCached(s RecoveredSecret, cache map[string]bool) bool {
	k := s.Platform + "|" + s.CredType + "|" + s.Value
	if cache != nil {
		if ok, hit := cache[k]; hit {
			return ok
		}
	}
	ok := false
	switch {
	case s.Platform == "discord" && s.CredType == "bot_token":
		ok = discordapi.BotTokenAuthorized(s.Value)
	case s.Platform == "telegram" && s.CredType == "bot_token":
		ok = telegramapi.BotTokenAuthorized(s.Value)
	case s.Platform == "github" && s.CredType == "pat":
		ok = githubapi.PATAuthorized(s.Value)
	}
	if cache != nil {
		cache[k] = ok
	}
	return ok
}

func secretResolvedCached(s RecoveredSecret, liveAuth bool, cache map[string]bool) bool {
	if !liveAuth {
		switch {
		case s.Platform == "discord" && s.CredType == "bot_token",
			s.Platform == "telegram" && (s.CredType == "bot_token" || s.CredType == "string_session"),
			s.Platform == "github" && s.CredType == "pat":
			return strings.TrimSpace(s.Value) != ""
		default:
			return false
		}
	}
	return secretAuthorizedCached(s, cache)
}

func hijackHostResolved(wh WinstaHost, activeHosts []WinstaHost, secrets []RecoveredSecret, liveAuth bool, cache map[string]bool) bool {
	if pidResolvedForMemoryPollCached(secrets, wh.PID, liveAuth, cache) {
		return true
	}
	dllKey := strings.ToLower(strings.TrimSpace(wh.DLLPath))
	if dllKey == "" {
		return false
	}
	pidSet := map[int]struct{}{}
	for _, h := range activeHosts {
		if strings.ToLower(strings.TrimSpace(h.DLLPath)) == dllKey {
			pidSet[h.PID] = struct{}{}
		}
	}
	for _, s := range secrets {
		if s.Source != "winsta_dll_image_scan" {
			continue
		}
		if _, ok := pidSet[s.ProcessPID]; ok && secretResolvedCached(s, liveAuth, cache) {
			return true
		}
	}
	return false
}

func allHijackHostsResolved(activeHosts []WinstaHost, secrets []RecoveredSecret, liveAuth bool, cache map[string]bool) bool {
	if len(activeHosts) == 0 {
		return true
	}
	for _, wh := range activeHosts {
		if !hijackHostResolved(wh, activeHosts, secrets, liveAuth, cache) {
			return false
		}
	}
	return true
}

func pidResolvedForMemoryPoll(secrets []RecoveredSecret, pid int) bool {
	return pidResolvedForMemoryPollCached(secrets, pid, true, nil)
}

func pidResolvedForMemoryPollCached(secrets []RecoveredSecret, pid int, liveAuth bool, cache map[string]bool) bool {
	for _, s := range secrets {
		if s.ProcessPID != pid {
			continue
		}
		if secretResolvedCached(s, liveAuth, cache) {
			return true
		}
	}
	return false
}

func isSleepMaskCandidate(pid int, procName string, moduleRows []output.ModuleFinding, c2Net map[int]string, injectPIDs, imgConfirm map[int]struct{}) bool {
	if _, ok := imgConfirm[pid]; ok {
		return true
	}
	if hint, ok := c2Net[pid]; ok && hint != "" {
		if !strings.EqualFold(procName, "Discord.exe") && !strings.EqualFold(procName, "Telegram.exe") {
			return true
		}
	}
	if _, ok := injectPIDs[pid]; ok {
		if isHighPriorityHost(procName, "") || isScriptHost(procName) {
			return true
		}
		if hint, hasNet := c2Net[pid]; hasNet && hint != "" {
			return true
		}
	}
	for _, row := range moduleRows {
		if row.Process.PID != pid {
			continue
		}
		if row.Module.StaticCredCount != 0 {
			continue
		}
		if isOSModulePath(row.Module.Path) {
			continue
		}
		if isWinstaDLLBase(row.Module.Name) || isWinstaDLLBase(row.Module.Path) {
			return true
		}
		for _, s := range row.Signals {
			switch s {
			case "dll_search_order_hijack_name_in_image_dir",
				"hijack_name_in_browser_or_git_host":
				return true
			}
		}
	}
	return false
}

func sleepPollTargetList(
	allTargets []int,
	byPID map[int]output.ProcessInfo,
	secrets []RecoveredSecret,
	moduleRows []output.ModuleFinding,
	c2Net map[int]string,
	injectPIDs, imgConfirm map[int]struct{},
	skipDiscordClient bool,
	liveAuth bool,
	cache map[string]bool,
) []int {
	var out []int
	for _, pid := range allTargets {
		proc := byPID[pid]
		if skipDiscordClient && strings.EqualFold(proc.Name, "Discord.exe") {
			continue
		}
		if pidResolvedForMemoryPollCached(secrets, pid, liveAuth, cache) {
			continue
		}
		if !isSleepMaskCandidate(pid, proc.Name, moduleRows, c2Net, injectPIDs, imgConfirm) {
			continue
		}
		out = append(out, pid)
	}
	return out
}

func hasAuthorizedPullableSecret(secrets []RecoveredSecret) bool {
	return hasAuthorizedPullableSecretCached(secrets, nil)
}

func hasAuthorizedPullableSecretCached(secrets []RecoveredSecret, cache map[string]bool) bool {
	for _, s := range secrets {
		if secretAuthorizedCached(s, cache) {
			return true
		}
	}
	return false
}

func imageKey(name, path string) string {
	base := strings.ToLower(filepath.Base(path))
	if base == "" || base == "." {
		base = strings.ToLower(strings.TrimSpace(name))
	}
	return base
}

func moduleFindingIsConfirmedC2(procName, procPath string, signals []string) bool {
	if signalIn(signals, "static_credentials_on_loaded_module") {
		return true
	}
	if isBrowserName(strings.ToLower(procName)) {
		for _, s := range signals {
			switch s {
			case "dll_search_order_hijack_name_in_image_dir",
				"hijack_name_in_browser_or_git_host",
				"foreign_module_in_noisy_host":
				return true
			}
		}
		return false
	}
	if isLOLC2ImplantHost(procName, procPath) {
		for _, s := range signals {
			switch s {
			case "dll_search_order_hijack_name_in_image_dir",
				"hijack_name_in_browser_or_git_host",
				"unsigned_module_in_host_image_dir",
				"recent_unsigned_colocated_module":
				return true
			}
		}
		return false
	}
	if isHighPriorityHost(procName, procPath) {
		for _, s := range signals {
			switch s {
			case "dll_search_order_hijack_name_in_image_dir",
				"unsigned_module_in_host_image_dir",
				"recent_unsigned_colocated_module",
				"module_in_user_writable_path":
				return true
			}
		}
	}
	return false
}

func isLOLC2ImplantHost(name, path string) bool {
	nl := strings.ToLower(strings.TrimSpace(name))
	pl := strings.ToLower(path)
	return strings.Contains(nl, "discord") || strings.Contains(pl, "discord") ||
		strings.Contains(nl, "telegram") || strings.Contains(pl, "telegram")
}

func hasDiscordConfirmed(confirmed map[int]struct{}, procs []output.ProcessInfo) bool {
	for _, p := range procs {
		if _, ok := confirmed[p.PID]; !ok {
			continue
		}
		if strings.EqualFold(p.Name, "Discord.exe") {
			return true
		}
	}
	return false
}

func implantPriorityPIDs(findings []output.ModuleFinding) []int {
	var pri []int
	seen := map[int]struct{}{}
	for _, row := range findings {
		if row.Process.PID <= 4 {
			continue
		}
		for _, s := range row.Signals {
			if s != "static_credentials_on_loaded_module" {
				continue
			}
			if _, ok := seen[row.Process.PID]; ok {
				break
			}
			seen[row.Process.PID] = struct{}{}
			pri = append(pri, row.Process.PID)
			break
		}
	}
	return pri
}

// memoryScanTargets memory-scans only confirmed C2 hosts.
func memoryScanTargets(procs []output.ProcessInfo, confirmed map[int]struct{}, moduleRows []output.ModuleFinding, c2NetPIDs map[int]string) []int {
	seenPID := map[int]struct{}{}
	seenImage := map[string]struct{}{}
	var out []int
	add := func(pid int, dedupeImage bool) {
		if pid <= 4 || len(out) >= maxMemoryTargets {
			return
		}
		if _, ok := seenPID[pid]; ok {
			return
		}
		var proc output.ProcessInfo
		for _, p := range procs {
			if p.PID == pid {
				proc = p
				break
			}
		}
		if dedupeImage {
			img := imageKey(proc.Name, proc.Path)
			if img != "" {
				if _, ok := seenImage[img]; ok {
					return
				}
				seenImage[img] = struct{}{}
			}
		}
		seenPID[pid] = struct{}{}
		out = append(out, pid)
	}

	for _, pid := range implantPriorityPIDs(moduleRows) {
		if _, ok := confirmed[pid]; !ok {
			continue
		}
		add(pid, false)
	}

	ordered := processScanOrder(procs)
	for _, p := range ordered {
		if len(out) >= maxMemoryTargets {
			break
		}
		if _, ok := confirmed[p.PID]; !ok {
			continue
		}
		if strings.EqualFold(p.Name, "Discord.exe") {
			continue
		}
		if c2NetPIDs[p.PID] == "" {
			continue
		}
		add(p.PID, false)
	}

	discordN := 0
	for _, p := range ordered {
		if _, ok := confirmed[p.PID]; !ok {
			continue
		}
		if !strings.EqualFold(p.Name, "Discord.exe") {
			continue
		}
		if discordN >= maxDiscordMemoryPIDs {
			break
		}
		add(p.PID, false)
		discordN++
	}
	for _, p := range ordered {
		if len(out) >= maxMemoryTargets {
			break
		}
		if _, ok := confirmed[p.PID]; !ok {
			continue
		}
		if strings.EqualFold(p.Name, "Discord.exe") {
			continue
		}
		add(p.PID, true)
	}
	return out
}
