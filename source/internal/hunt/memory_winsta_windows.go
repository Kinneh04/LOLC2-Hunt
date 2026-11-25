//go:build windows

package hunt

import (
	"path/filepath"
	"strconv"
	"strings"
	"unsafe"

	"cleanroom/lolc2-hunt/internal/detect"
	"cleanroom/lolc2-hunt/internal/output"
	"golang.org/x/sys/windows"
)

const (
	winstaDLLMaxRead   = 16 * 1024 * 1024
	winstaRegionChunk  = 2 * 1024 * 1024
)

// moduleBaseSize looks up PE base from the toolhelp snapshot (exact path or base-name match).
func moduleBaseSize(pid uint32, modPathWant string) (uintptr, uint32, bool) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPMODULE|windows.TH32CS_SNAPMODULE32, pid)
	if err != nil {
		return 0, 0, false
	}
	defer windows.CloseHandle(snap)
	var me windows.ModuleEntry32
	me.Size = uint32(unsafe.Sizeof(me))
	if err := windows.Module32First(snap, &me); err != nil {
		return 0, 0, false
	}
	wantPath := strings.ToLower(strings.TrimSpace(modPathWant))
	wantBase := strings.ToLower(filepath.Base(wantPath))
	if wantBase == "" || wantBase == "." {
		wantBase = "winsta.dll"
	}
	for {
		modName := strings.ToLower(windows.UTF16ToString(me.Module[:]))
		modPath := strings.ToLower(windows.UTF16ToString(me.ExePath[:]))
		if modName == wantBase || strings.ToLower(filepath.Base(modPath)) == wantBase {
			if wantPath == "" || modPath == wantPath || !isOSModulePath(modPath) {
				return me.ModBaseAddr, me.ModBaseSize, true
			}
		}
		if err := windows.Module32Next(snap, &me); err != nil {
			break
		}
	}
	return 0, 0, false
}

func collectModuleRegions(h windows.Handle, base uintptr, size uint32, budget uintptr) []moduleMemRegion {
	if base == 0 || size == 0 {
		return nil
	}
	end := base + uintptr(size)
	if end <= base {
		return nil
	}
	var raw []moduleMemRegion
	var m windows.MemoryBasicInformation
	addr := base
	const writeMask = windows.PAGE_READWRITE | windows.PAGE_WRITECOPY |
		windows.PAGE_EXECUTE_READWRITE | windows.PAGE_EXECUTE_WRITECOPY
	for addr < end {
		if err := windows.VirtualQueryEx(h, addr, &m, unsafe.Sizeof(m)); err != nil {
			break
		}
		next := m.BaseAddress + m.RegionSize
		if next <= addr {
			break
		}
		if m.State == windows.MEM_COMMIT &&
			(m.Protect&windows.PAGE_GUARD) == 0 &&
			(m.Protect&windows.PAGE_NOACCESS) == 0 {
			rStart := m.BaseAddress
			if rStart < base {
				rStart = base
			}
			rEnd := next
			if rEnd > end {
				rEnd = end
			}
			if rEnd > rStart {
				raw = append(raw, moduleMemRegion{
					base:     rStart,
					size:     rEnd - rStart,
					writable: (m.Protect & writeMask) != 0,
				})
			}
		}
		addr = next
		if len(raw) > 512 {
			break
		}
	}
	return orderModuleRegions(raw, budget)
}

// scanWinstaDLLMemory walks committed readable PE regions of the hijack DLL (or main EXE)
// up to 16 MB, prioritizing writable sections (.data/.bss) before .rdata, and runs
// plaintext + universal 1-byte XOR sleep-mask recovery.
func scanWinstaDLLMemory(pid uint32, modPath string, runID, host string, proc output.ProcessInfo) (
	[]output.CredentialFinding, []RecoveredSecret,
) {
	if modPath == "" {
		modPath = proc.Path
	}
	base, size, ok := moduleBaseSize(pid, modPath)
	if !ok || base == 0 || size == 0 {
		return nil, nil
	}
	h, err := openProcessForMemory(pid)
	if err != nil {
		return nil, nil
	}
	defer windows.CloseHandle(h)

	regions := collectModuleRegions(h, base, size, winstaDLLMaxRead)
	if len(regions) == 0 {
		fallbackSz := uintptr(size)
		if fallbackSz > winstaDLLMaxRead {
			fallbackSz = winstaDLLMaxRead
		}
		regions = []moduleMemRegion{{base: base, size: fallbackSz, writable: true}}
	}

	src := ScanSource{
		Path:   modPath,
		PID:    proc.PID,
		PPID:   proc.PPID,
		Name:   proc.Name,
		State:  "dynamic_memory",
		Signal: []string{"winsta_dll_image_scan", "process_memory"},
	}

	seenSHA := map[string]struct{}{}
	secretSeen := map[string]struct{}{}
	var creds []output.CredentialFinding
	var secrets []RecoveredSecret

	for _, r := range regions {
		var off uintptr
		for off < r.size {
			take := r.size - off
			if take > winstaRegionChunk {
				take = winstaRegionChunk
			}
			chunk := make([]byte, take)
			var n uintptr
			if err := windows.ReadProcessMemory(h, r.base+off, &chunk[0], take, &n); err != nil || n == 0 {
				off += take
				continue
			}
			buf := chunk[:n]
			rowBatch, secBatch, _ := FindingsFromBytesWithSource(runID, host, src, buf, "winsta_dll_image_scan")
			for _, row := range rowBatch {
				if _, dup := seenSHA[row.Credential.SHA256]; dup {
					continue
				}
				seenSHA[row.Credential.SHA256] = struct{}{}
				creds = append(creds, row)
			}
			for _, s := range secBatch {
				sk := s.Platform + "|" + s.CredType + "|" + s.Value
				if _, dup := secretSeen[sk]; dup {
					continue
				}
				secretSeen[sk] = struct{}{}
				secrets = append(secrets, s)
			}
			for _, m := range detect.ScanSleepMaskXOR(buf) {
				sha := detect.SHA256Hex(m.Value)
				if _, dup := seenSHA[sha]; !dup {
					seenSHA[sha] = struct{}{}
					creds = append(creds, output.CredentialFinding{
						SchemaVersion: output.SchemaVersion,
						RecordType:    "credential_finding",
						RunID:         runID,
						Host:          host,
						Process:       proc,
						Credential: output.Credential{
							Platform:    m.Platform,
							CredType:    m.CredType,
							State:       "dynamic_memory",
							MaskedValue: m.Value,
							SHA256:      sha,
						},
						Signals: appendContextSignals(src.Signal, proc.Name, m.Platform),
					})
				}
				if sec := maybeRecoverSecret(m.Platform, m.CredType, m.Value, m.RelatedContext, proc.Name, proc.PID, "winsta_dll_image_scan"); sec != nil {
					sk := sec.Platform + "|" + sec.CredType + "|" + sec.Value
					if _, dup := secretSeen[sk]; !dup {
						secretSeen[sk] = struct{}{}
						secrets = append(secrets, *sec)
					}
				}
			}
			if n < take {
				break
			}
			if off+take < r.size && take > 256 {
				off += take - 256
			} else {
				off += take
			}
		}
	}
	return creds, secrets
}

func isHijackHostCandidate(p output.ProcessInfo) bool {
	if p.PID <= 4 {
		return false
	}
	if strings.EqualFold(p.Name, "lolc2-hunt.exe") {
		return false
	}
	return strings.EqualFold(p.Name, "Discord.exe") ||
		isBrowserOrGitHost(p.Name, p.Path) ||
		isC2CarrierHost(p.Name, p.Path) ||
		isHighPriorityHost(p.Name, p.Path) ||
		isScriptHost(p.Name)
}

// discoverWinstaHostsLive finds every C2-capable host PID currently loading a non-OS hijack DLL.
func discoverWinstaHostsLive(procs []output.ProcessInfo) []WinstaHost {
	var out []WinstaHost
	seen := map[string]struct{}{}
	for _, p := range procs {
		if !isHijackHostCandidate(p) {
			continue
		}
		snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPMODULE|windows.TH32CS_SNAPMODULE32, uint32(p.PID))
		if err != nil {
			continue
		}
		var me windows.ModuleEntry32
		me.Size = uint32(unsafe.Sizeof(me))
		if err := windows.Module32First(snap, &me); err != nil {
			windows.CloseHandle(snap)
			continue
		}
		for {
			name := strings.ToLower(windows.UTF16ToString(me.Module[:]))
			path := windows.UTF16ToString(me.ExePath[:])
			if _, hijack := hijackBaseNames[name]; hijack && !isOSModulePath(path) {
				k := strings.ToLower(path) + "|" + strconv.Itoa(p.PID)
				if _, ok := seen[k]; !ok {
					seen[k] = struct{}{}
					out = append(out, WinstaHost{PID: p.PID, DLLPath: path})
				}
			}
			if err := windows.Module32Next(snap, &me); err != nil {
				break
			}
		}
		windows.CloseHandle(snap)
	}
	return out
}

func mergeWinstaHosts(rows []output.ModuleFinding, procs []output.ProcessInfo) []WinstaHost {
	byKey := map[string]WinstaHost{}
	for _, h := range HijackModuleHostsFromFindings(rows) {
		byKey[strings.ToLower(h.DLLPath)+"|"+strconv.Itoa(h.PID)] = h
	}
	for _, h := range WinstaHostsFromFindings(rows) {
		k := strings.ToLower(h.DLLPath) + "|" + strconv.Itoa(h.PID)
		if _, ok := byKey[k]; !ok {
			byKey[k] = h
		}
	}
	for _, h := range discoverWinstaHostsLive(procs) {
		k := strings.ToLower(h.DLLPath) + "|" + strconv.Itoa(h.PID)
		if _, ok := byKey[k]; !ok {
			byKey[k] = h
		}
	}
	out := make([]WinstaHost, 0, len(byKey))
	for _, h := range byKey {
		out = append(out, h)
	}
	return out
}
