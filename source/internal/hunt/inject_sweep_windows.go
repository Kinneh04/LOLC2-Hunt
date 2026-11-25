//go:build windows

package hunt

import (
	"unsafe"

	"cleanroom/lolc2-hunt/internal/output"
	"golang.org/x/sys/windows"
)

const maxSweepRegions = 512

// sweepUnbackedExec returns PIDs with suspicious private executable committed regions.
func sweepUnbackedExec(procs []output.ProcessInfo) map[int]struct{} {
	out := map[int]struct{}{}
	n := 0
	const maxSweepProcs = 40
	for _, p := range processScanOrder(procs) {
		if n >= maxSweepProcs {
			break
		}
		if skipUnbackedSweep(p) {
			continue
		}
		if !sweepWorthProcess(p) {
			continue
		}
		n++
		if processHasUnbackedExec(uint32(p.PID), p.Name) {
			out[p.PID] = struct{}{}
		}
	}
	return out
}

func sweepWorthProcess(p output.ProcessInfo) bool {
	if isScriptHost(p.Name) || isLOLBINOutboundHost(p.Name, p.Path) {
		return true
	}
	if isStandaloneUserEXE(p.Name, p.Path) {
		return true
	}
	if isC2CarrierHost(p.Name, p.Path) || isHighPriorityHost(p.Name, p.Path) {
		return true
	}
	if stringsEqualFold(p.Name, "explorer.exe") {
		return true
	}
	return false
}

func unbackedExecMinSize(procName string) uintptr {
	if isScriptHost(procName) {
		return 64 * 1024
	}
	return uintptr(minUnbackedExecBytes)
}

func processHasUnbackedExec(pid uint32, procName string) bool {
	minSize := unbackedExecMinSize(procName)
	h, err := openProcessForMemory(pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)

	var m windows.MemoryBasicInformation
	addr := uintptr(0)
	scanned := 0
	for scanned < maxSweepRegions {
		err := windows.VirtualQueryEx(h, addr, &m, unsafe.Sizeof(m))
		if err != nil {
			break
		}
		scanned++
		if m.State == windows.MEM_COMMIT && regionFlagsFromWin32(m.Type, m.Protect) {
			if m.RegionSize >= minSize {
				return true
			}
		}
		next := m.BaseAddress + m.RegionSize
		if next <= addr {
			break
		}
		addr = next
	}
	return false
}