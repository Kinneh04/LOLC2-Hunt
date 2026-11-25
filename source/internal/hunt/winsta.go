package hunt

import (
	"path/filepath"
	"strconv"
	"strings"

	"cleanroom/lolc2-hunt/internal/output"
)

// WinstaHost is a process that loaded a hijack DLL (such as WINSTA.dll) beside a host binary.
type WinstaHost struct {
	PID     int
	DLLPath string
}

type moduleMemRegion struct {
	base     uintptr
	size     uintptr
	writable bool
}

func orderModuleRegions(regions []moduleMemRegion, budget uintptr) []moduleMemRegion {
	var ordered []moduleMemRegion
	var used uintptr
	for _, writableOnly := range []bool{true, false} {
		for _, r := range regions {
			if r.writable != writableOnly || r.size == 0 {
				continue
			}
			if budget > 0 && used >= budget {
				return ordered
			}
			sz := r.size
			if budget > 0 && used+sz > budget {
				sz = budget - used
			}
			ordered = append(ordered, moduleMemRegion{
				base:     r.base,
				size:     sz,
				writable: r.writable,
			})
			used += sz
		}
	}
	return ordered
}

func isWinstaDLLBase(name string) bool {
	return strings.EqualFold(filepath.Base(name), "winsta.dll")
}

// WinstaHostsFromFindings collects Discord/renderer PIDs that loaded WINSTA.dll.
func WinstaHostsFromFindings(rows []output.ModuleFinding) []WinstaHost {
	seen := map[int]struct{}{}
	var out []WinstaHost
	for _, row := range rows {
		if !isWinstaDLLBase(row.Module.Name) && !isWinstaDLLBase(row.Module.Path) {
			continue
		}
		if row.Process.PID <= 4 {
			continue
		}
		if _, ok := seen[row.Process.PID]; ok {
			continue
		}
		seen[row.Process.PID] = struct{}{}
		out = append(out, WinstaHost{
			PID:     row.Process.PID,
			DLLPath: row.Module.Path,
		})
	}
	return out
}

// HijackModuleHostsFromFindings collects non-OS hijack DLL hosts (WINSTA.dll, cryptbase.dll, version.dll, etc.).
func HijackModuleHostsFromFindings(rows []output.ModuleFinding) []WinstaHost {
	seen := map[string]struct{}{}
	var out []WinstaHost
	for _, row := range rows {
		if row.Process.PID <= 4 || row.Module.Path == "" {
			continue
		}
		if isOSModulePath(row.Module.Path) {
			continue
		}
		if !signalIn(row.Signals, "dll_search_order_hijack_name_in_image_dir") &&
			!signalIn(row.Signals, "hijack_name_in_browser_or_git_host") {
			continue
		}
		k := strings.ToLower(row.Module.Path) + "|" + strconv.Itoa(row.Process.PID)
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, WinstaHost{
			PID:     row.Process.PID,
			DLLPath: row.Module.Path,
		})
	}
	return out
}

func winstaPIDSet(hosts []WinstaHost) map[int]struct{} {
	m := map[int]struct{}{}
	for _, h := range hosts {
		m[h.PID] = struct{}{}
	}
	return m
}

func secretRecoverySource(signals []string) string {
	for _, s := range signals {
		if s == "winsta_dll_image_scan" {
			return s
		}
	}
	return "memory_scan"
}
