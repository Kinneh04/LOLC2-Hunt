//go:build windows

package hunt

import (
	"regexp"
	"sort"
	"strings"

	"cleanroom/lolc2-hunt/internal/output"
)

func processScanOrder(procs []output.ProcessInfo) []output.ProcessInfo {
	type ranked struct {
		proc output.ProcessInfo
		pri  int
	}
	var rows []ranked
	for _, p := range procs {
		pri := 50
		if isHighPriorityHost(p.Name, p.Path) {
			pri = 0
		} else if isNoiseHost(p.Name) {
			pri = 200
		} else if strings.EqualFold(p.Name, "explorer.exe") {
			pri = 15
		}
		rows = append(rows, ranked{proc: p, pri: pri})
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].pri != rows[j].pri {
			return rows[i].pri < rows[j].pri
		}
		return rows[i].proc.PID < rows[j].proc.PID
	})
	out := make([]output.ProcessInfo, len(rows))
	for i, r := range rows {
		out[i] = r.proc
	}
	return out
}

func shouldScanProcess(name, path string, includeNoiseHosts bool, procFilter *regexp.Regexp) bool {
	if procFilter != nil {
		return processMatches(procFilter, name, path)
	}
	if !includeNoiseHosts && isNoiseHost(name) {
		return false
	}
	return true
}
