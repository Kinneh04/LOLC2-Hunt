//go:build windows

package hunt

import (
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
		} else if isC2CarrierHost(p.Name, p.Path) {
			pri = 5
		} else if isBrowserOrGitHost(p.Name, p.Path) {
			pri = 10
		} else if strings.EqualFold(p.Name, "explorer.exe") {
			pri = 15
		} else if isNoiseHost(p.Name) {
			pri = 200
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

func moduleFindingPIDs(findings []output.ModuleFinding) map[int]struct{} {
	out := map[int]struct{}{}
	for _, row := range findings {
		if row.Process.PID > 0 {
			out[row.Process.PID] = struct{}{}
		}
	}
	return out
}
