//go:build !windows

package hunt

import "cleanroom/lolc2-hunt/internal/output"

func loadDNSCache() map[string]string {
	return map[string]string{}
}

func triageOutboundConns(runID, host string, procs []output.ProcessInfo) ([]output.ConnectionFinding, map[int]string) {
	return nil, nil
}