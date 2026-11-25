//go:build !windows

package hunt

import "cleanroom/lolc2-hunt/internal/output"

func scanStandaloneExecutables(runID, host string, procs []output.ProcessInfo, c2Net map[int]string) (
	[]output.CredentialFinding, []RecoveredSecret, map[int]struct{},
) {
	return nil, nil, map[int]struct{}{}
}