//go:build !windows

package hunt

import "cleanroom/lolc2-hunt/internal/output"

func sweepUnbackedExec(procs []output.ProcessInfo) map[int]struct{} {
	return map[int]struct{}{}
}