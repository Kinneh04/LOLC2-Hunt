package hunt

import "cleanroom/lolc2-hunt/internal/output"

const minUnbackedExecBytes = 4096

// regionFlagsFromWin32 classifies VirtualQueryEx region type/protect (Windows constants).
func regionFlagsFromWin32(memType, protect uint32) (privateExec bool) {
	const memPrivate = 0x20000
	if memType != memPrivate {
		return false
	}
	const (
		pageExecute           = 0x10
		pageExecuteRead       = 0x20
		pageExecuteReadWrite  = 0x40
		pageExecuteWritecopy  = 0x80
	)
	exec := protect&(pageExecute|pageExecuteRead|pageExecuteReadWrite|pageExecuteWritecopy) != 0
	return exec
}

func skipUnbackedSweep(proc output.ProcessInfo) bool {
	if proc.PID <= 4 {
		return true
	}
	nl := stringsToLower(proc.Name)
	if isBrowserName(nl) {
		return true
	}
	switch nl {
	case "lolc2-hunt.exe", "discord.exe", "node.exe", "powershell.exe", "pwsh.exe":
		return true
	}
	if isBenignDevToolPath(proc.Path) {
		return true
	}
	return false
}

func stringsToLower(s string) string {
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b[i] = c
	}
	return string(b)
}

func stringsEqualFold(a, b string) bool {
	return stringsToLower(a) == stringsToLower(b)
}