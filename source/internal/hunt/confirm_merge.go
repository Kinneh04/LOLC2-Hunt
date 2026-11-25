package hunt

import (
	"strings"

	"cleanroom/lolc2-hunt/internal/output"
)

func mergeConfirmedPIDs(
	findings []output.ModuleFinding,
	conns []output.ConnectionFinding,
	c2Net map[int]string,
	inject map[int]struct{},
	imageConfirmed map[int]struct{},
	scriptConfirmed map[int]struct{},
) map[int]struct{} {
	out := map[int]struct{}{}

	add := func(pid int) {
		if pid > 4 {
			out[pid] = struct{}{}
		}
	}

	for _, row := range findings {
		if row.Process.PID <= 4 {
			continue
		}
		nl := strings.ToLower(row.Process.Name)
		hasStatic := signalIn(row.Signals, "static_credentials_on_loaded_module")
		if hasStatic {
			add(row.Process.PID)
			continue
		}
		if nl == "dllhost.exe" || nl == "python.exe" || nl == "pythonw.exe" {
			continue
		}
		if !moduleFindingIsConfirmedC2(row.Process.Name, row.Process.Path, row.Signals) {
			continue
		}
		add(row.Process.PID)
	}

	for pid := range inject {
		add(pid)
	}
	for pid := range imageConfirmed {
		add(pid)
	}
	for pid := range scriptConfirmed {
		add(pid)
	}
	for pid := range c2Net {
		add(pid)
	}
	for _, c := range conns {
		if hasSignal(c.Signals, "script_host_outbound_tcp") {
			add(c.Process.PID)
			continue
		}
		if c.PlatformHint != "" && (hasSignal(c.Signals, "suspicious_binary_outbound_tcp") ||
			isStandaloneUserEXE(c.Process.Name, c.Process.Path)) {
			add(c.Process.PID)
		}
	}
	return out
}

func signalIn(signals []string, want string) bool {
	for _, s := range signals {
		if s == want {
			return true
		}
	}
	return false
}

func hasSignal(signals []string, want string) bool {
	return signalIn(signals, want)
}