package hunt

import "strings"

func isScriptHost(procName string) bool {
	nl := strings.ToLower(strings.TrimSpace(procName))
	switch nl {
	case "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "node.exe":
		return true
	}
	if strings.HasPrefix(nl, "python") && strings.HasSuffix(nl, ".exe") {
		return true
	}
	return false
}

func isLOLBINOutboundHost(name, path string) bool {
	nl := strings.ToLower(strings.TrimSpace(name))
	switch nl {
	case "rundll32.exe", "regsvr32.exe":
		return true
	}
	return isScriptHost(name)
}

func isBenignDevToolPath(path string) bool {
	pl := strings.ToLower(strings.TrimSpace(path))
	for _, frag := range []string{
		`\cursor\`,
		`\microsoft vs code\`,
		`\vector35\binaryninja\`,
		`\vscode-stable-`,
	} {
		if strings.Contains(pl, frag) {
			return true
		}
	}
	return false
}

func isStandaloneUserEXE(name, path string) bool {
	if !strings.HasSuffix(strings.ToLower(name), ".exe") {
		return false
	}
	if isBenignDevToolPath(path) {
		return false
	}
	if isNonStandardBinaryPath(path) {
		return true
	}
	return isUserWritablePath(path)
}