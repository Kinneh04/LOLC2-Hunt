package hunt

import (
	"path/filepath"
	"strings"
	"time"
)

// Common DLL search-order hijack names (generic; not implant-specific).
var hijackBaseNames = map[string]struct{}{
	"version.dll":       {},
	"winmm.dll":         {},
	"wlbsctrl.dll":      {},
	"wpdshserviceobj.dll": {},
	"uxtheme.dll":       {},
	"cryptsp.dll":       {},
	"profapi.dll":       {},
	"chrome_elf.dll":    {},
	"wtsapi32.dll":      {},
}

func isUserWritablePath(path string) bool {
	pl := strings.ToLower(filepath.Clean(path))
	if strings.Contains(pl, `\users\`) {
		return true
	}
	if strings.Contains(pl, `\downloads\`) || strings.Contains(pl, `\appdata\local\temp\`) {
		return true
	}
	if strings.Contains(pl, `\temp\`) && !strings.Contains(pl, `\windows\`) {
		return true
	}
	return false
}

func hostImageDir(procPath string) string {
	procPath = strings.TrimSpace(procPath)
	if procPath == "" {
		return ""
	}
	return strings.ToLower(filepath.Clean(filepath.Dir(procPath)))
}

func isBrowserOrGitHost(procName, procPath string) bool {
	if isBrowserName(strings.ToLower(procName)) {
		return true
	}
	nl := strings.ToLower(procName)
	pl := strings.ToLower(procPath)
	return strings.Contains(nl, "git") || strings.Contains(pl, `\github desktop\`)
}

func isOSModulePath(modulePath string) bool {
	pl := strings.ToLower(filepath.Clean(modulePath))
	return strings.Contains(pl, `\windows\system32\`) ||
		strings.Contains(pl, `\windows\syswow64\`) ||
		strings.Contains(pl, `\windows\winsxs\`)
}

func isVendorInstallTree(modulePath string) bool {
	pl := strings.ToLower(filepath.Clean(modulePath))
	for _, prefix := range []string{
		`\google\chrome\`,
		`\microsoft\edge\`,
		`\mozilla firefox\`,
		`\github desktop\`,
		`\programs\git\`,
		`\program files\git\`,
	} {
		if strings.Contains(pl, prefix) {
			return true
		}
	}
	return false
}

func analyzeModule(procName, procPath, modulePath string, signed bool, modTime time.Time, recentCutoff time.Time) []string {
	var signals []string
	base := strings.ToLower(filepath.Base(modulePath))
	modDir := strings.ToLower(filepath.Clean(filepath.Dir(modulePath)))
	imgDir := hostImageDir(procPath)

	if !signed {
		signals = append(signals, "unsigned_module")
		if isVendorInstallTree(modulePath) {
			signals = append(signals, "unsigned_module_in_vendor_install_tree")
		}
		if imgDir != "" && modDir == imgDir {
			signals = append(signals, "unsigned_module_in_host_image_dir")
		}
	}
	if isUserWritablePath(modulePath) {
		signals = append(signals, "module_in_user_writable_path")
	}
	if _, hijack := hijackBaseNames[base]; hijack {
		if imgDir != "" && modDir == imgDir {
			signals = append(signals, "dll_search_order_hijack_name_in_image_dir")
		}
		if isBrowserOrGitHost(procName, procPath) {
			signals = append(signals, "hijack_name_in_browser_or_git_host")
		}
	}
	if base == "chrome_elf.dll" && strings.Contains(modDir, `\google\chrome\application`) {
		if !signed {
			signals = append(signals, "unsigned_chrome_elf")
		}
	}
	if !modTime.IsZero() && modTime.After(recentCutoff) {
		if !signed || isUserWritablePath(modulePath) || isBrowserOrGitHost(procName, procPath) {
			signals = append(signals, "recent_module_mtime")
		}
	}
	if isBrowserOrGitHost(procName, procPath) && isUserWritablePath(modulePath) {
		signals = append(signals, "foreign_module_in_noisy_host")
	}
	if !signed && imgDir != "" && modDir == imgDir && !modTime.IsZero() && modTime.After(recentCutoff) {
		if _, hijack := hijackBaseNames[base]; !hijack {
			signals = append(signals, "recent_unsigned_colocated_module")
		}
	}
	return signals
}

func shouldModuleScanProcess(name, path string, includeNoiseHosts bool, procFilterMatched, procFilterActive bool) bool {
	if procFilterActive {
		return procFilterMatched
	}
	if procFilterMatched {
		return true
	}
	// Loaded-module review always includes browsers/git (renamed sideloads); memory may still skip noise.
	if isBrowserOrGitHost(name, path) {
		return true
	}
	if isHighPriorityHost(name, path) {
		return true
	}
	if strings.EqualFold(name, "explorer.exe") {
		return true
	}
	if includeNoiseHosts {
		return !isNoiseHost(name)
	}
	return !isNoiseHost(name)
}
