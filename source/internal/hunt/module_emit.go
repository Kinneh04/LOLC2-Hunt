package hunt

import (
	"path/filepath"
	"strings"
)

func isDiscordNativeAddon(modulePath string) bool {
	pl := strings.ToLower(filepath.Clean(modulePath))
	if !strings.Contains(pl, `\discord\app-`) || !strings.Contains(pl, `\modules\`) {
		return false
	}
	if strings.HasSuffix(pl, `.node`) {
		return true
	}
	if strings.HasSuffix(pl, `.dll`) {
		base := filepath.Base(pl)
		_, hijack := hijackBaseNames[base]
		return !hijack
	}
	return false
}

func isDiscordRuntimeModule(modulePath string) bool {
	pl := strings.ToLower(filepath.Clean(modulePath))
	return strings.Contains(pl, `\discord\app-`)
}

var knownElectronRuntimeDLLs = map[string]struct{}{
	"ffmpeg.dll":        {},
	"d3dcompiler_47.dll": {},
	"libglesv2.dll":     {},
	"libegl.dll":        {},
	"vk_swiftshader.dll": {},
	"dxil.dll":          {},
	"dxcompiler.dll":    {},
	"vulkan-1.dll":      {},
}

func isLargeBenignRuntimeModule(procName, modulePath string) bool {
	base := strings.ToLower(filepath.Base(modulePath))
	if _, hijack := hijackBaseNames[base]; hijack {
		return false
	}
	if isDiscordNativeAddon(modulePath) {
		return true
	}
	if isDiscordRuntimeModule(modulePath) {
		if _, ok := knownElectronRuntimeDLLs[base]; ok {
			return true
		}
	}
	if strings.EqualFold(base, strings.ToLower(strings.TrimSpace(procName))) &&
		(isBrowserOrGitHost(procName, "") || isDiscordRuntimeModule(modulePath) || strings.HasSuffix(strings.ToLower(filepath.Clean(modulePath)), `\windows\explorer.exe`)) {
		return true
	}
	return isVendorInstallTree(modulePath) && !isUserWritablePath(modulePath)
}

func moduleFindingWorthEmitting(procName, modulePath string, signals []string, staticN int) bool {
	if staticN > 0 {
		return true
	}
	for _, s := range signals {
		switch s {
		case "dll_search_order_hijack_name_in_image_dir",
			"hijack_name_in_browser_or_git_host",
			"static_credentials_on_loaded_module",
			"foreign_module_in_noisy_host":
			return true
		}
	}
	if isPythonHostName(procName) {
		return false
	}
	if isLargeBenignRuntimeModule(procName, modulePath) {
		return false
	}
	if isDiscordRuntimeModule(modulePath) && !isUserWritablePath(modulePath) {
		return false
	}
	return len(signals) > 0
}
