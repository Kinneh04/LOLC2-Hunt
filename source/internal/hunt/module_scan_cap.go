//go:build windows

package hunt

import (
	"strings"
)

// Per-image caps so 14× python.exe does not mean 14 full module walks.
var moduleScanCapPerImage = map[string]int{
	"discord.exe":    4,
	"python.exe":     2,
	"python3.exe":    2,
	"pythonw.exe":    1,
	"chrome.exe":     1,
	"msedge.exe":     1,
	"firefox.exe":    1,
	"brave.exe":      1,
	"telegram.exe":   2,
	"explorer.exe":   1,
}

func imageScanCap(name string) int {
	nl := strings.ToLower(strings.TrimSpace(name))
	if c, ok := moduleScanCapPerImage[nl]; ok {
		return c
	}
	return 1
}

func shouldModuleScanProcessCount(name string, seenForImage int) bool {
	return seenForImage < imageScanCap(name)
}