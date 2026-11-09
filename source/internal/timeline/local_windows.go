//go:build windows

package timeline

import (
	"os"
	"path/filepath"
	"strings"

	"lolc2-hunt/internal/collect"
)

// DefaultTimelineProcessRegex limits memory timeline scans to typical script hosts and packers.
// Override with hunt --timeline-process-regex to match a specific implant process name or path.
const DefaultTimelineProcessRegex = `(?i)(python|w?python\d*|pyinstaller|pwsh|powershell|cmd|node|java|go|rust|dotnet|csc|vbc)`

// LocalStagingPaths are heuristic paths seen in some LOLC2 staging layouts (e.g. Cerberos-style).
// Operators may replace entirely via --timeline-staging or skip files via --timeline-memory-only.
func LocalStagingPaths() []string {
	var paths []string
	drive := os.Getenv("SystemDrive")
	if drive == "" {
		drive = `C:`
	}
	configDir := filepath.Join(drive+`\`, `.config`)
	paths = append(paths,
		filepath.Join(configDir, `FileCmd.txt`),
		filepath.Join(configDir, `FileHistory.txt`),
		filepath.Join(configDir, `Clipboard.txt`),
		filepath.Join(configDir, `Chrome`, `ChromeCred.txt`),
		filepath.Join(configDir, `wifipw.txt`),
		filepath.Join(configDir, `runningproc.txt`),
	)
	if tmp := os.Getenv("TEMP"); tmp != "" {
		paths = append(paths,
			filepath.Join(tmp, `output.txt`),
			filepath.Join(tmp, `list.txt`),
			filepath.Join(tmp, `passwords.txt`),
			filepath.Join(tmp, `history.txt`),
		)
	}
	return paths
}

func stagingPathsOrDefault(extra []string) []string {
	if len(extra) > 0 {
		return extra
	}
	return LocalStagingPaths()
}

func CollectLocalFiles(platform string, paths []string) []Candidate {
	var all []Candidate
	for _, p := range stagingPathsOrDefault(paths) {
		data, err := collect.ReadFileForScan(p)
		if err != nil {
			continue
		}
		all = append(all, ExtractFromText(platform, string(data), p, "")...)
	}
	return all
}

func CollectFromProcessMemory(platform string, processRegex string) ([]Candidate, error) {
	if processRegex == "" {
		processRegex = DefaultTimelineProcessRegex
	}
	procs, err := collect.ListProcesses(processRegex)
	if err != nil {
		return nil, err
	}
	var all []Candidate
	for _, proc := range procs {
		if isDiscordDesktopClient(proc) {
			continue
		}
		_ = collect.ScanProcessMemory(proc.PID, func(_ collect.MemoryRegion, data []byte) error {
			text := string(data)
			if !strings.Contains(text, "!") && !strings.Contains(text, `"content"`) {
				return nil
			}
			found := ExtractFromMemory(platform, text, proc.Path, proc.Name)
			all = append(all, found...)
			return nil
		})
	}
	return all, nil
}

func isDiscordDesktopClient(proc collect.Process) bool {
	if strings.EqualFold(proc.Name, "Discord.exe") {
		return true
	}
	lp := strings.ToLower(proc.Path)
	return strings.Contains(lp, `\appdata\local\discord\`)
}
