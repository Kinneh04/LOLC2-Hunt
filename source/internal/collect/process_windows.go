//go:build windows

package collect

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

type Process struct {
	PID          uint32
	PPID         uint32
	Name         string
	Path         string
	CommandLine  string
	User         string
	SignerStatus string
	IsBrowser    bool
}

var browserNames = map[string]struct{}{
	"chrome.exe": {}, "msedge.exe": {}, "firefox.exe": {}, "brave.exe": {},
	"opera.exe": {}, "vivaldi.exe": {}, "iexplore.exe": {},
}

func ListProcesses(processRegex string) ([]Process, error) {
	re, err := regexp.Compile(processRegex)
	if err != nil {
		return nil, err
	}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)

	var pe32 windows.ProcessEntry32
	pe32.Size = uint32(unsafe.Sizeof(pe32))
	if err := windows.Process32First(snap, &pe32); err != nil {
		return nil, err
	}
	var out []Process
	for {
		name := windows.UTF16ToString(pe32.ExeFile[:])
		if re.MatchString(name) || re.MatchString(strings.ToLower(name)) {
			path := queryImagePath(pe32.ProcessID)
			_, isBrowser := browserNames[strings.ToLower(name)]
			out = append(out, Process{
				PID:          pe32.ProcessID,
				PPID:         pe32.ParentProcessID,
				Name:         name,
				Path:         path,
				SignerStatus: signerStatus(path),
				IsBrowser:    isBrowser,
			})
		}
		if err := windows.Process32Next(snap, &pe32); err != nil {
			break
		}
	}
	return out, nil
}

func queryImagePath(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	var buf [windows.MAX_PATH]uint16
	size := uint32(len(buf))
	err = windows.QueryFullProcessImageName(h, 0, &buf[0], &size)
	if err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:size])
}

func signerStatus(path string) string {
	if path == "" {
		return "unknown"
	}
	// Lightweight heuristic; Authenticode verification is a follow-up hardening task.
	if strings.Contains(strings.ToLower(path), `\windows\`) {
		return "system_path"
	}
	if strings.Contains(strings.ToLower(path), `\program files`) {
		return "program_files"
	}
	return "unsigned_or_user_writable"
}

func IsUserWritablePath(path string) bool {
	if path == "" {
		return true
	}
	lower := strings.ToLower(filepath.Clean(path))
	userProfile := strings.ToLower(getEnv("USERPROFILE"))
	if userProfile != "" && strings.HasPrefix(lower, userProfile) {
		return true
	}
	return strings.Contains(lower, `\users\`) && !strings.Contains(lower, `\program files`)
}

func getEnv(k string) string {
	v, _ := syscall.Getenv(k)
	return v
}

func ReadFileLimited(path string, max int64) ([]byte, error) {
	if path == "" {
		return nil, fmt.Errorf("empty path")
	}
	f, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(f, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(handle)
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &fi); err != nil {
		return nil, err
	}
	size := int64(fi.FileSizeHigh)<<32 | int64(fi.FileSizeLow)
	if size > max {
		size = max
	}
	if size <= 0 {
		return nil, fmt.Errorf("empty file")
	}
	buf := make([]byte, size)
	var read uint32
	err = windows.ReadFile(handle, buf, &read, nil)
	if err != nil {
		return nil, err
	}
	return buf[:read], nil
}
