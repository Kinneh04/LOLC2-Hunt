//go:build windows

package hunt

import (
	"strings"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"cleanroom/lolc2-hunt/internal/output"
	"golang.org/x/sys/windows"
)

const maxCommandLineRunes = 2048

var (
	ntdll                    = syscall.NewLazyDLL("ntdll.dll")
	procNtQueryInformationProcess = ntdll.NewProc("NtQueryInformationProcess")
)

const processBasicInformation = 0

type ntProcessBasicInformation struct {
	Reserved1       uintptr
	PebBaseAddress  uintptr
	Reserved2       [2]uintptr
	UniqueProcessID uintptr
	Reserved3       uintptr
}

type unicodeString struct {
	Length        uint16
	MaximumLength uint16
	_             uint32
	Buffer        uintptr
}

// readProcessCommandLine returns the UNICODE command line for pid (empty on failure).
func readProcessCommandLine(pid uint32) string {
	access := uint32(windows.PROCESS_QUERY_INFORMATION | windows.PROCESS_VM_READ)
	h, err := windows.OpenProcess(access, false, pid)
	if err != nil {
		h, err = windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_VM_READ, false, pid)
		if err != nil {
			return ""
		}
	}
	defer windows.CloseHandle(h)

	var pbi ntProcessBasicInformation
	var retLen uint32
	r0, _, e := procNtQueryInformationProcess.Call(
		uintptr(h),
		uintptr(processBasicInformation),
		uintptr(unsafe.Pointer(&pbi)),
		unsafe.Sizeof(pbi),
		uintptr(unsafe.Pointer(&retLen)),
	)
	if r0 != 0 {
		_ = e
		return ""
	}
	if pbi.PebBaseAddress == 0 {
		return ""
	}

	var paramsPtr uintptr
	if err := windows.ReadProcessMemory(h, pbi.PebBaseAddress+0x20, (*byte)(unsafe.Pointer(&paramsPtr)), unsafe.Sizeof(paramsPtr), nil); err != nil || paramsPtr == 0 {
		return ""
	}

	// x64 RTL_USER_PROCESS_PARAMETERS: CommandLine UNICODE_STRING at 0x70 (not Environment at 0x80).
	const cmdLineOffset = 0x70
	var us unicodeString
	if err := windows.ReadProcessMemory(h, paramsPtr+cmdLineOffset, (*byte)(unsafe.Pointer(&us)), unsafe.Sizeof(us), nil); err != nil {
		return ""
	}
	if us.Length == 0 || us.Buffer == 0 {
		return ""
	}
	n := int(us.Length)
	if n&1 != 0 {
		n--
	}
	const maxRead = maxCommandLineRunes * 2
	if n > maxRead {
		n = maxRead
	}
	buf := make([]byte, n)
	var read uintptr
	if err := windows.ReadProcessMemory(h, us.Buffer, &buf[0], uintptr(n), &read); err != nil || read == 0 {
		return ""
	}
	u16 := make([]uint16, 0, n/2)
	for i := 0; i+1 < len(buf); i += 2 {
		u16 = append(u16, uint16(buf[i])|uint16(buf[i+1])<<8)
	}
	return sanitizeCommandLine(string(utf16.Decode(u16)))
}

func sanitizeCommandLine(cl string) string {
	cl = strings.TrimSpace(cl)
	if cl == "" {
		return ""
	}
	// Mis-read environment blocks are NUL-separated KEY=value pairs without argv.
	if strings.Count(cl, "\x00") > 2 {
		return ""
	}
	head := cl
	if len(head) > 256 {
		head = head[:256]
	}
	if strings.Contains(head, "=") && !strings.Contains(strings.ToLower(head), ".exe") && !strings.Contains(strings.ToLower(head), ".py") {
		if strings.HasPrefix(head, "ALLUSERSPROFILE=") ||
			strings.HasPrefix(head, "APPDATA=") ||
			strings.HasPrefix(head, "AGENT_") ||
			strings.HasPrefix(head, "CURSOR_") {
			return ""
		}
	}
	runes := []rune(cl)
	if len(runes) > maxCommandLineRunes {
		cl = string(runes[:maxCommandLineRunes])
	}
	return cl
}

func enrichProcessCommandLines(procs []output.ProcessInfo) {
	for i := range procs {
		if !isScriptHost(procs[i].Name) {
			continue
		}
		if cl := readProcessCommandLine(uint32(procs[i].PID)); cl != "" {
			procs[i].CommandLine = cl
		}
	}
}