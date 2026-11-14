//go:build windows

package hunt

import (
	"unsafe"

	"cleanroom/lolc2-hunt/internal/output"
	"golang.org/x/sys/windows"
)

const seDebugName = "SeDebugPrivilege"

type memRegion struct {
	base   uintptr
	size   uintptr
	prot   uint32
	rwHeap bool
}

func enableDebugPrivilege() {
	var token windows.Token
	proc := windows.CurrentProcess()
	_ = windows.OpenProcessToken(proc, windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &token)
	defer token.Close()
	var luid windows.LUID
	name, _ := windows.UTF16PtrFromString(seDebugName)
	if err := windows.LookupPrivilegeValue(nil, name, &luid); err != nil {
		return
	}
	tp := windows.Tokenprivileges{
		PrivilegeCount: 1,
		Privileges: [1]windows.LUIDAndAttributes{
			{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED},
		},
	}
	_ = windows.AdjustTokenPrivileges(token, false, &tp, 0, nil, nil)
}

func openProcessForMemory(pid uint32) (windows.Handle, error) {
	access := uint32(windows.PROCESS_VM_READ | windows.PROCESS_QUERY_INFORMATION)
	h, err := windows.OpenProcess(access, false, pid)
	if err == nil {
		return h, nil
	}
	return windows.OpenProcess(0x1410, false, pid)
}

func collectRegions(h windows.Handle, budget uintptr) []memRegion {
	var regions []memRegion
	var m windows.MemoryBasicInformation
	addr := uintptr(0)
	for {
		err := windows.VirtualQueryEx(h, addr, &m, unsafe.Sizeof(m))
		if err != nil {
			break
		}
		if m.State == windows.MEM_COMMIT && (m.Protect&windows.PAGE_GUARD) == 0 &&
			(m.Protect&windows.PAGE_NOACCESS) == 0 {
			rw := m.Protect&(windows.PAGE_READWRITE|windows.PAGE_WRITECOPY) != 0
			regions = append(regions, memRegion{
				base:   m.BaseAddress,
				size:   m.RegionSize,
				prot:   m.Protect,
				rwHeap: rw,
			})
		}
		next := m.BaseAddress + m.RegionSize
		if next <= addr {
			break
		}
		addr = next
		if uintptr(len(regions)) > budget/4096 {
			break
		}
	}
	return regions
}

func scanProcessMemory(pid uint32, profile string, runID, host string, proc output.ProcessInfo) []output.CredentialFinding {
	h, err := openProcessForMemory(pid)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(h)

	perRegion := regionCap(profile)
	totalBudget := processMemoryBudget(profile)
	src := ScanSource{
		Path:   proc.Path,
		PID:    proc.PID,
		PPID:   proc.PPID,
		Name:   proc.Name,
		State:  "dynamic_memory",
		Signal: []string{"process_memory", "memory_scan"},
	}

	seen := map[string]struct{}{}
	var findings []output.CredentialFinding
	regions := collectRegions(h, uintptr(totalBudget))
	// Decrypted PATs usually sit in heap RW pages during sleepmask wake.
	var ordered []memRegion
	for _, r := range regions {
		if r.rwHeap {
			ordered = append(ordered, r)
		}
	}
	for _, r := range regions {
		if !r.rwHeap {
			ordered = append(ordered, r)
		}
	}

	var scanned uintptr
	budget := uintptr(totalBudget)
	perReg := uintptr(perRegion)
	var carry []byte
	for _, r := range ordered {
		if scanned >= budget {
			break
		}
		regionSize := r.size
		if regionSize > perReg {
			regionSize = perReg
		}
		if scanned+regionSize > budget {
			regionSize = budget - scanned
		}
		chunk := make([]byte, regionSize)
		var read uintptr
		_ = windows.ReadProcessMemory(h, r.base, &chunk[0], regionSize, &read)
		if read == 0 {
			continue
		}
		scanned += read
		buf := chunk[:read]
		if len(carry) > 0 {
			buf = append(append([]byte{}, carry...), buf...)
		}
		if len(buf) > 256 {
			carry = append([]byte{}, buf[len(buf)-256:]...)
		}
		for _, row := range FindingsFromBytes(runID, host, src, buf) {
			key := row.Credential.SHA256 + row.Process.Path
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			findings = append(findings, row)
		}
	}
	return findings
}

func regionCap(profile string) uint64 {
	switch profile {
	case "quick":
		return 2 * 1024 * 1024
	case "deep":
		return 16 * 1024 * 1024
	default:
		return 8 * 1024 * 1024
	}
}

func processMemoryBudget(profile string) uint64 {
	switch profile {
	case "quick":
		return 64 * 1024 * 1024
	case "deep":
		return 1024 * 1024 * 1024
	default:
		return 512 * 1024 * 1024
	}
}
