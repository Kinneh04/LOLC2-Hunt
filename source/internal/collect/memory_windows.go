//go:build windows

package collect

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

type MemoryRegion struct {
	Base        uint64
	Size        uint64
	Protection  string
	RegionType  string
	Unbacked    bool
	BackingFile string
}

const maxRegionRead = 4 * 1024 * 1024
const maxTotalReadPerProcess = 32 * 1024 * 1024

const (
	memPrivate = 0x20000
	memMapped  = 0x40000
	memImage   = 0x1000000
)

func ScanProcessMemory(pid uint32, scan func(region MemoryRegion, data []byte) error) error {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)

	var totalRead int
	var addr uintptr
	for {
		var mbi windows.MemoryBasicInformation
		err := windows.VirtualQueryEx(h, addr, &mbi, unsafe.Sizeof(mbi))
		if err != nil {
			break
		}
		next := mbi.BaseAddress + uintptr(mbi.RegionSize)
		if next <= addr {
			break
		}
		addr = next

		if mbi.State != windows.MEM_COMMIT {
			continue
		}
		if mbi.Protect&windows.PAGE_GUARD != 0 || mbi.Protect&windows.PAGE_NOACCESS != 0 {
			continue
		}
		readable := mbi.Protect&(windows.PAGE_READONLY|windows.PAGE_READWRITE|windows.PAGE_WRITECOPY|
			windows.PAGE_EXECUTE_READ|windows.PAGE_EXECUTE_READWRITE|windows.PAGE_EXECUTE_WRITECOPY) != 0
		if !readable {
			continue
		}

		regionSize := int(mbi.RegionSize)
		if regionSize > maxRegionRead {
			regionSize = maxRegionRead
		}
		if totalRead+regionSize > maxTotalReadPerProcess {
			break
		}

		buf := make([]byte, regionSize)
		var read uintptr
		e := windows.ReadProcessMemory(h, mbi.BaseAddress, &buf[0], uintptr(regionSize), &read)
		if e != nil || read == 0 {
			continue
		}
		totalRead += int(read)

		region := MemoryRegion{
			Base:       uint64(mbi.BaseAddress),
			Size:       uint64(read),
			Protection: protectString(mbi.Protect),
			RegionType: typeString(mbi.Type),
			Unbacked:   mbi.Type == memPrivate,
		}
		if err := scan(region, buf[:read]); err != nil {
			return err
		}
	}
	return nil
}

func protectString(p uint32) string {
	switch {
	case p&windows.PAGE_EXECUTE_READWRITE != 0:
		return "RWX"
	case p&windows.PAGE_EXECUTE_READ != 0:
		return "RX"
	case p&windows.PAGE_READWRITE != 0:
		return "RW"
	case p&windows.PAGE_READONLY != 0:
		return "R"
	default:
		return fmt.Sprintf("0x%x", p)
	}
}

func typeString(t uint32) string {
	switch t {
	case memPrivate:
		return "private"
	case memMapped:
		return "mapped"
	case memImage:
		return "image"
	default:
		return "other"
	}
}
