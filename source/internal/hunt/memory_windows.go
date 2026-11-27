//go:build windows

package hunt

import (
	"fmt"
	"unsafe"

	"cleanroom/lolc2-hunt/internal/detect"
	"cleanroom/lolc2-hunt/internal/output"
	"golang.org/x/sys/windows"
)

const seDebugName = "SeDebugPrivilege"

type memRegion struct {
	base        uintptr
	size        uintptr
	prot        uint32
	rwHeap      bool
	privateExec bool
	imageRW     bool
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
			pe := regionFlagsFromWin32(m.Type, m.Protect)
			const memImage = 0x1000000
			const memPrivate = 0x20000
			imgRW := m.Type == memImage && rw
			if m.Type == memImage && !rw {
				next := m.BaseAddress + m.RegionSize
				if next <= addr {
					break
				}
				addr = next
				continue
			}
			if m.Type != memPrivate && m.Type != memImage {
				next := m.BaseAddress + m.RegionSize
				if next <= addr {
					break
				}
				addr = next
				continue
			}
			regions = append(regions, memRegion{
				base:        m.BaseAddress,
				size:        m.RegionSize,
				prot:        m.Protect,
				rwHeap:      rw && m.Type == memPrivate,
				privateExec: pe,
				imageRW:     imgRW,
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

func scanProcessMemory(pid uint32, runID, host string, proc output.ProcessInfo) ([]output.CredentialFinding, []RecoveredSecret) {
	return scanProcessMemoryBudget(pid, runID, host, proc, 64*1024*1024)
}

func scanProcessMemoryBudget(pid uint32, runID, host string, proc output.ProcessInfo, totalBudget uint64) ([]output.CredentialFinding, []RecoveredSecret) {
	h, err := openProcessForMemory(pid)
	if err != nil {
		return nil, nil
	}
	defer windows.CloseHandle(h)

	perRegion := uint64(2 * 1024 * 1024)
	if totalBudget == 0 {
		totalBudget = 64 * 1024 * 1024
	}
	src := ScanSource{
		Path:   proc.Path,
		PID:    proc.PID,
		PPID:   proc.PPID,
		Name:   proc.Name,
		State:  "dynamic_memory",
		Signal: []string{"process_memory", "memory_scan"},
	}

	seen := map[string]struct{}{}
	secretSeen := map[string]struct{}{}
	var findings []output.CredentialFinding
	var recovered []RecoveredSecret
	regions := collectRegions(h, uintptr(totalBudget))
	var ordered []memRegion
	const maxImageRW = 1024 * 1024
	for _, r := range regions {
		if !r.imageRW {
			continue
		}
		if r.size > maxImageRW {
			continue
		}
		ordered = append(ordered, r)
	}
	for _, r := range regions {
		if r.privateExec {
			ordered = append(ordered, r)
		}
	}
	for _, r := range regions {
		if r.rwHeap && !r.privateExec {
			ordered = append(ordered, r)
		}
	}

	var scanned uintptr
	var carry []byte
	var prevEnd uintptr
	budget := uintptr(totalBudget)
	perReg := uintptr(perRegion)
	chunkBuf := make([]byte, perReg)
	for _, r := range ordered {
		if scanned >= budget {
			break
		}
		if r.base != prevEnd {
			carry = nil
		}
		for regOff := uintptr(0); regOff < r.size && scanned < budget; {
			chunkSize := r.size - regOff
			if chunkSize > perReg {
				chunkSize = perReg
			}
			if scanned+chunkSize > budget {
				chunkSize = budget - scanned
			}
			var read uintptr
			_ = windows.ReadProcessMemory(h, r.base+regOff, &chunkBuf[0], chunkSize, &read)
			if read == 0 {
				carry = nil
				prevEnd = 0
				break
			}
			regOff += read
			scanned += read
			prevEnd = r.base + regOff
			buf := chunkBuf[:read]
			if len(carry) > 0 {
				buf = append(append([]byte{}, carry...), buf...)
			}
			const chunkCarryBytes = 1024
			if len(buf) > chunkCarryBytes {
				carry = append([]byte{}, buf[len(buf)-chunkCarryBytes:]...)
			} else {
				carry = append([]byte{}, buf...)
			}
			rows, secrets, _ := FindingsFromBytes(runID, host, src, buf)
			for _, row := range rows {
				key := fmt.Sprintf("%d|%s", proc.PID, row.Credential.SHA256)
				if _, ok := seen[key]; ok {
					continue
				}
				seen[key] = struct{}{}
				findings = append(findings, row)
			}
			for _, s := range secrets {
				key := s.Platform + "|" + s.CredType + "|" + s.Value
				if _, ok := secretSeen[key]; ok {
					continue
				}
				secretSeen[key] = struct{}{}
				recovered = append(recovered, s)
			}
			if r.imageRW || r.privateExec {
				for _, m := range detect.ScanSleepMaskXOR(buf) {
					sha := detect.SHA256Hex(m.Value)
					key := fmt.Sprintf("%d|%s", proc.PID, sha)
					if _, ok := seen[key]; !ok {
						seen[key] = struct{}{}
						findings = append(findings, output.CredentialFinding{
							SchemaVersion: output.SchemaVersion,
							RecordType:    "credential_finding",
							RunID:         runID,
							Host:          host,
							Process:       proc,
							Credential: output.Credential{
								Platform:    m.Platform,
								CredType:    m.CredType,
								State:       "dynamic_memory",
								MaskedValue: m.Value,
								SHA256:      sha,
							},
							Signals: appendContextSignals(src.Signal, proc.Name, m.Platform),
						})
					}
					if sec := maybeRecoverSecret(m.Platform, m.CredType, m.Value, m.RelatedContext, proc.Name, proc.PID, "memory_scan"); sec != nil {
						sk := sec.Platform + "|" + sec.CredType + "|" + sec.Value
						if _, ok := secretSeen[sk]; !ok {
							secretSeen[sk] = struct{}{}
							recovered = append(recovered, *sec)
						}
					}
				}
			}
		}
	}
	return findings, recovered
}
