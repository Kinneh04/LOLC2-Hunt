//go:build windows

package hunt

import (
	"path/filepath"
	"syscall"
	"unsafe"
)

var (
	modWintrust       = syscall.NewLazyDLL("wintrust.dll")
	procWinVerifyTrust = modWintrust.NewProc("WinVerifyTrust")
)

const (
	wtdUI              = 2
	wtdRevokeNone      = 0
	wtdChoiceFile      = 1
	wtdStateActionVerify = 0x10
	wtdStateActionClose  = 0x02
)

type winTrustFileInfo struct {
	cbStruct       uint32
	pcwszFilePath  *uint16
	hFile          uintptr
	pgKnownSubject uintptr
}

type winTrustData struct {
	cbStruct            uint32
	pPolicyCallbackData uintptr
	pSIPClientData      uintptr
	dwUIChoice          uint32
	fdWRevocationChecks uint32
	dwUnionChoice       uint32
	pFile               uintptr
	dwStateAction       uint32
	hWVTStateData       uintptr
	pwszURLReference    *uint16
	dwProvFlags         uint32
	dwUIContext         uint32
}

// fileAuthenticodeSigned returns true when WinVerifyTrust reports a valid signature.
func fileAuthenticodeSigned(path string) (signed bool, status string) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return false, "path_error"
	}
	p, err := syscall.UTF16PtrFromString(abs)
	if err != nil {
		return false, "path_error"
	}
	fi := winTrustFileInfo{
		cbStruct:      uint32(unsafe.Sizeof(winTrustFileInfo{})),
		pcwszFilePath: p,
	}
	trust := winTrustData{
		cbStruct:      uint32(unsafe.Sizeof(winTrustData{})),
		dwUIChoice:    wtdUI,
		fdWRevocationChecks: wtdRevokeNone,
		dwUnionChoice: wtdChoiceFile,
		pFile:         uintptr(unsafe.Pointer(&fi)),
		dwStateAction: wtdStateActionVerify,
	}
	guid, _ := syscall.UTF16PtrFromString("{00AAC56B-CD44-11d0-8CC2-00C04FC295EE}")
	r0, _, _ := procWinVerifyTrust.Call(0, uintptr(unsafe.Pointer(guid)), uintptr(unsafe.Pointer(&trust)))
	trust.dwStateAction = wtdStateActionClose
	_, _, _ = procWinVerifyTrust.Call(0, uintptr(unsafe.Pointer(guid)), uintptr(unsafe.Pointer(&trust)))
	if r0 == 0 {
		return true, "signed"
	}
	return false, "unsigned"
}
