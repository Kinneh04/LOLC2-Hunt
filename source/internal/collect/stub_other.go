//go:build !windows

package collect

import "errors"

type Process struct {
	PID   uint32
	Name  string
	Path  string
	IsBrowser bool
}

type MemoryRegion struct {
	Base uint64
	Size uint64
}

var errUnsupported = errors.New("lolc2-hunt hunt requires windows")

func ListProcesses(string) ([]Process, error) { return nil, errUnsupported }
func ScanProcessMemory(uint32, func(MemoryRegion, []byte) error) error { return errUnsupported }
func DNSCacheEntries() map[string]struct{} { return nil }
func ReadFileLimited(string, int64) ([]byte, error) { return nil, errUnsupported }
func IsUserWritablePath(string) bool { return false }
func RunETWObservation(int, func(string)) error { return errUnsupported }
