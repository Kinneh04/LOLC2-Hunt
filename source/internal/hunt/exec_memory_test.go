package hunt

import "testing"

func TestRegionFlagsFromWin32(t *testing.T) {
	const memPrivate = 0x20000
	if !regionFlagsFromWin32(memPrivate, 0x40) {
		t.Fatal("expect private RWX")
	}
	if regionFlagsFromWin32(memPrivate, 0x04) {
		t.Fatal("private RW only not exec")
	}
	if regionFlagsFromWin32(0x1000000, 0x40) {
		t.Fatal("mapped not private")
	}
}