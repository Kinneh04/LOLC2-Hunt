//go:build !windows

package hunt

func fileAuthenticodeSigned(path string) (bool, string) {
	_ = path
	return false, "unsupported"
}
