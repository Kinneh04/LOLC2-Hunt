package detect

// ScanRawContext is disabled; UTF-16 needle scans matched benign desktop binaries.
func ScanRawContext(_ []byte) []Match {
	return nil
}