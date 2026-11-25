package detect

// ScanSessionRefs finds validated Telethon StringSession blobs only (no keyword/session_ref noise).
func ScanSessionRefs(data []byte) []Match {
	return scanTelethonStringSessions(data)
}