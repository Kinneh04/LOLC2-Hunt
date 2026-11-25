package detect

// ScanDiscordContext is disabled; bare API URL strings produced webhook false positives.
func ScanDiscordContext(_ []byte) []Match {
	return nil
}