//go:build windows

package collect

import "fmt"

// RunETWObservation is a placeholder for WinINet/WinHTTP/DNS-Client ETW providers.
// Stage 1c records the configured window and returns without blocking the full hunt on MVP builds.
func RunETWObservation(durationSec int, onEvent func(host string)) error {
	if durationSec <= 0 {
		return nil
	}
	_ = onEvent
	return fmt.Errorf("etw providers not yet integrated (configured window %ds)", durationSec)
}
