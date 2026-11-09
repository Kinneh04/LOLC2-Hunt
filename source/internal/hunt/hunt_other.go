//go:build !windows

package hunt

import (
	"fmt"
	"os"
	"time"

	"lolc2-hunt/internal/cli"
	"lolc2-hunt/internal/output"
)

func runPlatform(host string, opts cli.HuntOptions, start time.Time) int {
	w := output.NewWriter(os.Stdout)
	msg := "hunt requires Windows"
	fmt.Fprintln(os.Stderr, msg)
	_ = w.WriteSummary(output.RunSummary{
		RunID:          opts.RunID,
		Host:           host,
		Profile:        opts.Profile,
		PartialFailure: true,
		Errors:         []string{msg},
		DurationMs:     time.Since(start).Milliseconds(),
	})
	return 1
}
