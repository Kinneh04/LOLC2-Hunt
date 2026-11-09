package hunt

import (
	"fmt"
	"os"
	"time"

	"lolc2-hunt/internal/cli"
	"lolc2-hunt/internal/detect"
)

func SelfTest() int {
	fmt.Fprintln(os.Stderr, "self-test: running detector on synthetic buffer")
	sample := []byte(`https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyz0123456789012345678901234567890123456789012345678901234`)
	matches := detect.ScanBytes(sample, 4)
	if len(matches) == 0 {
		fmt.Fprintln(os.Stderr, "self-test: expected webhook match")
		return 1
	}
	fmt.Fprintln(os.Stderr, "self-test: ok")
	return 0
}

func Run(opts cli.HuntOptions) int {
	start := time.Now()
	host := cli.Hostname()
	fmt.Fprintf(os.Stderr, "lolc2-hunt hunt profile=%s run_id=%s host=%s\n", opts.Profile, opts.RunID, host)

	code := runPlatform(host, opts, start)
	return code
}
