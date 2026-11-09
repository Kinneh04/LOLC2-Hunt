package main

import (
	"fmt"
	"os"

	"lolc2-hunt/internal/cli"
	"lolc2-hunt/internal/hunt"
	"lolc2-hunt/internal/timeline"
	"lolc2-hunt/internal/version"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	cmd, opts, timelineOpts, err := cli.Parse(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		cli.PrintUsage(os.Stderr)
		return 2
	}

	switch cmd {
	case cli.CommandHelp:
		cli.PrintUsage(os.Stdout)
		return 0
	case cli.CommandVersion:
		fmt.Println(version.String())
		return 0
	case cli.CommandSelfTest:
		return hunt.SelfTest()
	case cli.CommandHunt:
		return hunt.Run(opts)
	case cli.CommandTimeline:
		return timeline.RunServer(timelineOpts)
	default:
		cli.PrintUsage(os.Stderr)
		return 2
	}
}
