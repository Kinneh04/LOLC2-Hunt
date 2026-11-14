package main

import (
	"fmt"
	"os"

	"cleanroom/lolc2-hunt/internal/cli"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, cli.Usage())
		os.Exit(2)
	}
	cmd := os.Args[1]
	switch cmd {
	case "help", "-h", "--help":
		fmt.Print(cli.Usage())
		os.Exit(0)
	case "version", "-v", "--version":
		fmt.Println(cli.Version)
		os.Exit(0)
	case "self-test":
		os.Exit(cli.RunSelfTest())
	case "hunt":
		os.Exit(cli.RunHunt(os.Args[2:]))
	case "timeline":
		os.Exit(cli.RunTimeline(os.Args[2:]))
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", cmd)
		fmt.Fprint(os.Stderr, cli.Usage())
		os.Exit(2)
	}
}
