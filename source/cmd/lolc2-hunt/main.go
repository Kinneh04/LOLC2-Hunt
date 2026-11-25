package main

import (
	"os"

	"cleanroom/lolc2-hunt/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:]))
}
