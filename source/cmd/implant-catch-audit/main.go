package main

import (
	"fmt"
	"os"

	"cleanroom/lolc2-hunt/internal/detect"
)

func main() {
	rows, err := detect.RunCatchAudit()
	if err != nil {
		fmt.Fprintf(os.Stderr, "audit failed: %v\n", err)
		fmt.Fprintln(os.Stderr, "run: python scripts/generate_implant_fixtures.py")
		os.Exit(1)
	}
	fmt.Print(detect.FormatCatchReport(rows))
	ok, mandatory, miss := detect.CatchAuditAllMandatoryPassed(rows)
	fmt.Printf("\nMandatory: %d tested, %d missed\n", mandatory, miss)
	if !ok {
		os.Exit(1)
	}
	fmt.Println("ALL MANDATORY EMULATED API KEYS / CREDENTIALS CAUGHT")
}