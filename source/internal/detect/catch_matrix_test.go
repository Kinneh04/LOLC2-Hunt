package detect

import (
	"strings"
	"testing"
)

func TestCatchAuditAllMandatoryOnThisHost(t *testing.T) {
	rows, err := RunCatchAudit()
	if err != nil {
		t.Skipf("fixtures missing — run scripts/generate_implant_fixtures.py: %v", err)
	}
	t.Log("\n" + FormatCatchReport(rows))
	ok, mandatory, miss := CatchAuditAllMandatoryPassed(rows)
	if !ok {
		var failures []string
		for _, r := range rows {
			if r.Optional && !r.Caught {
				continue
			}
			if !r.Caught && r.SkipReason == "" {
				failures = append(failures, r.ID+" "+r.Platform+"/"+r.CredType)
			}
		}
		t.Fatalf("mandatory miss=%d/%d: %s", miss, mandatory, strings.Join(failures, "; "))
	}
}