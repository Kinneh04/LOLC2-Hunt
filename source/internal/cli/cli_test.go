package cli

import (
	"strings"
	"testing"
)

func TestUsageDocumentsTwoModes(t *testing.T) {
	u := Usage()
	if !strings.Contains(u, "api-key-only") || !strings.Contains(u, "api-key-and-history") {
		t.Fatalf("usage missing modes: %s", u)
	}
	if strings.Contains(u, "--process-regex") || strings.Contains(u, "timeline --") {
		t.Fatalf("usage still documents removed flags/subcommands")
	}
}

func TestUnknownArgumentRejected(t *testing.T) {
	code := Run([]string{"--profile", "deep"})
	if code != 2 {
		t.Fatalf("expected usage exit 2, got %d", code)
	}
}

func TestHelpExitZero(t *testing.T) {
	if code := Run([]string{"--help"}); code != 0 {
		t.Fatalf("help exit %d", code)
	}
}
