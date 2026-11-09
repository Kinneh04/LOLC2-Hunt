package detect

import (
	"strings"
	"testing"
)

func TestGitHubRepoHintsNearby(t *testing.T) {
	buf := []byte(`let owner = "CloudExecution"; let repo = "PinguRingo"; token github_pat_` + strings.Repeat("x", 82))
	hints := GitHubRepoHintsNearby(buf, len(buf)/2)
	if len(hints) == 0 || hints[0] != "CloudExecution/PinguRingo" {
		t.Fatalf("got %v", hints)
	}
}
