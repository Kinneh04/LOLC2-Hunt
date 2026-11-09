package timeline

import "testing"

func TestSplitGitHubRepo(t *testing.T) {
	o, r, err := SplitGitHubRepo("acme/corp-c2")
	if err != nil || o != "acme" || r != "corp-c2" {
		t.Fatalf("got %q %q err=%v", o, r, err)
	}
	_, _, err = SplitGitHubRepo("bad")
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestParseGitHubIssueNumbers(t *testing.T) {
	ns, err := ParseGitHubIssueNumbers("1, 2 ,3")
	if err != nil || len(ns) != 3 {
		t.Fatalf("got %v err=%v", ns, err)
	}
	_, err = ParseGitHubIssueNumbers("x")
	if err == nil {
		t.Fatal("expected error")
	}
}
