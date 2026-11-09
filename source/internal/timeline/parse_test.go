package timeline

import "testing"

func TestParseCommandCerberos(t *testing.T) {
	got := ParseCommand("discord", "!cmd 1234 whoami")
	if got != "!cmd whoami" {
		t.Fatalf("got %q", got)
	}
}

func TestExtractFromTextStagingFile(t *testing.T) {
	text := "!shell 999 ipconfig /all\r\n!help 1\r\n"
	out := ExtractFromText("discord", text, `C:\.config\FileCmd.txt`, "")
	if len(out) < 2 {
		t.Fatalf("expected >=2 candidates, got %d", len(out))
	}
}
