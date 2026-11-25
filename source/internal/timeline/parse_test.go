package timeline

import "testing"

func TestDiscordAgentChannel(t *testing.T) {
	for _, valid := range []string{
		"10012684112",
		"192-168-1-5",
		"10-0-0-5",
		"l3-007041d5",
		"4f8a9c12e03b71d5",
		"session-42",
	} {
		if !DiscordAgentChannel(valid) {
			t.Fatalf("expected agent channel for %q", valid)
		}
	}
	for _, nonAgent := range []string{"general", "welcome", "announcements", "random-discussion"} {
		if DiscordAgentChannel(nonAgent) {
			t.Fatalf("did not expect agent channel for %q", nonAgent)
		}
	}
}

func TestNormalizeImplantReply(t *testing.T) {
	got := NormalizeImplantReply("```03:39 PM```")
	if got != "03:39 PM" {
		t.Fatalf("got %q", got)
	}
	got = NormalizeImplantReply("plain output")
	if got != "plain output" {
		t.Fatalf("got %q", got)
	}
}

func TestParseDiscordAgentCommand(t *testing.T) {
	row, ok := ParseDiscordAgentCommand("<@&123> curl ifconfig.me", "discord:ip:1")
	if !ok || row.ParsedCommand != "curl ifconfig.me" {
		t.Fatalf("got %+v ok=%v", row, ok)
	}
	row, ok = ParseDiscordAgentCommand("shell time /t", "discord:l3-007041d5:2")
	if !ok || row.ParsedCommand != "shell time /t" {
		t.Fatalf("expected shell time /t, got %+v ok=%v", row, ok)
	}
	row, ok = ParseDiscordAgentCommand("!cmd 7203 time /t", "discord:l3-007041d5:3")
	if !ok || row.ParsedCommand != "!cmd time /t" {
		t.Fatalf("expected !cmd in agent channel to parse, got %+v ok=%v", row, ok)
	}
	_, ok = ParseDiscordAgentCommand("ping", "x")
	if ok {
		t.Fatal("ping should not parse")
	}
	_, ok = ParseStagingLine("!cmd whoami", "x")
	if !ok {
		t.Fatal("staging still works")
	}
	if got := NormalizeTelegramCommand("/time@c2_bot /t"); got != "/time /t" {
		t.Fatalf("expected /time /t, got %q", got)
	}
	if got := NormalizeTelegramCommand("/shell@bot whoami"); got != "/shell whoami" {
		t.Fatalf("expected /shell whoami, got %q", got)
	}
}
