package detect

import "testing"

func TestValidDiscordBotTokenRejectsSQLiGarbage(t *testing.T) {
	if ValidDiscordBotToken("SQLinjection-found") {
		t.Fatal("SQLi-shaped garbage should not validate")
	}
	if ValidDiscordBotToken("SQLinjection-bound2") {
		t.Fatal("SQLi-shaped garbage should not validate")
	}
}