package detect

import (
	"strings"
	"testing"
)

func TestTelegramMTProtoFields(t *testing.T) {
	sample := []byte(`api_id=12345
app_id=6789012
api_hash=abcdef0123456789abcdef0123456789
`)
	m := ScanBytes(sample, 8)
	foundHash := false
	foundIDs := 0
	for _, x := range m {
		switch x.RuleName {
		case "LOLC2_Telegram_API_ID":
			v := CredentialValue(x)
			if v != "12345" && v != "6789012" {
				t.Fatalf("api_id=%q", v)
			}
			foundIDs++
		case "LOLC2_Telegram_API_Hash":
			if len(CredentialValue(x)) != 32 {
				t.Fatalf("api_hash len")
			}
			foundHash = true
		}
	}
	if foundIDs < 2 || !foundHash {
		t.Fatalf("missing rules ids=%d hash=%v", foundIDs, foundHash)
	}
}

func TestTelegramStringSession(t *testing.T) {
	long := strings.Repeat("A", 90)
	sample := []byte(`SESSION = "` + long + `"`)
	m := ScanBytes(sample, 8)
	found := false
	for _, x := range m {
		if x.RuleName == "LOLC2_Telegram_StringSession" && x.CredType == "string_session" {
			found = true
			if len(CredentialValue(x)) < 80 {
				t.Fatal("short session")
			}
		}
	}
	if !found {
		t.Fatal("expected string session")
	}
}

func TestTelegramBotToken(t *testing.T) {
	// Synthetic shape: 10-digit id + 35-char secret (valid range)
	sample := []byte(`cfg BOT="1234567890:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijk"`)
	m := ScanBytes(sample, 8)
	var found bool
	for _, x := range m {
		if x.RuleName == "LOLC2_Telegram_BotToken" && x.Platform == "telegram" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("expected telegram bot_token match")
	}
}

func TestDiscordWebhook(t *testing.T) {
	sample := []byte(`POST https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyz0123456789012345678901234567890123456789012345678901234`)
	m := ScanBytes(sample, 4)
	if len(m) == 0 {
		t.Fatal("expected webhook match")
	}
	if m[0].Platform != "discord" {
		t.Fatalf("platform=%s", m[0].Platform)
	}
	if MaskToken(m[0].Raw) == m[0].Raw {
		t.Fatal("expected masked value")
	}
}
