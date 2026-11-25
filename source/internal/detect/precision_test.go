package detect

import (
	"strings"
	"testing"
)

const dysorrowSession = `1BJWap1wBu0PjGRfEis55VGaYAmO77eVu0WgdkoRSXo5DixM6BsVeoKTm48GgoLI0iG8O4wudU0nPx1zIfoCWiGZCPUcSXqVHWvipcxDzSKaDpJKQa-1o2bMb_8XZ8sX4OxSBiNOkfd82VvGwbqbEkwWPnzQubqaEQjq-gbFiuhNVtYVa3opSc6sN5h_auRZ5mdEjP1YT1e_TBJlE0CNDpKggJ5Fjr1oaDLktmxYOHyMrnjJWeVE5QMRJoXW0NArbTD5nlXOhljjWIyVocPkACjjDF0yjVYL1ukeu0BughEKfnkuJJzuea-tZHUFuZ71vZIszGt6O_8Q_Q40BEvcQPnEuEKifj-w=`

func TestValidTelethonStringSession_DysorrowSample(t *testing.T) {
	if !ValidTelethonStringSession(dysorrowSession) {
		t.Fatal("expected Dysorrow embedded session to validate")
	}
}

func TestScanRejectsPhoneAndContextNoise(t *testing.T) {
	buf := []byte(`+111111111111111 telethon .Session discord.com/api/v9/science`)
	matches := ScanAll(buf, nil)
	for _, m := range matches {
		switch m.CredType {
		case "phone", "session_ref", "webhook":
			t.Fatalf("unexpected %s match: %q", m.CredType, m.Value)
		}
	}
}

func TestTelegramBotTokenPlausibleHarnessShape(t *testing.T) {
	val := "1234567890:AbCdEfGhIjKlMnOpQr1StUvWxYz2AbCde"
	if !TelegramBotTokenPlausible(val) {
		t.Fatalf("harness token should validate: len secret=%d", len(strings.SplitN(val, ":", 2)[1]))
	}
}

func TestTelegramBotTokenRejectsRepeatingID(t *testing.T) {
	if TelegramBotTokenPlausible("911911911911:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789") {
		t.Fatal("repeating digit bot id should be rejected")
	}
}

func TestDiscordWebhookRequiresFullURL(t *testing.T) {
	buf := []byte(`{"x": "discord.com/api/webhooks/123/short"}`)
	matches := ScanBuffer(buf, nil)
	for _, m := range matches {
		if m.CredType == "webhook" {
			t.Fatalf("short webhook should not match: %q", m.Value)
		}
	}
	full := []byte(`https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-abcdefghijklmnop`)
	matches = ScanBuffer(full, nil)
	found := false
	for _, m := range matches {
		if m.CredType == "webhook" {
			found = true
		}
	}
	if !found {
		t.Fatal("expected full discord webhook URL to match")
	}
}

func TestGitHubRepoPathContext(t *testing.T) {
	data := []byte(`GET /repos/CloudExecution/PinguRingo/contents/ ` + strings.Repeat("x", 100))
	ctx := GitHubRelatedContext(data, 10)
	if len(ctx) == 0 {
		t.Fatal("expected /repos/ owner/repo context")
	}
}

func TestActionableMatchCountIgnoresLoneAPIID(t *testing.T) {
	n := ActionableMatchCount([]Match{{Platform: "telegram", CredType: "api_id", Value: "30361524"}})
	if n != 0 {
		t.Fatalf("lone api_id should not count, got %d", n)
	}
	n = ActionableMatchCount([]Match{
		{Platform: "telegram", CredType: "api_id", Value: "30361524"},
		{Platform: "telegram", CredType: "api_hash", Value: "f6afe72025ecd424704902153f32de5a"},
	})
	if n < 2 {
		t.Fatalf("paired api_id/api_hash should count, got %d", n)
	}
}