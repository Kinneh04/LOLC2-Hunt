package detect

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cleanroom/lolc2-hunt/internal/testutil/implant"
)

func TestImplantFixtureManifestSleepMaskXOR(t *testing.T) {
	rows, dir, err := implant.LoadManifest()
	if err != nil {
		t.Skipf("implant fixtures missing (run scripts/generate_implant_fixtures.py): %v", err)
	}
	for _, e := range rows {
		if !strings.Contains(e.Scanner, "ScanSleepMaskXOR") {
			continue
		}
		if e.OptionalLiveBinary {
			continue
		}
		data, err := implant.ReadFixture(dir, e)
		if err != nil {
			t.Fatalf("%s: %v", e.ID, err)
		}
		matches := ScanSleepMaskXOR(data)
		found := false
		for _, m := range matches {
			if m.Platform == e.ExpectPlatform && m.CredType == e.ExpectCredType {
				found = true
				switch m.Platform {
				case "discord":
					if !ValidDiscordBotToken(m.Value) {
						t.Fatalf("%s: invalid discord token shape", e.ID)
					}
				case "telegram":
					if !TelegramBotTokenPlausible(m.Value) {
						t.Fatalf("%s: invalid telegram token shape", e.ID)
					}
				case "github":
					if !githubPATPlausible(m.Value) {
						t.Fatalf("%s: invalid github pat shape", e.ID)
					}
				}
			}
		}
		if !found {
			t.Fatalf("%s (%s): expected %s %s from ScanSleepMaskXOR, got %+v",
				e.ID, e.Family, e.ExpectPlatform, e.ExpectCredType, matches)
		}
	}
}

func TestImplantFixtureManifestPlainScanAll(t *testing.T) {
	rows, dir, err := implant.LoadManifest()
	if err != nil {
		t.Skipf("implant fixtures missing: %v", err)
	}
	for _, e := range rows {
		if e.Scanner != "ScanAll" {
			continue
		}
		data, err := implant.ReadFixture(dir, e)
		if err != nil {
			t.Fatalf("%s: %v", e.ID, err)
		}
		matches := ScanAll(data, nil)
		found := false
		for _, m := range matches {
			if m.Platform == e.ExpectPlatform && m.CredType == e.ExpectCredType {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s: expected %s %s in ScanAll, got %d matches", e.ID, e.ExpectPlatform, e.ExpectCredType, len(matches))
		}
	}
}

func TestDysorrowTelethonFixtureScanSessionRefs(t *testing.T) {
	rows, dir, err := implant.LoadManifest()
	if err != nil {
		t.Skipf("implant fixtures missing: %v", err)
	}
	var frag implant.Entry
	for _, e := range rows {
		if e.ID == "dysorrow_telethon_session" {
			frag = e
			break
		}
	}
	if frag.File == "" {
		t.Skip("Dysorrow SESSION fixture not generated (DysorrowV2.py missing)")
	}
	data, err := implant.ReadFixture(dir, frag)
	if err != nil {
		t.Fatal(err)
	}
	matches := ScanSessionRefs(data)
	if len(matches) != 1 || matches[0].CredType != "string_session" {
		t.Fatalf("expected telethon string_session from %s, got %+v", frag.Source, matches)
	}
	if !ValidTelethonStringSession(matches[0].Value) {
		t.Fatal("matched session failed structural validation")
	}
}

func TestCerberosShapedDiscordInPythonSource(t *testing.T) {
	// Cerberos-C2 embeds tokens as BOT_TOKEN = "..." — static scan should find shape in a stub file.
	stub := []byte(`BOT_TOKEN = "MTIxMDk5NTg3NjU0MzIxMDk5.GaBcDe.FgHiJkLmNoPqRsTuVwXyZ0123456789AbCd")
bot.run(BOT_TOKEN)`)
	matches := ScanAll(stub, nil)
	found := false
	for _, m := range matches {
		if m.Platform == "discord" && m.CredType == "bot_token" {
			found = true
		}
	}
	if !found {
		t.Fatal("expected discord bot_token from Cerberos-shaped Python stub")
	}
}

func TestDysorrowAPIFragmentScanAll(t *testing.T) {
	path := filepath.Join("..", "..", "fixtures", "implants", "dysorrow_api_config_fragment.bin")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Skip(err)
	}
	seen := map[string]bool{}
	for _, m := range ScanAll(data, nil) {
		seen[m.CredType] = true
	}
	if !seen["api_id"] || !seen["api_hash"] {
		t.Fatalf("expected api_id and api_hash, got %+v", seen)
	}
}