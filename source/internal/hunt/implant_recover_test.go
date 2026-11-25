package hunt

import (
	"path/filepath"
	"strings"
	"testing"

	"cleanroom/lolc2-hunt/internal/detect"
	"cleanroom/lolc2-hunt/internal/testutil/implant"
)

func TestImplantFixturesRecoverSecrets(t *testing.T) {
	rows, dir, err := implant.LoadManifest()
	if err != nil {
		t.Skipf("implant fixtures missing: %v", err)
	}
	for _, e := range rows {
		if e.OptionalLiveBinary {
			continue
		}
		if e.ExpectCredType == "webhook" {
			continue
		}
		data, err := implant.ReadFixture(dir, e)
		if err != nil {
			t.Fatalf("%s: %v", e.ID, err)
		}
		var matches []detect.Match
		switch {
		case strings.Contains(e.Scanner, "ScanSleepMaskXOR"):
			matches = detect.ScanSleepMaskXOR(data)
		case e.Scanner == "ScanAll":
			matches = detect.ScanAll(data, nil)
		default:
			continue
		}
		recovered := 0
		for _, m := range matches {
			if m.Platform != e.ExpectPlatform || m.CredType != e.ExpectCredType {
				continue
			}
			src := "implant_fixture_test"
			if strings.Contains(e.Scanner, "SleepMask") {
				src = "winsta_dll_image_scan"
			}
			if sec := maybeRecoverSecret(m.Platform, m.CredType, m.Value, nil, "fixture_host.exe", 4242, src); sec != nil {
				recovered++
			}
		}
		if recovered == 0 {
			t.Fatalf("%s: maybeRecoverSecret found nothing for %s %s", e.ID, e.ExpectPlatform, e.ExpectCredType)
		}
	}
}

func TestStaticSyntheticCredentialsFileScan(t *testing.T) {
	dir, ok := implant.FixturesDir()
	if !ok {
		t.Skip("fixtures dir missing")
	}
	path := filepath.Join(dir, "static_discord_plain.bin")
	data, err := ReadFile(path)
	if err != nil {
		t.Skipf("static_discord_plain.bin missing: %v", err)
	}
	src := ScanSource{
		Path:   path,
		PID:    1,
		Name:   "python.exe",
		State:  "static_file",
		Signal: []string{"loaded_module_static_scan"},
	}
	creds, secrets, n := FindingsFromBytes("test-run", "LAB", src, data)
	if n < 1 || len(secrets) == 0 {
		t.Fatalf("expected actionable discord secret from static fixture, creds=%d secrets=%d actionable=%d", len(creds), len(secrets), n)
	}
	if secrets[0].Platform != "discord" || secrets[0].CredType != "bot_token" {
		t.Fatalf("unexpected secret %+v", secrets[0])
	}
}