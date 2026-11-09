//go:build windows

package tests

import (
	"os"
	"path/filepath"
	"testing"

	"lolc2-hunt/internal/collect"
	"lolc2-hunt/internal/detect"
)

func dfRoot(t *testing.T) string {
	t.Helper()
	if r := os.Getenv("DF_ROOT"); r != "" {
		return r
	}
	// lolc2-hunt/tests -> DF
	return filepath.Clean(filepath.Join("..", ".."))
}

func scanFile(t *testing.T, path string) []detect.Match {
	t.Helper()
	data, err := collect.ReadFileForScan(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return detect.ScanBytes(data, 64)
}

func TestDiscordPOC_SourceArtifacts(t *testing.T) {
	root := dfRoot(t)
	cases := []struct {
		name     string
		path     string
		wantPlat string
		wantCred string
	}{
		{"Python-Trojan", filepath.Join(root, "Python-Trojan", "main.py"), "discord", "bot_token"},
		{"Cerberos-C2", filepath.Join(root, "Cerberos-C2", "main", "main.py"), "discord", ""},
		{"DiscordGo", filepath.Join(root, "DiscordGo", "pkg", "util", "variables.go"), "discord", "bot_token"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := os.Stat(tc.path); err != nil {
				t.Skipf("missing %s", tc.path)
			}
			matches := scanFile(t, tc.path)
			if len(matches) == 0 {
				t.Fatalf("no credential patterns in %s", tc.path)
			}
			found := false
			for _, m := range matches {
				if tc.wantPlat != "" && m.Platform == tc.wantPlat {
					if tc.wantCred == "" || m.CredType == tc.wantCred {
						found = true
						break
					}
				}
				if tc.wantPlat == "" && (m.CredType == "webhook" || m.CredType == "bot_token") {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected discord credentials in %s, got %+v", tc.path, matches)
			}
		})
	}
}

func TestDiscordPOC_BuiltBinaries(t *testing.T) {
	root := dfRoot(t)
	bins := []string{
		filepath.Join(root, "Python-Trojan", "dist", "Python-Trojan.exe"),
		filepath.Join(root, "Cerberos-C2", "dist", "Cerberos-C2.exe"),
		filepath.Join(root, "DiscordGo", "bin", "windows-agent.exe"),
	}
	for _, bin := range bins {
		t.Run(filepath.Base(bin), func(t *testing.T) {
			if _, err := os.Stat(bin); err != nil {
				t.Skipf("missing %s", bin)
			}
			matches := scanFile(t, bin)
			if len(matches) > 0 {
				t.Logf("static strings in binary: %d matches (e.g. %s %s)", len(matches), matches[0].Platform, matches[0].CredType)
				return
			}
			t.Log("no plaintext credentials in on-disk binary (PyInstaller compression likely); use live process memory scan")
		})
	}
}
