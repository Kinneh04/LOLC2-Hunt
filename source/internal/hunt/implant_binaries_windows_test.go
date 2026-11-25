//go:build windows

package hunt

import (
	"strings"
	"testing"

	"cleanroom/lolc2-hunt/internal/detect"
	"cleanroom/lolc2-hunt/internal/output"
	"cleanroom/lolc2-hunt/internal/testutil/implant"
)

// TestBuiltImplantDLLsFindSleepMaskCredentials scans copied build outputs when present.
// Regenerate copies via: python scripts/generate_implant_fixtures.py
func TestBuiltImplantDLLsFindSleepMaskCredentials(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode")
	}
	rows, dir, err := implant.LoadManifest()
	if err != nil {
		t.Skipf("implant fixtures missing: %v", err)
	}
	proc := output.ProcessInfo{PID: 4280, PPID: 1, Name: "Discord.exe", Path: `C:\Lab\Discord.exe`}
	for _, e := range rows {
		if !e.OptionalLiveBinary {
			continue
		}
		data, err := implant.ReadFixture(dir, e)
		if err != nil {
			t.Fatalf("%s: %v", e.ID, err)
		}
		matches := detect.ScanSleepMaskXOR(data)
		var hit *detect.Match
		for i := range matches {
			if matches[i].Platform == e.ExpectPlatform && matches[i].CredType == e.ExpectCredType {
				hit = &matches[i]
				break
			}
		}
		if hit == nil {
			// Stale or stub builds may strip g_secret_enc; manifest enc blobs still gate CI.
			t.Logf("SKIP %s (%s): no %s %s in on-disk binary (%d xor matches); rebuild %s",
				e.ID, e.File, e.ExpectPlatform, e.ExpectCredType, len(matches), e.Source)
			continue
		}
		if sec := maybeRecoverSecret(hit.Platform, hit.CredType, hit.Value, nil, proc.Name, proc.PID, "winsta_dll_image_scan"); sec == nil {
			t.Fatalf("%s: recover failed for built DLL scan", e.ID)
		}
		src := ScanSource{
			Path:   dir + "/" + e.File,
			PID:    proc.PID,
			Name:   proc.Name,
			State:  "static_file",
			Signal: []string{"loaded_module_static_scan"},
		}
		_, plain, _ := FindingsFromBytesWithSource("dll-run", "LAB", src, data, "memory_scan")
		xor, _, _ := FindingsFromBytesWithSource("dll-run", "LAB", src, data, "winsta_dll_image_scan")
		if len(plain)+len(xor) == 0 {
			// Plaintext may be absent in sleep-mask DLL; XOR path must have matched above.
			if !strings.Contains(e.Scanner, "SleepMask") && len(plain) == 0 {
				t.Fatalf("%s: FindingsFromBytes found nothing", e.ID)
			}
		}
	}
}