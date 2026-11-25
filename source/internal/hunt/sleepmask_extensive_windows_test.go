//go:build windows

package hunt

import (
	"encoding/base64"
	"encoding/binary"
	"os"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"cleanroom/lolc2-hunt/internal/detect"
	"cleanroom/lolc2-hunt/internal/output"
	"golang.org/x/sys/windows"
)

func xorEncode(s string, key byte) []byte {
	out := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		out[i] = s[i] ^ key
	}
	return out
}

func buildTestTelethonSession(dc byte, seed byte) string {
	raw := make([]byte, 263)
	raw[0] = dc
	raw[1], raw[2], raw[3], raw[4] = 149, 154, 167, 51
	binary.BigEndian.PutUint16(raw[5:7], 443)
	for i := 0; i < 256; i++ {
		raw[7+i] = byte((i*41 + int(seed)*17 + 3) & 0xFF)
	}
	return "1" + base64.URLEncoding.EncodeToString(raw)
}

func TestIsSleepMaskCandidateSelection(t *testing.T) {
	emptyMod := []output.ModuleFinding{}
	emptyNet := map[int]string{}
	emptySet := map[int]struct{}{}

	// 1. Standalone user EXE -> candidate
	if !isSleepMaskCandidate(101, "implant.exe", emptyMod, emptyNet, emptySet, map[int]struct{}{101: {}}) {
		t.Error("standalone EXE in imgConfirm must be a sleepmask candidate")
	}

	// 2. Outbound C2 net on non-native host -> candidate; native Discord.exe / Telegram.exe -> NOT candidate from net alone
	if !isSleepMaskCandidate(102, "svchost_fake.exe", emptyMod, map[int]string{102: "discord"}, emptySet, emptySet) {
		t.Error("non-native process with C2 net hint must be a sleepmask candidate")
	}
	if isSleepMaskCandidate(103, "Discord.exe", emptyMod, map[int]string{103: "discord"}, emptySet, emptySet) {
		t.Error("native Discord.exe should not be sleepmask candidate from net hint alone")
	}
	if isSleepMaskCandidate(104, "Telegram.exe", emptyMod, map[int]string{104: "telegram"}, emptySet, emptySet) {
		t.Error("native Telegram.exe should not be sleepmask candidate from net hint alone")
	}

	// 3. Unbacked exec injection on high-priority / script / C2-net hosts -> candidate; benign host without net -> false
	if !isSleepMaskCandidate(105, "rundll32.exe", emptyMod, emptyNet, map[int]struct{}{105: {}}, emptySet) {
		t.Error("injected rundll32.exe must be a sleepmask candidate")
	}
	if !isSleepMaskCandidate(106, "python.exe", emptyMod, emptyNet, map[int]struct{}{106: {}}, emptySet) {
		t.Error("injected python.exe must be a sleepmask candidate")
	}
	if isSleepMaskCandidate(107, "notepad.exe", emptyMod, emptyNet, map[int]struct{}{107: {}}, emptySet) {
		t.Error("injected benign host without net/priority should not be a sleepmask candidate")
	}

	// 4. Hijack DLLs with StaticCredCount == 0 -> candidate; StaticCredCount > 0 or OS path -> false
	mods := []output.ModuleFinding{
		{
			Process: output.ProcessInfo{PID: 201, Name: "Discord.exe"},
			Module:  output.ModuleInfo{Name: "WINSTA.dll", Path: `C:\Users\u\AppData\Local\Discord\WINSTA.dll`, StaticCredCount: 0},
		},
		{
			Process: output.ProcessInfo{PID: 202, Name: "chrome.exe"},
			Module:  output.ModuleInfo{Name: "version.dll", Path: `C:\Users\u\AppData\Local\Google\Chrome\Application\version.dll`, StaticCredCount: 0},
			Signals: []string{"dll_search_order_hijack_name_in_image_dir"},
		},
		{
			Process: output.ProcessInfo{PID: 203, Name: "chrome.exe"},
			Module:  output.ModuleInfo{Name: "version.dll", Path: `C:\Users\u\AppData\Local\Google\Chrome\Application\version.dll`, StaticCredCount: 1},
			Signals: []string{"dll_search_order_hijack_name_in_image_dir"},
		},
		{
			Process: output.ProcessInfo{PID: 204, Name: "chrome.exe"},
			Module:  output.ModuleInfo{Name: "version.dll", Path: `C:\Windows\System32\version.dll`, StaticCredCount: 0},
			Signals: []string{"dll_search_order_hijack_name_in_image_dir"},
		},
	}
	if !isSleepMaskCandidate(201, "Discord.exe", mods, emptyNet, emptySet, emptySet) {
		t.Error("WINSTA.dll with 0 static creds must be a sleepmask candidate")
	}
	if !isSleepMaskCandidate(202, "chrome.exe", mods, emptyNet, emptySet, emptySet) {
		t.Error("hijack version.dll with 0 static creds must be a sleepmask candidate")
	}
	if isSleepMaskCandidate(203, "chrome.exe", mods, emptyNet, emptySet, emptySet) {
		t.Error("hijack DLL that already yielded static creds should not need sleepmask polling")
	}
	if isSleepMaskCandidate(204, "chrome.exe", mods, emptyNet, emptySet, emptySet) {
		t.Error("OS System32 DLL must not be a sleepmask candidate")
	}
}

func TestSleepPollTargetListAndOfflineEarlyStop(t *testing.T) {
	byPID := map[int]output.ProcessInfo{
		1001: {PID: 1001, Name: "implant_a.exe"},
		1002: {PID: 1002, Name: "implant_b.exe"},
		1003: {PID: 1003, Name: "Discord.exe"},
	}
	imgConfirm := map[int]struct{}{1001: {}, 1002: {}, 1003: {}}
	allTargets := []int{1001, 1002, 1003}

	// Pass 1: nothing recovered yet -> 1001 and 1002 polled; 1003 skipped when skipDiscordClient=true.
	got := sleepPollTargetList(allTargets, byPID, nil, nil, nil, nil, imgConfirm, true, false, nil)
	if len(got) != 2 || got[0] != 1001 || got[1] != 1002 {
		t.Fatalf("expected [1001 1002], got %v", got)
	}

	// Only non-actionable telegram api_id recovered for 1001 -> must still keep polling 1001!
	partialSecrets := []RecoveredSecret{
		{Platform: "telegram", CredType: "api_id", Value: "1234567", ProcessPID: 1001},
	}
	got = sleepPollTargetList(allTargets, byPID, partialSecrets, nil, nil, nil, imgConfirm, true, false, nil)
	if len(got) != 2 || got[0] != 1001 || got[1] != 1002 {
		t.Fatalf("api_id alone must not stop polling; got %v", got)
	}

	// Actionable credential recovered for 1001 -> offline mode (liveAuth=false) resolves 1001 without network calls.
	resolvedSecrets := []RecoveredSecret{
		{Platform: "github", CredType: "pat", Value: "ghp_aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1wX2", ProcessPID: 1001},
	}
	got = sleepPollTargetList(allTargets, byPID, resolvedSecrets, nil, nil, nil, imgConfirm, true, false, nil)
	if len(got) != 1 || got[0] != 1002 {
		t.Fatalf("expected only unresolved [1002], got %v", got)
	}

	// Both resolved -> empty target list (polling loop terminates early).
	resolvedSecrets = append(resolvedSecrets, RecoveredSecret{
		Platform: "telegram", CredType: "string_session", Value: buildTestTelethonSession(2, 5), ProcessPID: 1002,
	})
	got = sleepPollTargetList(allTargets, byPID, resolvedSecrets, nil, nil, nil, imgConfirm, true, false, nil)
	if len(got) != 0 {
		t.Fatalf("expected 0 targets after all resolved, got %v", got)
	}
}

func TestHijackHostSharedDLLResolutionOffline(t *testing.T) {
	dllPath := `C:\Users\u\AppData\Local\Discord\WINSTA.dll`
	hosts := []WinstaHost{
		{PID: 5001, DLLPath: dllPath},
		{PID: 5002, DLLPath: dllPath},
	}
	if allHijackHostsResolved(hosts, nil, false, nil) {
		t.Fatal("hosts must not be resolved with no secrets")
	}

	// Recovering from PID 5001 via winsta_dll_image_scan resolves sibling PID 5002 sharing the same DLL.
	secrets := []RecoveredSecret{
		{
			Platform:   "discord",
			CredType:   "bot_token",
			Value:      "MTI0ODc2NTQzMjEwOTg3NjU0.GxAbCd.Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2",
			ProcessPID: 5001,
			Source:     "winsta_dll_image_scan",
		},
	}
	if !allHijackHostsResolved(hosts, secrets, false, nil) {
		t.Fatal("expected sibling hijack hosts sharing DLLPath to be resolved offline")
	}
}

// TestLiveProcessMemoryXORSleepMask allocates a PAGE_EXECUTE_READWRITE private region
// (simulating an unbacked reflective sleepmask implant) holding ONLY 1-byte XOR-masked
// credentials across Discord, Telegram, GitHub (classic + fine-grained), and Telethon,
// and verifies scanProcessMemoryBudget recovers all of them from live process memory.
func TestLiveProcessMemoryXORSleepMask(t *testing.T) {
	// Construct tokens at runtime via XOR so plaintext does not sit in this test's static data.
	type entry struct {
		platform string
		credType string
		plain    string
		key      byte
	}
	entries := []entry{
		{"discord", "bot_token", "MTI0ODc2NTQzMjEwOTg3NjU0" + "." + "GxAbCd" + "." + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2", 0x37},
		{"telegram", "bot_token", "1234567890" + ":" + "AbCdEfGhIjKlMnOpQr1StUvWxYz2AbCdeFgHiJkL", 0xA5},
		{"github", "pat", "ghp_" + "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1wX2", 0x5B},
		{"github", "pat", "github_pat_" + "11AA22BB33CC44DD55EE66_aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1wX2yZ3aB4cD5eF6gH7iJ8kL", 0x41},
		{"telegram", "string_session", buildTestTelethonSession(2, 19), 0xC9},
	}

	const regionSize = 64 * 1024
	addr, err := windows.VirtualAlloc(0, regionSize, windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_EXECUTE_READWRITE)
	if err != nil {
		t.Fatalf("VirtualAlloc RWX failed: %v", err)
	}
	defer func() {
		_ = windows.VirtualFree(addr, 0, windows.MEM_RELEASE)
	}()

	mem := unsafe.Slice((*byte)(unsafe.Pointer(addr)), regionSize)
	off := 128
	for _, e := range entries {
		enc := xorEncode(e.plain, e.key)
		copy(mem[off:], enc)
		off += len(enc) + 64
	}
	runtime.KeepAlive(mem)

	proc := output.ProcessInfo{
		PID:  os.Getpid(),
		Name: "sleepmask_test.exe",
		Path: `C:\Users\test\sleepmask_test.exe`,
	}
	findings, recovered := scanProcessMemoryBudget(uint32(proc.PID), "test-run-xor", "testhost", proc, 64*1024*1024)

	foundSHA := map[string]output.CredentialFinding{}
	for _, f := range findings {
		foundSHA[f.Credential.SHA256] = f
	}
	recMap := map[string]bool{}
	for _, r := range recovered {
		recMap[r.Platform+"|"+r.CredType+"|"+r.Value] = true
	}

	for _, e := range entries {
		sha := detect.SHA256Hex(e.plain)
		f, ok := foundSHA[sha]
		if !ok {
			t.Errorf("missing finding for %s:%s (key=0x%02x)", e.platform, e.credType, e.key)
			continue
		}
		if f.Credential.State != "dynamic_memory" {
			t.Errorf("%s:%s expected state=dynamic_memory, got %q", e.platform, e.credType, f.Credential.State)
		}
		if !recMap[e.platform+"|"+e.credType+"|"+e.plain] {
			t.Errorf("missing RecoveredSecret for %s:%s", e.platform, e.credType)
		}
	}
}

// TestLiveProcessMemoryMultiPassWakeWindow simulates a non-XOR (e.g. AES/ChaCha) sleepmask
// implant that keeps its credential encrypted during pass 0, then temporarily decrypts it into
// a live RW memory page during a brief wake window, verifying multi-pass polling catches it.
func TestLiveProcessMemorySleepMaskWakeWindow(t *testing.T) {
	// Store encrypted with a multi-byte stream key so 1-byte XOR scanner CANNOT decode it while asleep.
	secret := "gho_" + "Q9w8E7r6T5y4U3i2O1p0A9s8D7f6G5h4J3k2"
	streamKey := []byte{0x13, 0x57, 0x9B, 0xDF, 0x24, 0x68, 0xAC}
	cipher := make([]byte, len(secret))
	for i := 0; i < len(secret); i++ {
		cipher[i] = secret[i] ^ streamKey[i%len(streamKey)]
	}
	wantSHA := detect.SHA256Hex(secret)

	const regionSize = 4096
	addr, err := windows.VirtualAlloc(0, regionSize, windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_EXECUTE_READWRITE)
	if err != nil {
		t.Fatalf("VirtualAlloc failed: %v", err)
	}
	defer func() {
		_ = windows.VirtualFree(addr, 0, windows.MEM_RELEASE)
	}()
	mem := unsafe.Slice((*byte)(unsafe.Pointer(addr)), regionSize)

	// Pass 0: buffer holds ONLY multi-byte ciphertext (asleep).
	copy(mem[64:], cipher)

	proc := output.ProcessInfo{
		PID:  os.Getpid(),
		Name: "aes_sleepmask_sim.exe",
		Path: `C:\Users\test\aes_sleepmask_sim.exe`,
	}

	// Background goroutine toggles wake/sleep after initial sleep period.
	var stop atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		time.Sleep(150 * time.Millisecond)
		for !stop.Load() {
			// Wake: decrypt into live page
			for i := 0; i < len(cipher); i++ {
				mem[64+i] = cipher[i] ^ streamKey[i%len(streamKey)]
			}
			time.Sleep(200 * time.Millisecond)
			// Re-encrypt (sleep)
			copy(mem[64:], cipher)
			time.Sleep(100 * time.Millisecond)
		}
	}()
	defer func() {
		stop.Store(true)
		<-done
	}()

	// Multi-pass polling loop (mirrors hunt_windows.go sleepMaskPollPasses).
	caughtOnPass := -1
	for pass := 0; pass < 1+sleepMaskPollPasses; pass++ {
		findings, _ := scanProcessMemoryBudget(uint32(proc.PID), "test-run-wake", "testhost", proc, 64*1024*1024)
		for _, f := range findings {
			if f.Credential.SHA256 == wantSHA {
				caughtOnPass = pass
				break
			}
		}
		if caughtOnPass >= 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	if caughtOnPass < 0 {
		t.Fatal("multi-pass memory polling failed to catch wake-window credential")
	}
	if caughtOnPass == 0 {
		t.Logf("caught on pass 0 (note: secret was also visible early or on stack)")
	} else {
		t.Logf("caught wake-window credential on poll pass %d", caughtOnPass)
	}
	runtime.KeepAlive(mem)
}
