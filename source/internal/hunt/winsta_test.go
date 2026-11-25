package hunt

import (
	"testing"

	"cleanroom/lolc2-hunt/internal/output"
)

func TestWinstaHostsFromFindings(t *testing.T) {
	rows := []output.ModuleFinding{
		{
			Process: output.ProcessInfo{PID: 100, Name: "Discord.exe"},
			Module:  output.ModuleInfo{Name: "WINSTA.dll", Path: `C:\Discord\WINSTA.dll`},
		},
		{
			Process: output.ProcessInfo{PID: 100, Name: "Discord.exe"},
			Module:  output.ModuleInfo{Name: "ffmpeg.dll", Path: `C:\Discord\ffmpeg.dll`},
		},
	}
	hosts := WinstaHostsFromFindings(rows)
	if len(hosts) != 1 || hosts[0].PID != 100 {
		t.Fatalf("expected one winsta host, got %+v", hosts)
	}
}

func TestHijackModuleHostsIgnoresOSPaths(t *testing.T) {
	rows := []output.ModuleFinding{
		{
			Process: output.ProcessInfo{PID: 200, Name: "dllhost.exe"},
			Module:  output.ModuleInfo{Name: "uxtheme.dll", Path: `C:\WINDOWS\system32\uxtheme.dll`},
			Signals: []string{"dll_search_order_hijack_name_in_image_dir"},
		},
		{
			Process: output.ProcessInfo{PID: 300, Name: "chrome.exe"},
			Module:  output.ModuleInfo{Name: "version.dll", Path: `C:\Users\user\AppData\Local\Google\Chrome\Application\version.dll`},
			Signals: []string{"dll_search_order_hijack_name_in_image_dir"},
		},
	}
	hosts := HijackModuleHostsFromFindings(rows)
	if len(hosts) != 1 || hosts[0].PID != 300 {
		t.Fatalf("expected only non-OS hijack host pid 300, got %+v", hosts)
	}
}

func TestModuleEmitAndStandardPathNoiseReduction(t *testing.T) {
	if isNonStandardBinaryPath(`C:\WINDOWS\SystemApps\SearchHost.exe`) {
		t.Fatal("SystemApps should be standard OS path")
	}
	if isNonStandardBinaryPath(`svchost.exe`) {
		t.Fatal("bare system process name without directory should not be flagged non-standard")
	}
	if !isNonStandardBinaryPath(`C:\Users\user\Downloads\implant.exe`) {
		t.Fatal("Downloads EXE should be non-standard")
	}
	if moduleFindingWorthEmitting("Discord.exe", `C:\Users\user\AppData\Local\Discord\app-1.0.9268\ffmpeg.dll`, []string{"unsigned_module_in_host_image_dir"}, 0) {
		t.Fatal("known Electron ffmpeg.dll without hijack/static creds should not emit")
	}
	if !moduleFindingWorthEmitting("Discord.exe", `C:\Users\user\AppData\Local\Discord\app-1.0.9268\WINSTA.dll`, []string{"dll_search_order_hijack_name_in_image_dir"}, 0) {
		t.Fatal("WINSTA hijack DLL must emit")
	}
}

func TestOrderModuleRegionsPrioritizesWritableAndCapsBudget(t *testing.T) {
	in := []moduleMemRegion{
		{base: 0x1000, size: 4096, writable: false},
		{base: 0x2000, size: 8192, writable: true},
		{base: 0x4000, size: 8192, writable: false},
	}
	got := orderModuleRegions(in, 10240)
	if len(got) != 2 {
		t.Fatalf("expected 2 capped regions, got %+v", got)
	}
	if !got[0].writable || got[0].base != 0x2000 || got[0].size != 8192 {
		t.Fatalf("writable region must come first: %+v", got[0])
	}
	if got[1].writable || got[1].base != 0x1000 || got[1].size != 2048 {
		t.Fatalf("expected remainder cap 2048 on readonly region, got %+v", got[1])
	}
}
