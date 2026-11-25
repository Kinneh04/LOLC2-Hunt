package hunt

import "testing"

func TestSanitizeCommandLineRejectsEnvironmentBlock(t *testing.T) {
	env := "ALLUSERSPROFILE=C:\\ProgramData\x00APPDATA=C:\\Users\\user\\AppData\\Roaming\x00"
	if got := sanitizeCommandLine(env); got != "" {
		t.Fatalf("expected empty, got len=%d", len(got))
	}
}

func TestSanitizeCommandLineKeepsPythonArgv(t *testing.T) {
	cl := `C:\Python315\python.exe C:\Users\user\Downloads\DF\Cerberos-C2\main\main.py`
	if got := sanitizeCommandLine(cl); got != cl {
		t.Fatalf("unexpected trim: %q", got)
	}
}

func TestModuleFindingWorthEmittingSkipsPythonStdlibNoise(t *testing.T) {
	signals := []string{"unsigned_module", "module_in_user_writable_path", "recent_module_mtime"}
	if moduleFindingWorthEmitting("python.exe", `C:\Python315\DLLs\_ssl.pyd`, signals, 0) {
		t.Fatal("python stdlib-only signals should not emit")
	}
	if !moduleFindingWorthEmitting("python.exe", `C:\Python315\WINSTA.dll`, []string{"dll_search_order_hijack_name_in_image_dir"}, 0) {
		t.Fatal("python hijack signal should emit")
	}
}

func TestShouldCheckAuthenticodeSkipsVendorRuntime(t *testing.T) {
	if shouldCheckAuthenticode(`C:\Program Files\Mozilla Firefox\xul.dll`) {
		t.Fatal("non-hijack Firefox vendor runtime should skip WinVerifyTrust")
	}
	if !shouldCheckAuthenticode(`C:\Program Files\Google\Chrome\Application\chrome_elf.dll`) {
		t.Fatal("chrome_elf.dll must still be Authenticode-checked")
	}
	if !shouldCheckAuthenticode(`C:\Users\user\AppData\Local\Discord\app-1.0.9268\WINSTA.dll`) {
		t.Fatal("user-writable hijack DLL must still be Authenticode-checked")
	}
}