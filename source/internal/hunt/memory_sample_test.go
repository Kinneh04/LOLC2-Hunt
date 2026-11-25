package hunt

import "testing"

func TestValidateMode(t *testing.T) {
	if err := ValidateMode("api-key-only"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateMode("api-key-and-history"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateMode("deep"); err == nil {
		t.Fatal("expected invalid mode")
	}
}

func TestNormalizeMode(t *testing.T) {
	if NormalizeMode("credentials-only") != "api-key-only" {
		t.Fatal(NormalizeMode("credentials-only"))
	}
	if NormalizeMode("credentials-and-timeline") != "api-key-and-history" {
		t.Fatal(NormalizeMode("credentials-and-timeline"))
	}
}

func TestIsC2CarrierIncludesBrowsers(t *testing.T) {
	if !isC2CarrierHost("chrome.exe", `C:\Program Files\Google\Chrome\Application\chrome.exe`) {
		t.Fatal("chrome should be carrier/browser host")
	}
	if !isC2CarrierHost("Discord.exe", `C:\Users\x\AppData\Local\Discord\Discord.exe`) {
		t.Fatal("discord should be carrier")
	}
}

func TestModuleFindingIsConfirmedC2(t *testing.T) {
	if moduleFindingIsConfirmedC2("firefox.exe", `C:\firefox\firefox.exe`, []string{"unsigned_module_in_host_image_dir"}) {
		t.Fatal("browser without static creds must not confirm C2")
	}
	if !moduleFindingIsConfirmedC2("Discord.exe", `C:\Discord\Discord.exe`, []string{"unsigned_module_in_host_image_dir"}) {
		t.Fatal("discord colocated unsigned module should confirm C2")
	}
	if !moduleFindingIsConfirmedC2("Discord.exe", `C:\Discord\Discord.exe`, []string{"static_credentials_on_loaded_module"}) {
		t.Fatal("static creds on module should confirm C2")
	}
}
