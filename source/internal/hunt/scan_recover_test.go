package hunt

import "testing"

func TestMaybeRecoverSecretPowerShellTelegram(t *testing.T) {
	val := "1234567890:AbCdEfGhIjKlMnOpQr1StUvWxYz2AbCde"
	s := maybeRecoverSecret("telegram", "bot_token", val, nil, "powershell.exe", 42, "memory_scan")
	if s == nil {
		t.Fatal("expected recover telegram token from powershell")
	}
}

func TestMaybeRecoverSecretBearerGitHubPAT(t *testing.T) {
	s := maybeRecoverSecret("github", "pat", "Bearer github_pat_11AAAAbbbbCCCCddddEEEEffffGGGG", nil, "code.exe", 99, "memory_scan")
	if s == nil {
		t.Fatal("Bearer github_pat should recover")
	}
}