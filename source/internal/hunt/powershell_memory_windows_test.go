//go:build windows

package hunt

import (
	"encoding/base64"
	"os/exec"
	"testing"
	"time"

	"cleanroom/lolc2-hunt/internal/detect"
	"cleanroom/lolc2-hunt/internal/output"
)

func TestPowerShellDiscordTokenMemoryRecovery(t *testing.T) {
	// Synthetic Discord bot token (valid shape: base64(digits).ts.hmac, never a real secret).
	part0 := base64.RawURLEncoding.EncodeToString([]byte("123456789012345678"))
	token := part0 + ".GhIjKl.MnOpQrStUvWxYz0123456789_-AbCdEfGh"
	if !detect.ValidDiscordBotToken(token) {
		t.Fatalf("synthetic token failed validation: %s", token)
	}

	// Build the token at runtime from pieces so it is NOT on the command line (matching discord-l3-agent.ps1).
	psScript := `$p0 = [Text.Encoding]::ASCII.GetString([Convert]::FromBase64String('` +
		base64.StdEncoding.EncodeToString([]byte(part0)) +
		`')); $p1 = 'GhIjKl'; $p2 = 'MnOpQrStUvWxYz0123456789_-AbCdEfGh'; ` +
		`$script:BotToken = "$p0.$p1.$p2"; ` +
		`$script:DiscyResidentToken = [string]::Copy($script:BotToken); ` +
		`$script:Headers = @{ Authorization = "Bot $script:BotToken"; 'User-Agent' = 'discy-ps-l3/1.0' }; ` +
		`Start-Sleep -Seconds 30`

	cmd := exec.Command("powershell.exe", "-NoProfile", "-WindowStyle", "Hidden", "-Command", psScript)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start powershell: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()

	time.Sleep(2500 * time.Millisecond)

	pid := cmd.Process.Pid
	proc := output.ProcessInfo{
		PID:  pid,
		Name: "powershell.exe",
		Path: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
	}

	findings, secrets := scanProcessMemoryBudget(uint32(pid), "test-ps", "TEST", proc, 64*1024*1024)
	if len(findings) == 0 || len(secrets) == 0 {
		t.Fatalf("expected scanProcessMemoryBudget to recover synthetic Discord bot token from powershell.exe, got findings=%d secrets=%d",
			len(findings), len(secrets))
	}
	found := false
	for _, s := range secrets {
		if s.Platform == "discord" && s.CredType == "bot_token" && s.Value == token {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("recovered %d secrets, none matched expected synthetic discord bot_token", len(secrets))
	}
}

func TestMemoryScanTargetsPrioritizesC2NetScriptHost(t *testing.T) {
	procs := []output.ProcessInfo{
		{PID: 1000, Name: "powershell.exe", Path: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`},
		{PID: 2000, Name: "powershell.exe", Path: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`},
	}
	confirmed := map[int]struct{}{
		1000: {},
		2000: {},
	}
	c2Net := map[int]string{
		2000: "discord",
	}
	targets := memoryScanTargets(procs, confirmed, nil, c2Net)
	if len(targets) == 0 || targets[0] != 2000 {
		t.Fatalf("expected c2Net powershell PID 2000 to be prioritized first, got %v", targets)
	}
}
