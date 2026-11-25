package hunt

import "testing"

func TestC2PlatformFromIPDiscordCF(t *testing.T) {
	if c2PlatformFromIP("162.159.128.233") != "discord" {
		t.Fatal("cloudflare discord egress")
	}
}

func TestC2PlatformFromIPTelegramDC(t *testing.T) {
	if c2PlatformFromIP("149.154.167.51") != "telegram" {
		t.Fatal("expected telegram DC match")
	}
	if c2PlatformFromIP("8.8.8.8") != "" {
		t.Fatal("google dns should not match")
	}
}

func TestC2PlatformFromHost(t *testing.T) {
	if c2PlatformFromHost("api.telegram.org") != "telegram" {
		t.Fatal("telegram api host")
	}
	if c2PlatformFromHost("gateway.discord.gg") != "discord" {
		t.Fatal("discord gateway")
	}
	if c2PlatformFromHost("api.github.com") != "github" {
		t.Fatal("github api")
	}
}

func TestIsScriptHost(t *testing.T) {
	if !isScriptHost("powershell.exe") {
		t.Fatal("powershell")
	}
	if isScriptHost("notepad.exe") {
		t.Fatal("notepad")
	}
}