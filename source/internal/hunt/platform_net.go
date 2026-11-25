package hunt

import (
	"net"
	"strings"
)

// c2PlatformFromHost maps a hostname or PTR to discord/telegram/github when obvious.
func c2PlatformFromHost(host string) string {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return ""
	}
	switch {
	case strings.Contains(h, "discord.") || strings.Contains(h, "discordapp.") ||
		strings.HasSuffix(h, ".discord.com") || h == "discord.com" || strings.HasPrefix(h, "gateway.discord"):
		return "discord"
	case strings.Contains(h, "telegram.") || strings.Contains(h, "t.me") ||
		strings.Contains(h, "telethon") || h == "api.telegram.org":
		return "telegram"
	case strings.Contains(h, "github.") || strings.Contains(h, "githubusercontent."):
		return "github"
	}
	return ""
}

var telegramDCNets []*net.IPNet

func init() {
	for _, cidr := range []string{
		"149.154.160.0/20",
		"91.108.4.0/22",
		"91.108.56.0/22",
		"91.105.192.0/23",
		"149.154.164.0/22",
		"149.154.168.0/22",
		"149.154.172.0/22",
	} {
		_, n, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		telegramDCNets = append(telegramDCNets, n)
	}
}

func c2PlatformFromIP(ipStr string) string {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return ""
	}
	for _, n := range telegramDCNets {
		if n.Contains(ip) {
			return "telegram"
		}
	}
	// Discord gateway/API often egresses via Cloudflare (common DF lab pattern).
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 162 && v4[1] == 159 {
			return "discord"
		}
	}
	return ""
}

func c2PlatformHint(ip, host string) string {
	if p := c2PlatformFromHost(host); p != "" {
		return p
	}
	if p := c2PlatformFromIP(ip); p != "" {
		return p
	}
	return ""
}