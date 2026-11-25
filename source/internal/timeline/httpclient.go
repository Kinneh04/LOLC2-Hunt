package timeline

import (
	"net/http"
	"time"
)

const discordBotUserAgent = "DiscordBot (https://discord.com, 1.0)"

var pullHTTPClient = &http.Client{Timeout: 15 * time.Second}

func setDiscordBotHeaders(req *http.Request, token string) {
	req.Header.Set("Authorization", "Bot "+token)
	req.Header.Set("User-Agent", discordBotUserAgent)
}