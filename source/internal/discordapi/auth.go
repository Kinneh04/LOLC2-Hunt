package discordapi

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

const authTimeout = 4 * time.Second

var (
	authCache   = map[string]bool{}
	authCacheMu sync.Mutex
	httpClient  = &http.Client{Timeout: authTimeout}
)

// BotTokenAuthorized returns whether token succeeds Discord GET /users/@me as Bot.
func BotTokenAuthorized(token string) bool {
	token = strings.TrimSpace(token)
	if token == "" {
		return false
	}
	authCacheMu.Lock()
	if v, ok := authCache[token]; ok {
		authCacheMu.Unlock()
		return v
	}
	authCacheMu.Unlock()

	ok := botTokenAuthorizedLive(token)

	authCacheMu.Lock()
	authCache[token] = ok
	authCacheMu.Unlock()
	return ok
}

func botTokenAuthorizedLive(token string) bool {
	req, err := http.NewRequest(http.MethodGet, "https://discord.com/api/v10/users/@me", nil)
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", "Bot "+token)
	req.Header.Set("User-Agent", "DiscordBot (https://discord.com, 1.0)")
	resp, err := httpClient.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode == http.StatusOK
}

// ResetAuthCache clears cached @me results (tests only).
func ResetAuthCache() {
	authCacheMu.Lock()
	authCache = map[string]bool{}
	authCacheMu.Unlock()
}