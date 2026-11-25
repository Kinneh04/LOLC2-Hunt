package telegramapi

import (
	"encoding/json"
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

// BotTokenAuthorized returns whether token succeeds Telegram getMe.
func BotTokenAuthorized(token string) bool {
	token = strings.TrimSpace(token)
	if token == "" || !strings.Contains(token, ":") {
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
	url := "https://api.telegram.org/bot" + token + "/getMe"
	resp, err := httpClient.Get(url)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return false
	}
	var payload struct {
		OK bool `json:"ok"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return false
	}
	return payload.OK
}