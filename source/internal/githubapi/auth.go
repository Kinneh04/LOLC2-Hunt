package githubapi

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

// PATAuthorized returns whether token succeeds GET /user.
func PATAuthorized(token string) bool {
	token = strings.TrimPrefix(strings.TrimSpace(token), "Bearer ")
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

	ok := patAuthorizedLive(token)

	authCacheMu.Lock()
	authCache[token] = ok
	authCacheMu.Unlock()
	return ok
}

func patAuthorizedLive(token string) bool {
	req, err := http.NewRequest(http.MethodGet, "https://api.github.com/user", nil)
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode == http.StatusOK
}