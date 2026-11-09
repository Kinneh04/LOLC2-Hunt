package timeline

import (
	"fmt"
	"io"
	"net/http"
	"strings"
)

func githubGETBytes(token, path string) ([]byte, error) {
	if strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf("empty github token")
	}
	req, err := http.NewRequest(http.MethodGet, githubAPIv3+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", githubAuthHeader(token))
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "LOLC2-Hunt-Timeline/1.0 (authorized forensics)")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("github api %s: %s", resp.Status, string(body))
	}
	return body, nil
}
