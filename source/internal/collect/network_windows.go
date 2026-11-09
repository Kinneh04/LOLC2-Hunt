//go:build windows

package collect

import (
	"os/exec"
	"strings"
)

func DNSCacheEntries() map[string]struct{} {
	out := make(map[string]struct{})
	cmd := exec.Command("ipconfig", "/displaydns")
	b, err := cmd.Output()
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(strings.ToLower(line), "record name") {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		host := strings.TrimSpace(parts[1])
		if host != "" && host != "." {
			out[strings.ToLower(host)] = struct{}{}
		}
	}
	return out
}

func ProcessHasPlatformDNS(dns map[string]struct{}, match func(host string) (string, bool)) (platform string, ok bool) {
	for host := range dns {
		if p, m := match(host); m {
			return p, true
		}
	}
	return "", false
}
