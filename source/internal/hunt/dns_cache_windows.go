//go:build windows

package hunt

import (
	"bufio"
	"bytes"
	"net"
	"os/exec"
	"regexp"
	"strings"
)

var dnsNameLine = regexp.MustCompile(`(?i)^Record\s+Name\s*:\s*(.+)$`)
var dnsARecord = regexp.MustCompile(`(?i)^(?:A|AAAA)\s*\([^)]*\)\s*:\s*(\S+)`)

// loadDNSCache builds ip -> lowercased hostname from the Windows resolver cache.
func loadDNSCache() map[string]string {
	out := parseDisplayDNS()
	return out
}

func parseDisplayDNS() map[string]string {
	ipToName := map[string]string{}
	cmd := exec.Command("ipconfig", "/displaydns")
	raw, err := cmd.Output()
	if err != nil || len(raw) == 0 {
		return ipToName
	}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	var currentName string
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if m := dnsNameLine.FindStringSubmatch(line); len(m) == 2 {
			currentName = strings.ToLower(strings.TrimSpace(m[1]))
			if currentName == "" {
				continue
			}
			continue
		}
		if currentName == "" {
			continue
		}
		if strings.HasPrefix(line, "Record Name") || strings.HasPrefix(line, "Record Type") {
			continue
		}
		if m := dnsARecord.FindStringSubmatch(line); len(m) == 2 {
			ipStr := strings.TrimSpace(m[1])
			if ip := net.ParseIP(ipStr); ip != nil && ipToName[ipStr] == "" {
				ipToName[ipStr] = currentName
			}
			continue
		}
		// "A (Host) Record . . . : 1.2.3.4"
		if strings.Contains(line, "Record") && strings.Contains(line, ":") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) != 2 {
				continue
			}
			ipStr := strings.TrimSpace(parts[1])
			if ip := net.ParseIP(ipStr); ip != nil {
				ipToName[ipStr] = currentName
			}
		}
	}
	return ipToName
}