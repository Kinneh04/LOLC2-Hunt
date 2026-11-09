package data

import (
	_ "embed"
	"encoding/csv"
	"strings"
)

//go:embed domains.csv
var domainsCSV []byte

//go:embed allowlist.csv
var allowlistCSV []byte

type DomainEntry struct {
	Platform string
	Domain   string
	Pattern  string
}

type AllowlistEntry struct {
	ProcessName string
	PathPrefix  string
	Note        string
}

func PlatformDomains() []DomainEntry {
	return parseDomains(string(domainsCSV))
}

func Allowlist() []AllowlistEntry {
	return parseAllowlist(string(allowlistCSV))
}

func parseDomains(raw string) []DomainEntry {
	r := csv.NewReader(strings.NewReader(raw))
	r.Comment = '#'
	rows, err := r.ReadAll()
	if err != nil || len(rows) < 2 {
		return nil
	}
	var out []DomainEntry
	for _, row := range rows[1:] {
		if len(row) < 3 {
			continue
		}
		out = append(out, DomainEntry{
			Platform: strings.TrimSpace(row[0]),
			Domain:   strings.TrimSpace(row[1]),
			Pattern:  strings.TrimSpace(row[2]),
		})
	}
	return out
}

func parseAllowlist(raw string) []AllowlistEntry {
	r := csv.NewReader(strings.NewReader(raw))
	r.Comment = '#'
	rows, err := r.ReadAll()
	if err != nil || len(rows) < 2 {
		return nil
	}
	var out []AllowlistEntry
	for _, row := range rows[1:] {
		if len(row) < 2 {
			continue
		}
		note := ""
		if len(row) > 2 {
			note = row[2]
		}
		out = append(out, AllowlistEntry{
			ProcessName: strings.TrimSpace(row[0]),
			PathPrefix:  strings.TrimSpace(row[1]),
			Note:        strings.TrimSpace(note),
		})
	}
	return out
}

func DomainMatchesHost(host string) (platform string, ok bool) {
	host = strings.ToLower(strings.TrimSpace(host))
	for _, d := range PlatformDomains() {
		dom := strings.ToLower(d.Domain)
		switch d.Pattern {
		case "suffix":
			if strings.HasSuffix(host, dom) || host == strings.TrimPrefix(dom, ".") {
				return d.Platform, true
			}
		default:
			if host == dom || strings.HasSuffix(host, "."+dom) {
				return d.Platform, true
			}
		}
	}
	return "", false
}

func IsAllowlisted(processName, path string) bool {
	pn := strings.ToLower(processName)
	pl := strings.ToLower(path)
	for _, a := range Allowlist() {
		if strings.EqualFold(a.ProcessName, pn) && strings.HasPrefix(pl, strings.ToLower(a.PathPrefix)) {
			return true
		}
	}
	return false
}
