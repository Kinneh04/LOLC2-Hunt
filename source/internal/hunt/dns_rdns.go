package hunt

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"
)

const rdnsTimeout = 200 * time.Millisecond

type netEnricher struct {
	mu        sync.Mutex
	ipToHost  map[string]string
	hostCache map[string]string // ip -> resolved name from rdns
	dnsTable  map[string]string // ip -> name from dns cache
}

func newNetEnricher(dnsCache map[string]string) *netEnricher {
	if dnsCache == nil {
		dnsCache = map[string]string{}
	}
	return &netEnricher{
		ipToHost:  map[string]string{},
		hostCache: map[string]string{},
		dnsTable:  dnsCache,
	}
}

func (e *netEnricher) cachedHost(ip string) string {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return ""
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if h, ok := e.hostCache[ip]; ok {
		return h
	}
	if h, ok := e.dnsTable[ip]; ok && h != "" {
		e.hostCache[ip] = h
		return h
	}
	return ""
}

func (e *netEnricher) remoteHost(ip string) string {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return ""
	}
	e.mu.Lock()
	if h, ok := e.hostCache[ip]; ok {
		e.mu.Unlock()
		return h
	}
	if h, ok := e.dnsTable[ip]; ok && h != "" {
		e.hostCache[ip] = h
		e.mu.Unlock()
		return h
	}
	e.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), rdnsTimeout)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(ctx, ip)
	host := ""
	if err == nil && len(names) > 0 {
		host = strings.TrimSpace(names[0])
	}

	e.mu.Lock()
	e.hostCache[ip] = host
	e.mu.Unlock()
	return host
}
