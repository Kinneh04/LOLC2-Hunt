//go:build windows

package hunt

import (
	"bufio"
	"bytes"
	"net"
	"os/exec"
	"os"
	"strconv"
	"strings"

	"cleanroom/lolc2-hunt/internal/output"
)

// triageOutboundConns runs one netstat pass; enriches with DNS/RDNS and C2 platform hints.
func triageOutboundConns(runID, host string, procs []output.ProcessInfo) ([]output.ConnectionFinding, map[int]string) {
	selfPID := os.Getpid()
	pidPath := map[int]string{}
	pidName := map[int]string{}
	for _, p := range procs {
		if p.PID > 0 && p.PID != selfPID && !strings.EqualFold(p.Name, "lolc2-hunt.exe") {
			pidPath[p.PID] = p.Path
			pidName[p.PID] = p.Name
		}
	}
	out, err := exec.Command("netstat.exe", "-ano").Output()
	if err != nil {
		return nil, nil
	}
	enrich := newNetEnricher(loadDNSCache())
	c2NetPIDs := map[int]string{}
	var findings []output.ConnectionFinding
	seen := map[string]struct{}{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "TCP") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		if !strings.EqualFold(fields[3], "ESTABLISHED") {
			continue
		}
		pid, err := strconv.Atoi(fields[4])
		if err != nil || pid <= 4 {
			continue
		}
		path := pidPath[pid]
		name := pidName[pid]
		if path == "" && name == "" {
			continue
		}
		remote := fields[2]
		hostIP, port, err := net.SplitHostPort(remote)
		if err != nil {
			continue
		}
		if !foreignEndpointHost(hostIP, port) {
			continue
		}

		scriptHost := isLOLBINOutboundHost(name, path)
		benignDev := isBenignDevToolPath(path)
		nonStandard := isNonStandardBinaryPath(path) && !benignDev
		carrier := isC2CarrierHost(filepathBase(path), path)
		standalone := isStandaloneUserEXE(name, path)

		cachedHost := enrich.cachedHost(hostIP)
		hint := c2PlatformHint(hostIP, cachedHost)

		allow := false
		if nonStandard || carrier {
			allow = true
		}
		if scriptHost && foreignPortOK(port) {
			allow = true
		}
		if standalone && foreignPortOK(port) {
			allow = true
		}
		if hint != "" && (scriptHost || nonStandard || carrier || standalone || benignDev) {
			allow = true
		}
		if !allow {
			continue
		}

		remoteHost := cachedHost
		if remoteHost == "" && hint == "" {
			remoteHost = enrich.remoteHost(hostIP)
			hint = c2PlatformHint(hostIP, remoteHost)
		}

		key := strconv.Itoa(pid) + "|" + remote
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}

		signals := []string{"foreign_established"}
		if nonStandard || standalone {
			signals = append(signals, "suspicious_binary_outbound_tcp")
		}
		if scriptHost {
			signals = append(signals, "script_host_outbound_tcp")
		}
		if hint != "" {
			signals = append(signals, "c2_platform_hint:"+hint)
			if prev, ok := c2NetPIDs[pid]; !ok || prev == "" {
				c2NetPIDs[pid] = hint
			}
		}
		if remoteHost != "" {
			signals = append(signals, "dns_resolved_remote")
		}

		proc := procByPID(procs, pid)
		findings = append(findings, output.ConnectionFinding{
			SchemaVersion: output.SchemaVersion,
			RecordType:    "connection_finding",
			RunID:         runID,
			Host:          host,
			Process:       proc,
			Remote:        remote,
			RemoteHost:    remoteHost,
			PlatformHint:  hint,
			State:         "established",
			Signals:       signals,
		})
	}
	return findings, c2NetPIDs
}

func foreignPortOK(port string) bool {
	return port == "443" || port == "8443" || port == "80"
}

func foreignEndpointHost(host, port string) bool {
	if !foreignPortOK(port) {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return true
	}
	if c2PlatformFromIP(host) != "" {
		return true
	}
	return !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast()
}

func procByPID(procs []output.ProcessInfo, pid int) output.ProcessInfo {
	for _, p := range procs {
		if p.PID == pid {
			return p
		}
	}
	return output.ProcessInfo{PID: pid}
}

func filepathBase(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return ""
	}
	if i := strings.LastIndexAny(path, `/\`); i >= 0 {
		return path[i+1:]
	}
	return path
}