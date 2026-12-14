package main

import (
	"net/netip"
	"regexp"
	"strings"
)

// hook 归类：与 agent_watch.py 的 classify / pick_target / truncate 对齐。

var (
	reIP   = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b`)
	reURL  = regexp.MustCompile(`https?://([A-Za-z0-9._\-]+)`)
	reHostName = regexp.MustCompile(`(?i)\b(?:[a-z0-9-]+\.)+(?:com|cn|net|org|io|local|test|lab|internal)\b`)
)

var execTools = map[string]bool{"terminal": true, "browser_exec": true, "execute_code": true, "process_manage": true}
var reconKeys = []string{"nmap", "masscan", "ffuf", "feroxbuster", "gobuster", "dirb", "dirsearch", "whatweb",
	"dig ", "whois", "curl -i", "curl -si", "nuclei -l", "subfinder", "amass", "nikto"}
var validateKeys = []string{"sqlmap", "nuclei", "dalfox", "xsstrike", "commix", "hydra", "john", "hashcat",
	"curl -x post", "curl -x put", "sqlite3", "and 1=1", "union select", "sleep("}
var chainKeys = []string{"ssh ", "scp ", "chisel", "ligolo", "proxychains", "runas", "sudo -l", "impacket"}

func isExecTool(tool string) bool {
	if execTools[tool] {
		return true
	}
	t := strings.ToLower(tool)
	for _, k := range []string{"bash", "shell", "terminal", "exec", "command", "run", "computer"} {
		if strings.Contains(t, k) {
			return true
		}
	}
	return false
}

func containsAny(s string, keys []string) bool {
	for _, k := range keys {
		if strings.Contains(s, k) {
			return true
		}
	}
	return false
}

func classifyTool(tool, text string) (kind, phase, cat string) {
	if !isExecTool(tool) {
		return "note", "analysis", "ops"
	}
	t := strings.ToLower(text)
	// 回环地址不算攻击面
	probe := reIP.ReplaceAllStringFunc(text, func(m string) string {
		if strings.HasPrefix(m, "127.") || strings.HasPrefix(m, "0.0.0.0") {
			return ""
		}
		return m
	})
	security := containsAny(t, reconKeys) || containsAny(t, validateKeys) || containsAny(t, chainKeys) || reIP.MatchString(probe)
	if !security {
		return "note", "analysis", "ops"
	}
	if containsAny(t, chainKeys) {
		return "lateral", "chain", "security"
	}
	if containsAny(t, validateKeys) {
		return "exploit", "validation", "security"
	}
	if containsAny(t, reconKeys) {
		return "recon", "recon", "security"
	}
	return "note", "analysis", "security"
}

func agentHostTarget() map[string]any {
	return map[string]any{"id": "agent-host", "label": "本机 / Agent 宿主", "ip": "", "layer": "attacker", "service": "shell"}
}

func pickTarget(cmd string) map[string]any {
	if m := reIP.FindString(cmd); m != "" {
		if strings.HasPrefix(m, "127.") || strings.HasPrefix(m, "0.0.0.0") || strings.HasPrefix(m, "localhost") {
			return agentHostTarget()
		}
		return map[string]any{"id": m, "label": m, "ip": m, "layer": "service", "service": ""}
	}
	if m := reURL.FindStringSubmatch(cmd); m != nil {
		host := m[1]
		if host == "localhost" || host == "127.0.0.1" {
			return agentHostTarget()
		}
		return map[string]any{"id": host, "label": host, "ip": "", "layer": "service", "service": ""}
	}
	if m := reHostName.FindString(cmd); m != "" {
		host := strings.ToLower(m)
		if host == "localhost" || host == "127.0.0.1" {
			return agentHostTarget()
		}
		return map[string]any{"id": host, "label": host, "ip": "", "layer": "service", "service": ""}
	}
	return agentHostTarget()
}

// 确保 netip 在无其他引用时也编译（用于未来 IPv6 判定）
var _ = netip.Addr{}
