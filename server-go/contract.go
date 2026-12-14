package main

import (
	"net/netip"
	"strings"
)

// 事件契约 v2（与 contract_v2.py 对齐）：只做归一化与默认值，未知字段原样保留。

var sourceTrustSet = map[string]bool{"tool_output": true, "agent_claim": true, "platform": true, "ids": true, "human": true}

var defaultTrustBySource = map[string]string{
	"agent": "agent_claim", "human": "human", "platform": "platform", "ids": "ids",
}

var kindsV1 = map[string]bool{"recon": true, "exploit": true, "lateral": true, "escalate": true,
	"access": true, "detect": true, "gate": true, "note": true}

var attackKinds = map[string]bool{"exploit": true, "lateral": true, "escalate": true, "access": true}

func isIPString(s string) bool {
	_, err := netip.ParseAddr(strings.TrimSpace(s))
	return err == nil
}

func normalizeTarget(v any) map[string]any {
	switch t := v.(type) {
	case nil:
		return map[string]any{}
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return map[string]any{}
		}
		ip := ""
		if isIPString(s) {
			ip = s
		}
		return map[string]any{"id": s, "label": s, "ip": ip, "layer": "service", "service": ""}
	case map[string]any:
		out := cloneMap(t)
		id := firstNonEmpty(asStr(out["id"]), asStr(out["ip"]), asStr(out["label"]))
		out["id"] = id
		if asStr(out["label"]) == "" {
			out["label"] = id
		}
		ip := asStr(out["ip"])
		if ip == "" && isIPString(id) {
			ip = id
		}
		out["ip"] = ip
		if asStr(out["layer"]) == "" {
			out["layer"] = "service"
		}
		if _, ok := out["service"]; !ok {
			out["service"] = ""
		}
		return out
	default:
		s := asStr(v)
		return map[string]any{"id": s, "label": s, "ip": "", "layer": "service", "service": ""}
	}
}

func normalizeActor(v any) map[string]any {
	switch a := v.(type) {
	case nil:
		return map[string]any{}
	case string:
		s := strings.TrimSpace(a)
		if s == "" {
			return map[string]any{}
		}
		return map[string]any{"id": s, "label": s, "layer": "attacker"}
	case map[string]any:
		out := cloneMap(a)
		id := firstNonEmpty(asStr(out["id"]), asStr(out["label"]))
		out["id"] = id
		if asStr(out["label"]) == "" {
			out["label"] = id
		}
		if asStr(out["layer"]) == "" {
			out["layer"] = "attacker"
		}
		return out
	default:
		s := asStr(v)
		return map[string]any{"id": s, "label": s, "layer": "attacker"}
	}
}

func normalizeEvent(ev map[string]any) map[string]any {
	out := cloneMap(ev)
	out["actor"] = normalizeActor(ev["actor"])
	out["target"] = normalizeTarget(ev["target"])
	if asStr(out["source"]) == "" {
		out["source"] = "agent"
	}
	if asStr(out["phase"]) == "" {
		out["phase"] = "recon"
	}
	if asStr(out["kind"]) == "" {
		out["kind"] = "note"
	}
	if asStr(out["confidence"]) == "" {
		out["confidence"] = "suspected"
	}
	tr := asStr(out["source_trust"])
	if !sourceTrustSet[tr] {
		tr = defaultTrustBySource[asStr(out["source"])]
		if tr == "" {
			tr = "agent_claim"
		}
	}
	out["source_trust"] = tr
	if m, ok := out["meta"].(map[string]any); ok {
		out["meta"] = cloneMap(m)
	} else {
		out["meta"] = map[string]any{}
	}
	return out
}

// ---------- 通用 map 访问 ----------

func cloneMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return map[string]any{}
}

func asStr(v any) string {
	switch s := v.(type) {
	case string:
		return s
	case nil:
		return ""
	default:
		return toString(v)
	}
}

func asFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint32:
		return float64(n), true
	case uint16:
		return float64(n), true
	}
	return 0, false
}

func asInt(v any) (int64, bool) {
	f, ok := asFloat(v)
	if !ok {
		return 0, false
	}
	return int64(f), true
}

func asBool(v any) (bool, bool) {
	b, ok := v.(bool)
	return b, ok
}

func asStrSlice(v any) []string {
	var out []string
	switch s := v.(type) {
	case []string:
		return s
	case []any:
		for _, x := range s {
			if str, ok := x.(string); ok {
				out = append(out, str)
			}
		}
	}
	if out == nil {
		out = []string{}
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func toString(v any) string {
	switch s := v.(type) {
	case string:
		return s
	case bool:
		if s {
			return "true"
		}
		return "false"
	case float64:
		if s == float64(int64(s)) {
			return itoa(int64(s))
		}
		return ftoa(s)
	case nil:
		return ""
	default:
		return ftoaAny(v)
	}
}
