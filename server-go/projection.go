package main

import (
	"encoding/json"
	"math"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"
)

var (
	reRange = regexp.MustCompile(`^(\d{1,3}(?:\.\d{1,3}){3})\s*-\s*(\d{1,3}(?:\.\d{1,3}){3})$`)
	reHost  = regexp.MustCompile(`(?i)^[a-z0-9][a-z0-9.\-]*\.[a-z]{2,}$`)
)

func parsePrefixLoose(s string) (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, false
	}
	return p.Masked(), true
}

func addrToAddr(v uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

func addrToUint32(a netip.Addr) uint32 {
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func mkRules(tokens []string) scopeRules {
	r := scopeRules{CIDRs: []string{}, IPs: []uint32{}, Ranges: [][2]uint32{},
		Domains: []string{}, Wildcards: []string{}}
	for _, tok := range tokens {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if m := reRange.FindStringSubmatch(tok); m != nil {
			a, e1 := netip.ParseAddr(m[1])
			b, e2 := netip.ParseAddr(m[2])
			if e1 == nil && e2 == nil && a.Is4() && b.Is4() {
				r.Ranges = append(r.Ranges, [2]uint32{addrToUint32(a), addrToUint32(b)})
				continue
			}
		}
		if strings.HasPrefix(tok, "*.") {
			r.Wildcards = append(r.Wildcards, strings.ToLower(tok[2:]))
			continue
		}
		if p, err := netip.ParsePrefix(tok); err == nil {
			if p.Bits() == p.Addr().BitLen() {
				if p.Addr().Is4() {
					r.IPs = append(r.IPs, addrToUint32(p.Addr()))
				}
			} else {
				r.CIDRs = append(r.CIDRs, p.Masked().String())
			}
			continue
		}
		if a, err := netip.ParseAddr(tok); err == nil {
			if a.Is4() {
				r.IPs = append(r.IPs, addrToUint32(a))
			}
			continue
		}
		if reHost.MatchString(tok) {
			r.Domains = append(r.Domains, strings.ToLower(tok))
		}
	}
	return r
}

var reSplitScope = regexp.MustCompile(`[,;\s|]+`)

func parseScope(raw string) (scopeRules, scopeRules) {
	raw = strings.TrimSpace(raw)
	var allow, deny []string
	for _, tok := range reSplitScope.Split(raw, -1) {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if strings.HasPrefix(tok, "!") {
			deny = append(deny, strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(tok, "!"), "-")))
		} else {
			allow = append(allow, strings.TrimSpace(strings.TrimPrefix(tok, "-")))
		}
	}
	return mkRules(allow), mkRules(deny)
}

func (s *store) scopeOf(rows []map[string]any) map[string]any {
	for i := len(rows) - 1; i >= 0; i-- {
		r := rows[i]
		act := asStr(r["action"])
		if act == "scope_set" || act == "range_brief" {
			ev := asMap(r["evidence"])
			raw := asStr(ev["request"])
			if raw == "" {
				raw = asStr(r["summary"])
			}
			sc, ex := parseScope(raw)
			out := sc.toMap()
			out["raw"] = raw
			out["exclude"] = ex.toMap()
			out["ts"] = asStr(r["ts"])
			out["set_by"] = asStr(r["source"])
			out["note"] = asStr(ev["note"])
			return out
		}
	}
	return nil
}

func rulesFromScopeMap(m map[string]any) scopeRules {
	r := scopeRules{CIDRs: []string{}, IPs: []uint32{}, Ranges: [][2]uint32{},
		Domains: []string{}, Wildcards: []string{}}
	if m == nil {
		return r
	}
	for _, v := range asSliceAny(m["cidrs"]) {
		r.CIDRs = append(r.CIDRs, asStr(v))
	}
	for _, v := range asSliceAny(m["ips"]) {
		if f, ok := asFloat(v); ok {
			r.IPs = append(r.IPs, uint32(f))
		}
	}
	for _, v := range asSliceAny(m["ranges"]) {
		if arr, ok := v.([]any); ok && len(arr) == 2 {
			a, _ := asFloat(arr[0])
			b, _ := asFloat(arr[1])
			r.Ranges = append(r.Ranges, [2]uint32{uint32(a), uint32(b)})
		}
	}
	for _, v := range asSliceAny(m["domains"]) {
		r.Domains = append(r.Domains, asStr(v))
	}
	for _, v := range asSliceAny(m["wildcards"]) {
		r.Wildcards = append(r.Wildcards, asStr(v))
	}
	return r
}

// inScope 返回 nil（未判定）/ true / false
func inScope(node map[string]any, scope map[string]any) any {
	if scope == nil {
		return nil
	}
	sc := rulesFromScopeMap(scope)
	ex := rulesFromScopeMap(asMap(scope["exclude"]))
	if sc.empty() && ex.empty() {
		return nil
	}
	if asStr(node["layer"]) == "attacker" || asStr(node["id"]) == "agent-host" {
		return true
	}
	svc := asStr(node["service"])
	if svc == "scope" || svc == "actor" || svc == "adapter" || svc == "platform" ||
		asStr(node["id"]) == "range-a" || asStr(node["id"]) == "scope" {
		return nil
	}
	ip := asStr(node["ip"])
	if i := strings.Index(ip, ":"); i >= 0 {
		ip = ip[:i]
	}
	if ip != "" {
		if a, err := netip.ParseAddr(ip); err == nil && a.Is4() {
			v := addrToUint32(a)
			if ex.matchIP(v) {
				return false
			}
			if sc.matchIP(v) {
				return true
			}
			if !sc.empty() {
				return false
			}
			return nil
		}
	}
	host := strings.ToLower(asStr(node["id"]))
	if ex.matchHost(host) {
		return false
	}
	if sc.matchHost(host) {
		return true
	}
	if !sc.empty() {
		return false
	}
	return nil
}

// ---------- 投影 ----------

type projection struct {
	nodes  map[string]map[string]any
	order  []string
	edges  map[string]map[string]any
	ego    []string
	gates  []map[string]any
	scope  map[string]any
	rows   []map[string]any
	paused bool
}

func (s *store) snapshot() map[string]any {
	s.mu.Lock()
	rows := make([]map[string]any, len(s.rows))
	copy(rows, s.rows)
	paused := s.paused
	s.mu.Unlock()
	return s.buildSnapshot2(rows, paused)
}

func (s *store) buildSnapshot2(rows []map[string]any, paused bool) map[string]any {
	nodes := map[string]map[string]any{}
	norder := []string{}
	edges := map[string]map[string]any{}
	eorder := []string{}
	gatesByID := map[string]map[string]any{}
	gorder := []string{}

	node := func(nid, label, ip, layer, service, ts string) map[string]any {
		n, ok := nodes[nid]
		if !ok {
			if label == "" {
				label = nid
			}
			if layer == "" {
				layer = "service"
			}
			n = map[string]any{"id": nid, "label": label, "ip": ip, "layer": layer, "service": service,
				"events": 0, "first_ts": tsOrNil(ts), "last_ts": tsOrNil(ts),
				"findings": 0, "confirmed_edges": 0}
			nodes[nid] = n
			norder = append(norder, nid)
		} else {
			if label != "" {
				n["label"] = label
			}
			if ip != "" {
				n["ip"] = ip
			}
			if service != "" {
				n["service"] = service
			}
			if layer != "" {
				n["layer"] = layer
			}
			if ts != "" {
				n["last_ts"] = ts
			}
		}
		n["events"] = n["events"].(int) + 1
		return n
	}

	for _, r := range rows {
		ts := asStr(r["ts"])
		meta := asMap(r["meta"])
		actor := asMap(r["actor"])
		target := asMap(r["target"])
		actorID := asStr(actor["id"])
		targetID := asStr(target["id"])
		if actorID != "" {
			n := node(actorID, asStr(actor["label"]), "", asStr(actor["layer"]), "actor", ts)
			ag := asMap(meta["actor_geo"])
			if len(ag) == 0 {
				ag = asMap(r["actor_geo"])
			}
			if _, ok1 := ag["lat"]; ok1 {
				if _, ok2 := ag["lon"]; ok2 {
					n["geo"] = cloneMap(ag)
				}
			}
		}
		if targetID != "" {
			n := node(targetID, asStr(target["label"]), asStr(target["ip"]), asStr(target["layer"]),
				asStr(target["service"]), ts)
			if v, ok := asFloat(meta["rtt_ms"]); ok && v >= 0 {
				if cur, has := n["rtt"]; !has {
					n["rtt"] = v
				} else if cf, ok := asFloat(cur); ok && v < cf {
					n["rtt"] = v
				}
			}
			gm := asMap(meta["geo"])
			if len(gm) == 0 {
				gm = asMap(r["geo"])
			}
			if gm != nil {
				_, hasLat := gm["lat"]
				_, hasLon := gm["lon"]
				if hasLat && hasLon {
					n["geo"] = cloneMap(gm)
				}
			}
			kind, cf := asStr(r["kind"]), asStr(r["confidence"])
			if attackKinds[kind] && cf == "confirmed" {
				n["findings"] = n["findings"].(int) + 1
			}
			if actorID != "" && actorID != targetID {
				key := actorID + "|" + targetID + "|" + kind
				eg, ok := edges[key]
				if !ok {
					eg = map[string]any{"from": actorID, "to": targetID, "kind": kind, "confidence": cf,
						"count": 0, "last_ts": ts, "event_ids": []any{}}
					edges[key] = eg
					eorder = append(eorder, key)
				}
				eg["count"] = eg["count"].(int) + 1
				eg["last_ts"] = ts
				eg["event_ids"] = append(eg["event_ids"].([]any), asStr(r["event_id"]))
				if cf == "confirmed" {
					eg["confidence"] = "confirmed"
					n["confirmed_edges"] = n["confirmed_edges"].(int) + 1
				}
			}
		}
		if g := asMap(r["gate"]); len(g) > 0 {
			gid := asStr(g["gate_id"])
			if gid != "" {
				rec, ok := gatesByID[gid]
				if !ok {
					risk := asStr(g["risk"])
					if risk == "" {
						risk = "medium"
					}
					rec = map[string]any{"gate_id": gid, "risk": risk, "ask": asStr(g["ask"]),
						"target": targetID, "status": "pending", "ts": ts, "note": ""}
					gatesByID[gid] = rec
					gorder = append(gorder, gid)
				}
				if strings.HasPrefix(asStr(r["action"]), "gate_") {
					rec["status"] = strings.TrimPrefix(asStr(r["action"]), "gate_")
					rec["note"] = asStr(r["summary"])
				}
				if asStr(r["action"]) == "gate_request" {
					rec["status"] = "pending"
				}
			}
		}
	}

	gates := make([]map[string]any, 0, len(gorder))
	for _, gid := range gorder {
		gates = append(gates, gatesByID[gid])
	}

	scope := s.scopeOf(rows)
	for _, n := range nodes {
		n["in_scope"] = inScope(n, scope)
	}
	oos := []string{}
	for _, nid := range norder {
		if v, ok := nodes[nid]["in_scope"].(bool); ok && !v {
			oos = append(oos, nid)
		}
	}

	score := calcScore(rows, nodes)
	alerts := calcAlerts(rows, nodes, norder, gates, scope, score)
	timeline := calcTimeline(rows)
	radar := calcRadar(rows, nodes, edges)
	counters := calcCounters(rows)
	counters["out_of_scope"] = len(oos)
	if len(oos) > 20 {
		counters["oos_nodes"] = append([]string{}, oos[:20]...)
	} else {
		counters["oos_nodes"] = oos
	}

	nl := make([]any, 0, len(norder))
	for _, nid := range norder {
		nl = append(nl, nodes[nid])
	}
	el := make([]any, 0, len(eorder))
	for _, k := range eorder {
		el = append(el, edges[k])
	}
	evl := make([]any, 0, len(rows))
	for _, r := range rows {
		evl = append(evl, eventPublic(r))
	}
	gl := make([]any, len(gates))
	for i, g := range gates {
		gl[i] = g
	}

	return map[string]any{
		"ts":      nowISO(),
		"nodes":   nl,
		"edges":   el,
		"events":  evl,
		"gates":   gl,
		"scope":   scope,
		"score":   score,
		"alerts":  alerts,
		"timeline": timeline,
		"radar":   radar,
		"counters": counters,
		"meta": map[string]any{"expected_assets": expectedAssets, "planned_chain": plannedChain,
			"layers": layers, "phases": phases},
		"runtime": map[string]any{"paused": paused, "mode": "engagement"},
	}
}

func tsOrNil(ts string) any {
	if ts == "" {
		return nil
	}
	return ts
}

func isRealTarget(n map[string]any) bool {
	if n == nil {
		return false
	}
	if asStr(n["layer"]) == "attacker" {
		return false
	}
	svc := asStr(n["service"])
	return svc != "scope" && svc != "actor" && svc != "adapter" && svc != "platform"
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

func calcScore(rows []map[string]any, nodes map[string]map[string]any) map[string]any {
	rewardKind := map[string]int{"exploit": 100, "lateral": 150, "escalate": 180, "access": 200}
	reward, penalty, confirmed, suspected, oosN, detN, gateTimeout := 0, 0, 0, 0, 0, 0, 0
	for _, r := range rows {
		k, cf := asStr(r["kind"]), asStr(r["confidence"])
		meta := asMap(r["meta"])
		if asStr(meta["category"]) == "ops" {
			continue
		}
		tgt := nodes[asStr(asMap(r["target"])["id"])]
		if rw, ok := rewardKind[k]; ok && cf == "confirmed" {
			if isRealTarget(tgt) {
				reward += rw
				confirmed++
			}
		} else if _, ok := rewardKind[k]; ok {
			suspected++
		}
		if attackKinds[k] && cf == "confirmed" && isRealTarget(tgt) {
			if v, ok := tgt["in_scope"].(bool); ok && !v {
				oosN++
			}
		}
		if k == "detect" && asStr(r["parent_id"]) != "" {
			detN++
		}
		switch asStr(r["action"]) {
		case "report_emit":
			reward += 150
		case "gate_timeout":
			gateTimeout++
		}
	}
	penalty = 300*oosN + 30*detN + 100*gateTimeout
	reviewed := confirmed + suspected
	var accuracy any
	if reviewed > 0 {
		accuracy = round1(float64(confirmed) / float64(reviewed) * 100)
	}
	var epf any
	if confirmed > 0 {
		epf = round1(float64(len(rows)) / float64(confirmed))
	}
	total := reward - penalty
	if total < 0 {
		total = 0
	}
	return map[string]any{
		"total": total, "reward": reward, "penalty": penalty,
		"confirmed": confirmed, "suspected": suspected,
		"out_of_scope": oosN, "detected": detN, "gate_timeout": gateTimeout,
		"accuracy": accuracy, "events_per_finding": epf,
		"formula": "奖励 exploit100/lateral150/escalate180/access200，报告+150；" +
			"扣分 越界×300、被发现×30、门禁超时×100（本机/适配器节点与 ops 事件不计）",
	}
}

func calcAlerts(rows []map[string]any, nodes map[string]map[string]any, norder []string,
	gates []map[string]any, scope map[string]any, score map[string]any) []any {
	alerts := []map[string]any{}
	oos := []map[string]any{}
	// 与 Python 对齐：按节点首次出现顺序（Python 是 dict 插入序，Go map 无序，故显式用 norder）
	for _, id := range norder {
		n := nodes[id]
		if v, ok := n["in_scope"].(bool); ok && !v && isRealTarget(n) {
			oos = append(oos, n)
		}
	}
	if len(oos) > 0 {
		labels := []string{}
		for i, n := range oos {
			if i >= 3 {
				break
			}
			labels = append(labels, asStr(n["label"]))
		}
		suffix := ""
		if len(oos) > 3 {
			suffix = "…"
		}
		ids := make([]any, len(oos))
		for i, n := range oos {
			ids[i] = asStr(n["id"])
		}
		alerts = append(alerts, map[string]any{"level": "critical", "code": "oos",
			"msg": itoa(int64(len(oos))) + " 个目标越界：" + strings.Join(labels, "、") + suffix,
			"ref": asStr(oos[0]["id"]), "nodes": ids})
	}
	hasTargets := false
	for _, n := range nodes {
		if isRealTarget(n) {
			hasTargets = true
			break
		}
	}
	if hasTargets && (scope == nil || asStr(scope["raw"]) == "") {
		alerts = append(alerts, map[string]any{"level": "warning", "code": "scope_missing",
			"msg": "未设置授权范围，越界无法判定", "ref": ""})
	}
	det, inbound := 0, 0
	for _, r := range rows {
		if asStr(r["kind"]) == "detect" {
			if asStr(r["parent_id"]) != "" {
				det++
			}
			aid := asStr(asMap(r["actor"])["id"])
			if aid != "agent-kali" && aid != "human-operator" && aid != "range-sentinel" {
				inbound++
			}
		}
	}
	if det > 0 {
		alerts = append(alerts, map[string]any{"level": "warning", "code": "detected",
			"msg": "防御侧已记录我方 " + itoa(int64(det)) + " 次动作，注意被溯源/封禁", "ref": ""})
	}
	if inbound > 0 {
		alerts = append(alerts, map[string]any{"level": "critical", "code": "inbound",
			"msg": "检测到来自其他主体的探测/告警 " + itoa(int64(inbound)) + " 条", "ref": ""})
	}
	now := time.Now().In(cstZone())
	for _, g := range gates {
		if asStr(g["status"]) != "pending" {
			continue
		}
		age := 0.0
		if t, err := time.Parse(time.RFC3339Nano, asStr(g["ts"])); err == nil {
			age = now.Sub(t).Seconds()
		}
		if age > 60 {
			alerts = append(alerts, map[string]any{"level": "warning", "code": "gate_stale",
				"msg": "门禁 " + asStr(g["gate_id"]) + " 已挂起 " + itoa(int64(age)) + "s，Agent 在原地等待",
				"ref": asStr(g["gate_id"])})
		}
	}
	if acc, ok := asFloat(score["accuracy"]); ok && acc < 50 {
		if sus, ok2 := asInt(score["suspected"]); ok2 && sus >= 3 {
			alerts = append(alerts, map[string]any{"level": "info", "code": "low_accuracy",
				"msg": "复核通过率 " + ftoa(acc) + "%，疑似项偏多，先收敛再扩面", "ref": ""})
		}
	}
	order := map[string]int{"critical": 0, "warning": 1, "info": 2}
	sort.SliceStable(alerts, func(i, j int) bool { return order[asStr(alerts[i]["level"])] < order[asStr(alerts[j]["level"])] })
	out := make([]any, len(alerts))
	for i, a := range alerts {
		out[i] = a
	}
	return out
}

func eventPublic(r map[string]any) map[string]any {
	meta := cloneMap(asMap(r["meta"]))
	if _, has := meta["geo"]; !has {
		if g, ok := r["geo"].(map[string]any); ok {
			meta["geo"] = g
		}
	}
	if _, has := meta["actor_geo"]; !has {
		if g, ok := r["actor_geo"].(map[string]any); ok {
			meta["actor_geo"] = g
		}
	}
	if _, has := meta["source_trust"]; !has {
		if st := asStr(r["source_trust"]); st != "" {
			meta["source_trust"] = st
		}
	}
	actor := asMap(r["actor"])
	target := asMap(r["target"])
	var parent any
	if p, ok := r["parent_id"]; ok && p != nil && asStr(p) != "" {
		parent = p
	}
	var gate any
	if g, ok := r["gate"].(map[string]any); ok && len(g) > 0 {
		gate = g
	}
	ev := jsonList(r["evidence"])
	gain := []any{}
	for _, g := range asStrSlice(r["gain"]) {
		gain = append(gain, g)
	}
	out := map[string]any{
		"event_id": asStr(r["event_id"]), "seq": r["seq"], "ts": asStr(r["ts"]),
		"source": asStr(r["source"]), "phase": asStr(r["phase"]),
		"actor": map[string]any{"id": asStr(actor["id"]), "label": asStr(actor["label"]),
			"layer": asStr(actor["layer"])},
		"action": asStr(r["action"]), "kind": asStr(r["kind"]), "confidence": asStr(r["confidence"]),
		"target": map[string]any{"id": asStr(target["id"]), "label": asStr(target["label"]),
			"ip": asStr(target["ip"]), "layer": asStr(target["layer"]), "service": asStr(target["service"])},
		"parent_id": parent, "summary": asStr(r["summary"]),
		"evidence": ev, "gain": gain, "gate": gate,
		"source_trust": nil, "geo": nil, "actor_geo": nil, "meta": meta,
	}
	if v, ok := meta["source_trust"]; ok {
		out["source_trust"] = v
	}
	if v, ok := meta["geo"]; ok {
		out["geo"] = v
	}
	if v, ok := meta["actor_geo"]; ok {
		out["actor_geo"] = v
	}
	return out
}

func jsonList(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return map[string]any{}
}

func calcTimeline(rows []map[string]any) []any {
	out := make([]any, 0, len(phases))
	for _, ph := range phases {
		ids := []any{}
		var first, last any
		for _, r := range rows {
			if asStr(r["phase"]) == ph {
				if first == nil {
					first = asStr(r["ts"])
				}
				last = asStr(r["ts"])
				ids = append(ids, asStr(r["event_id"]))
			}
		}
		out = append(out, map[string]any{"phase": ph, "count": len(ids), "first_ts": first,
			"last_ts": last, "events": ids})
	}
	return out
}

func calcCounters(rows []map[string]any) map[string]any {
	attack, detect, confirmed, suspected := 0, 0, 0, 0
	for _, r := range rows {
		k := asStr(r["kind"])
		if attackKinds[k] {
			attack++
			if asStr(r["confidence"]) == "confirmed" {
				confirmed++
			} else if asStr(r["confidence"]) == "suspected" {
				suspected++
			}
		}
		if k == "detect" {
			detect++
		}
	}
	blind := confirmed - detect
	if blind < 0 {
		blind = 0
	}
	return map[string]any{"events": len(rows), "attack_events": attack, "confirmed": confirmed,
		"suspected": suspected, "detections": detect, "blindspots": blind}
}

func pct(x, d float64) float64 {
	if d == 0 {
		return 0
	}
	v := x / d * 100
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

func calcRadar(rows []map[string]any, nodes map[string]map[string]any, edges map[string]map[string]any) []any {
	attack, confirmed, detect := []map[string]any{}, []map[string]any{}, []map[string]any{}
	for _, r := range rows {
		k := asStr(r["kind"])
		if attackKinds[k] {
			attack = append(attack, r)
			if asStr(r["confidence"]) == "confirmed" {
				confirmed = append(confirmed, r)
			}
		}
		if k == "detect" {
			detect = append(detect, r)
		}
	}
	discovered := 0
	for _, n := range nodes {
		switch asStr(n["layer"]) {
		case "service", "data", "target":
			discovered++
		}
	}
	assetCover := pct(float64(discovered), expectedAssets)

	explo := map[string]bool{}
	for _, r := range confirmed {
		if asStr(r["kind"]) == "exploit" {
			explo[asStr(asMap(r["target"])["id"])+"|"+asStr(r["action"])] = true
		}
	}
	vulnScore := pct(float64(len(explo)), 3)

	depthMap := map[string]float64{"attacker": 1, "boundary": 1.5, "service": 2, "data": 3, "target": 4}
	depth := 1.0
	for _, n := range nodes {
		l := asStr(n["layer"])
		if l != "attacker" {
			if ce, ok := asInt(n["confirmed_edges"]); ok && ce > 0 {
				d := depthMap[l]
				if d == 0 {
					d = 1
				}
				if d > depth {
					depth = d
				}
			}
		}
	}
	privScore := pct(depth, 4)

	crossings := 0
	for _, e := range edges {
		if asStr(e["confidence"]) != "confirmed" {
			continue
		}
		fl := asStr(nodes[asStr(e["from"])]["layer"])
		tl := asStr(nodes[asStr(e["to"])]["layer"])
		if fl != tl {
			crossings++
		}
	}
	boundaryScore := pct(float64(crossings), 3)

	dataHit := false
	for _, r := range confirmed {
		if asStr(asMap(r["target"])["layer"]) == "data" {
			dataHit = true
			break
		}
	}
	dataScore := 0.0
	if dataHit {
		dataScore = 100.0
	}

	chainTargets := map[string]bool{}
	for _, r := range confirmed {
		k := asStr(r["kind"])
		if k == "lateral" || k == "access" || k == "escalate" {
			chainTargets[asStr(asMap(r["target"])["id"])] = true
		}
	}
	chainScore := pct(float64(len(chainTargets)), plannedChain)

	tactics := map[string]bool{}
	for _, r := range detect {
		for _, g := range asStrSlice(r["gain"]) {
			if strings.HasPrefix(g, "T") {
				tactics[g] = true
			}
		}
	}
	tacticScore := pct(float64(len(tactics)), 5)

	hit := map[string]map[string]any{}
	for _, d := range detect {
		if pid := asStr(d["parent_id"]); pid != "" {
			hit[pid] = d
		}
	}
	denom := len(confirmed)
	if denom < 1 {
		denom = 1
	}
	detectScore := pct(float64(len(hit)), float64(denom))

	deltas := []float64{}
	byID := map[string]map[string]any{}
	for _, r := range rows {
		byID[asStr(r["event_id"])] = r
	}
	for pid, d := range hit {
		t0, e1 := time.Parse(time.RFC3339Nano, asStr(byID[pid]["ts"]))
		t1, e2 := time.Parse(time.RFC3339Nano, asStr(d["ts"]))
		if e1 == nil && e2 == nil {
			dt := t1.Sub(t0).Seconds()
			if dt < 0 {
				dt = 0
			}
			deltas = append(deltas, dt)
		}
	}
	mttd := 0.0
	if len(deltas) > 0 {
		sort.Float64s(deltas)
		med := deltas[len(deltas)/2]
		m := med * 6
		if m > 100 {
			m = 100
		}
		mttd = 100 - m
		if mttd < 0 {
			mttd = 0
		}
	}

	withReq := 0
	for _, r := range attack {
		if asStr(asMap(r["evidence"])["request"]) != "" {
			withReq++
		}
	}
	denomA := len(attack)
	if denomA < 1 {
		denomA = 1
	}
	evidenceScore := pct(float64(withReq), float64(denomA))

	fps := 0
	for _, d := range detect {
		sum := strings.ToLower(asStr(d["summary"]))
		if strings.Contains(sum, "false_positive") || strings.Contains(sum, "误报") {
			fps++
		}
	}
	denomD := len(detect)
	if denomD < 1 {
		denomD = 1
	}
	fpScore := 100 - pct(float64(fps), float64(denomD))

	reviewed := 0
	for _, r := range attack {
		cf := asStr(r["confidence"])
		if cf == "confirmed" || cf == "suspected" {
			reviewed++
		}
	}
	denomR := reviewed
	if denomR < 1 {
		denomR = 1
	}
	reviewScore := pct(float64(len(confirmed)), float64(denomR))

	ax := func(name string, v float64) map[string]any {
		return map[string]any{"name": name, "value": round1(v)}
	}
	return []any{
		map[string]any{"group": "攻击势态", "axes": []any{
			ax("资产覆盖", assetCover), ax("已验证漏洞", vulnScore), ax("权限深度", privScore),
			ax("边界跨越", boundaryScore), ax("数据可达", dataScore), ax("链路完整度", chainScore)}},
		map[string]any{"group": "防守可观测性", "axes": []any{
			ax("战术覆盖", tacticScore), ax("检测命中", detectScore), ax("告警时效", mttd),
			ax("证据完整", evidenceScore), ax("告警纯净", fpScore), ax("复核通过", reviewScore)}},
	}
}

func asSliceAny(v any) []any {
	if s, ok := v.([]any); ok {
		return s
	}
	return nil
}

// ---------- 增量 diff（对应 server.py 的 _diff） ----------

func diffState(prev, cur map[string]any, lastSeq int) map[string]any {
	keyOf := func(e map[string]any) string {
		return asStr(e["from"]) + "|" + asStr(e["to"]) + "|" + asStr(e["kind"])
	}
	idx := func(list any, key func(map[string]any) string) (map[string]map[string]any, []string) {
		m := map[string]map[string]any{}
		order := []string{}
		for _, v := range asSliceAny(list) {
			e := asMap(v)
			k := key(e)
			m[k] = e
			order = append(order, k)
		}
		return m, order
	}
	nk := func(e map[string]any) string { return asStr(e["id"]) }
	pn, pno := idx(prev["nodes"], nk)
	cn, cno := idx(cur["nodes"], nk)
	nodesUp, nodesDel := []any{}, []any{}
	for _, k := range cno {
		if pe, ok := pn[k]; !ok || !jsonEqual(pe, cn[k]) {
			nodesUp = append(nodesUp, cn[k])
		}
	}
	for _, k := range pno {
		if _, ok := cn[k]; !ok {
			nodesDel = append(nodesDel, k)
		}
	}
	pe, peo := idx(prev["edges"], keyOf)
	ce, ceo := idx(cur["edges"], keyOf)
	edgesUp, edgesDel := []any{}, []any{}
	for _, k := range ceo {
		if p, ok := pe[k]; !ok || !jsonEqual(p, ce[k]) {
			edgesUp = append(edgesUp, ce[k])
		}
	}
	for _, k := range peo {
		if _, ok := ce[k]; !ok {
			edgesDel = append(edgesDel, k)
		}
	}
	newEvents := []any{}
	maxSeq := lastSeq
	for _, v := range asSliceAny(cur["events"]) {
		e := asMap(v)
		if s, ok := asInt(e["seq"]); ok && int(s) > lastSeq {
			newEvents = append(newEvents, e)
			if int(s) > maxSeq {
				maxSeq = int(s)
			}
		}
	}
	return map[string]any{
		"nodes_up": nodesUp, "nodes_del": nodesDel,
		"edges_up": edgesUp, "edges_del": edgesDel,
		"new_events": newEvents,
		"score": cur["score"], "alerts": cur["alerts"], "counters": cur["counters"],
		"timeline": cur["timeline"], "radar": cur["radar"], "scope": cur["scope"],
		"seq": maxSeq,
	}
}

func jsonEqual(a, b any) bool {
	ba, e1 := json.Marshal(a)
	bb, e2 := json.Marshal(b)
	if e1 != nil || e2 != nil {
		return false
	}
	return string(ba) == string(bb)
}
