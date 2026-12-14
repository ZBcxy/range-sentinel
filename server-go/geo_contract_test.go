package main

import (
	"encoding/json"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func geoAssets(t *testing.T) string {
	t.Helper()
	d, err := filepath.Abs(filepath.Join("..", "assets", "geo"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(d, "ip2region_v4.xdb")); err != nil {
		t.Skip("ip2region xdb 缺失: " + d)
	}
	return d
}

func numEq(v any, want float64) bool {
	f, ok := asFloat(v)
	if !ok {
		return false
	}
	return math.Abs(f-want) < 1e-6
}

func TestParseRegion(t *testing.T) {
	r := parseRegion("中国|浙江省|杭州市|阿里|CN")
	if r.Country != "中国" || r.Province != "浙江省" || r.City != "杭州市" || r.CC != "CN" || r.ISP != "阿里" {
		t.Fatalf("new v4: %+v", r)
	}
	r = parseRegion("中国|0|广东省|深圳市|电信")
	if r.Country != "中国" || r.Province != "广东省" || r.City != "深圳市" {
		t.Fatalf("old format: %+v", r)
	}
	if parseRegion("").Country != "" {
		t.Fatal("empty region country should be empty")
	}
	if parseRegion("中国|北京市|北京市|0|CN").ISP != "" {
		t.Fatal("zero isp should be empty")
	}
}

func TestXdbSearch(t *testing.T) {
	x, err := newXdb(filepath.Join(geoAssets(t), "ip2region_v4.xdb"))
	if err != nil {
		t.Fatal(err)
	}
	if s := x.search(netip.MustParseAddr("223.5.5.5")); !strings.Contains(s, "浙江省") {
		t.Fatalf("223.5.5.5 -> %s", s)
	}
	if s := x.search(netip.MustParseAddr("183.60.82.98")); !strings.Contains(s, "广东省") {
		t.Fatalf("183.60.82.98 -> %s", s)
	}
	if s := x.search(netip.MustParseAddr("8.8.8.8")); !strings.HasPrefix(s, "United States|") {
		t.Fatalf("8.8.8.8 -> %s", s)
	}
}

func mkGeoEnricher(t *testing.T) (*geoEnricher, string) {
	t.Helper()
	tmp := t.TempDir()
	fx := filepath.Join(tmp, "geo.jsonl")
	lines := []string{
		`{"ip":"203.0.113.7","province":"四川省","city":"成都市","adcode":510100,"lon":104.06,"lat":30.57,"label":"客户A出口"}`,
		`{"cidr":"198.51.100.0/24","province":"广东省","label":"客户B段"}`,
		`{"fallback":true,"lon":117.2,"lat":39.1,"label":"靶场A"}`,
	}
	if err := os.WriteFile(fx, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return newGeoEnricher(fx, geoAssets(t)), tmp
}

func TestGeoEnricher(t *testing.T) {
	g, tmp := mkGeoEnricher(t)

	// private fallback（fixture 覆盖的 fallback 中心）
	r := g.enrich("10.0.0.5", "target")
	if r["source"] != "fallback" || r["precision"] != "fallback" || r["reason"] != "private" {
		t.Fatalf("private: %v", r)
	}
	if !numEq(r["lon"], 117.2) || !numEq(r["lat"], 39.1) || r["label"] != "靶场A" || r["role"] != "target" || r["approx"] != true {
		t.Fatalf("private fallback fields: %v", r)
	}

	// RFC5737
	r = g.enrich("192.0.2.20", "")
	if r["source"] != "fallback" || r["reason"] != "rfc5737" {
		t.Fatalf("rfc5737: %v", r)
	}

	// 公网 国内城市
	r = g.enrich("223.5.5.5", "")
	if r["source"] != "ip2region" || r["country"] != "中国" || r["province"] != "浙江省" || r["city"] != "杭州市" {
		t.Fatalf("cn city: %v", r)
	}
	if !numEq(r["adcode"], 330000) || r["precision"] != "city" || r["approx"] != true {
		t.Fatalf("cn city meta: %v", r)
	}
	if lon, _ := asFloat(r["lon"]); math.Abs(lon-120.1578) > 0.5 {
		t.Fatalf("lon=%v", r["lon"])
	}
	if lat, _ := asFloat(r["lat"]); math.Abs(lat-30.2684) > 0.5 {
		t.Fatalf("lat=%v", r["lat"])
	}

	// 直辖市：省市同名，无独立市中心 -> 省中心
	r = g.enrich("119.29.29.29", "")
	if r["province"] != "北京市" || r["precision"] != "province" || !numEq(r["adcode"], 110000) {
		t.Fatalf("province only: %v", r)
	}

	// 确定性抖动
	a, b := g.enrich("223.5.5.5", ""), g.enrich("223.5.5.5", "")
	if a["lon"] != b["lon"] || a["lat"] != b["lat"] {
		t.Fatalf("jitter not deterministic: %v vs %v", a, b)
	}
	c := g.enrich("223.6.6.6", "")
	if c["city"] == a["city"] && c["lon"] == a["lon"] && c["lat"] == a["lat"] {
		t.Fatalf("same city different ip should differ: %v", c)
	}

	// 境外只到国家
	r = g.enrich("8.8.8.8", "")
	if r["country"] != "United States" || r["precision"] != "country" || r["lon"] != nil || r["source"] != "ip2region" {
		t.Fatalf("foreign: %v", r)
	}

	// fixture ip 覆盖
	r = g.enrich("203.0.113.7", "")
	if r["source"] != "fixture" || r["province"] != "四川省" || r["city"] != "成都市" || r["label"] != "客户A出口" ||
		!numEq(r["lon"], 104.06) || !numEq(r["lat"], 30.57) || r["precision"] != "fixture" {
		t.Fatalf("fixture ip: %v", r)
	}

	// fixture cidr 用边界中心补坐标与省 adcode
	r = g.enrich("198.51.100.9", "")
	if r["source"] != "fixture" || r["province"] != "广东省" || !numEq(r["adcode"], 440000) || r["lon"] == nil {
		t.Fatalf("fixture cidr: %v", r)
	}

	// 边界输入
	if g.enrich("", "") != nil {
		t.Fatal("empty ip should be nil")
	}
	if g.enrich("bogus", "")["reason"] != "invalid" {
		t.Fatalf("bogus: %v", g.enrich("bogus", ""))
	}
	if g.enrich("2400:3200::1", "")["reason"] != "ipv6" {
		t.Fatalf("ipv6: %v", g.enrich("2400:3200::1", ""))
	}
	if g.enrich("223.5.5.5:8080", "")["city"] != "杭州市" {
		t.Fatalf("v4:port: %v", g.enrich("223.5.5.5:8080", ""))
	}
	if g.enrich("[2400:3200::1]:443", "")["reason"] != "ipv6" {
		t.Fatalf("bracketed ipv6: %v", g.enrich("[2400:3200::1]:443", ""))
	}
	if g.enrich("::ffff:223.5.5.5", "")["city"] != "杭州市" {
		t.Fatalf("v4-mapped: %v", g.enrich("::ffff:223.5.5.5", ""))
	}

	// fixture 热重载（mtime 变化自动 reload）
	fx := filepath.Join(tmp, "hot.jsonl")
	g2 := newGeoEnricher(fx, geoAssets(t))
	if g2.enrich("203.0.113.50", "")["source"] != "fallback" {
		t.Fatalf("before hot reload: %v", g2.enrich("203.0.113.50", ""))
	}
	if err := os.WriteFile(fx, []byte(`{"ip":"203.0.113.50","province":"江苏省","city":"南京市","lon":118.8,"lat":32.06}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := time.Unix(1, 0)
	_ = os.Chtimes(fx, old, old)
	r = g2.enrich("203.0.113.50", "")
	if r["source"] != "fixture" || r["city"] != "南京市" {
		t.Fatalf("hot reload: %v", r)
	}
}

// ---------- 契约 ----------

func TestNormalizeTarget(t *testing.T) {
	tt := normalizeTarget("192.0.2.9")
	if tt["id"] != "192.0.2.9" || tt["ip"] != "192.0.2.9" || tt["layer"] != "service" {
		t.Fatalf("ip string target: %v", tt)
	}
	tt = normalizeTarget("app.demo.cn")
	if tt["ip"] != "" || tt["id"] != "app.demo.cn" {
		t.Fatalf("host target: %v", tt)
	}
	tt = normalizeTarget(map[string]any{"id": "192.0.2.9"})
	if tt["ip"] != "192.0.2.9" || tt["label"] != "192.0.2.9" {
		t.Fatalf("dict target fills ip: %v", tt)
	}
}

func TestNonDictValuesNeverPanic(t *testing.T) {
	vals := []any{123, []any{"x"}, nil, ""}
	for _, v := range vals {
		if m := normalizeTarget(v); m == nil {
			t.Fatalf("normalizeTarget(%v) nil", v)
		}
		if m := normalizeActor(v); m == nil {
			t.Fatalf("normalizeActor(%v) nil", v)
		}
	}
}

func contractEvent(source string) map[string]any {
	return map[string]any{
		"source": source, "phase": "recon", "action": "probe", "kind": "recon", "confidence": "suspected",
		"summary": "t",
		"actor":   map[string]any{"id": "agent-kali", "label": "Kali", "layer": "attacker"},
		"target":  map[string]any{"id": "web-01", "label": "web-01", "ip": "223.5.5.5", "layer": "service"},
	}
}

func TestSourceTrustDefaults(t *testing.T) {
	cases := []struct {
		source, trust, want string
	}{
		{"agent", "", "agent_claim"},
		{"human", "", "human"},
		{"ids", "", "ids"},
		{"agent", "tool_output", "tool_output"},
		{"agent", "nonsense", "agent_claim"},
	}
	for _, c := range cases {
		ev := contractEvent(c.source)
		if c.trust != "" {
			ev["source_trust"] = c.trust
		}
		if got := normalizeEvent(ev)["source_trust"]; got != c.want {
			t.Fatalf("source=%s trust=%q -> %v want %s", c.source, c.trust, got, c.want)
		}
	}
}

func TestUnknownFieldsPreserved(t *testing.T) {
	ev := contractEvent("agent")
	ev["terminal"] = map[string]any{"cmd": "nmap"}
	ev["weapon"] = map[string]any{"id": "w-1"}
	out := normalizeEvent(ev)
	if asMap(out["terminal"])["cmd"] != "nmap" || asMap(out["weapon"])["id"] != "w-1" {
		t.Fatalf("unknown fields lost: %v", out)
	}
}

// ---------- store 集成 ----------

func mkTestStore(t *testing.T) (*store, string) {
	t.Helper()
	root := t.TempDir()
	g := newGeoEnricher(filepath.Join(root, "geo.jsonl"), geoAssets(t))
	return newStore(root, g), root
}

func storeEvent(action string, target any, actor any) map[string]any {
	ev := map[string]any{
		"source": "agent", "phase": "recon", "action": action, "kind": "recon",
		"confidence": "suspected", "summary": "t",
		"target": target,
	}
	if actor != nil {
		ev["actor"] = actor
	} else {
		ev["actor"] = map[string]any{"id": "agent-kali", "label": "Kali", "layer": "attacker"}
	}
	return ev
}

func TestStoreGeoPersisted(t *testing.T) {
	st, root := mkTestStore(t)
	ev := st.append(storeEvent("tcp_scan", map[string]any{"id": "web-gz", "label": "web-gz", "ip": "183.60.82.98", "layer": "service"}, nil))

	raw, err := os.ReadFile(filepath.Join(root, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 1 {
		t.Fatalf("jsonl lines=%d", len(lines))
	}
	var row map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &row); err != nil {
		t.Fatal(err)
	}
	g := asMap(row["geo"])
	if g["province"] != "广东省" || g["city"] != "广州市" || g["role"] != "target" {
		t.Fatalf("jsonl geo: %v", g)
	}
	if row["source_trust"] != "agent_claim" {
		t.Fatalf("jsonl trust: %v", row["source_trust"])
	}

	snap := st.snapshot()
	var node map[string]any
	for _, n := range asSliceAny(snap["nodes"]) {
		if m := asMap(n); m["id"] == "web-gz" {
			node = m
		}
	}
	if node == nil || asMap(node["geo"])["city"] != "广州市" || !numEq(asMap(node["geo"])["adcode"], 440000) {
		t.Fatalf("node geo: %v", node)
	}
	var pev map[string]any
	for _, e := range asSliceAny(snap["events"]) {
		if m := asMap(e); m["event_id"] == ev["event_id"] {
			pev = m
		}
	}
	if pev == nil || asMap(pev["geo"])["province"] != "广东省" || pev["source_trust"] != "agent_claim" {
		t.Fatalf("event geo: %v", pev)
	}
}

func TestStoreStringTargetFallbackGeo(t *testing.T) {
	st, _ := mkTestStore(t)
	ev := st.append(storeEvent("probe", "192.0.2.9", nil))
	if asMap(ev["target"])["id"] != "192.0.2.9" {
		t.Fatalf("target: %v", ev["target"])
	}
	if asMap(ev["geo"])["precision"] != "fallback" || asMap(ev["geo"])["role"] != "target" {
		t.Fatalf("geo: %v", ev["geo"])
	}
}

func TestStoreReplayKeepsGeo(t *testing.T) {
	st, root := mkTestStore(t)
	st.append(storeEvent("tcp_scan", map[string]any{"id": "t1", "label": "t1", "ip": "223.5.5.5", "layer": "service"}, nil))

	g := newGeoEnricher(filepath.Join(root, "geo.jsonl"), geoAssets(t))
	st2 := newStore(root, g)
	snap := st2.snapshot()
	evs := asSliceAny(snap["events"])
	if len(evs) != 1 || asMap(asMap(evs[0])["geo"])["city"] != "杭州市" {
		t.Fatalf("replay events: %v", evs)
	}
	for _, n := range asSliceAny(snap["nodes"]) {
		m := asMap(n)
		if m["id"] == "t1" && asMap(m["geo"])["city"] != "杭州市" {
			t.Fatalf("replay node geo: %v", m)
		}
	}
}

func TestStorePresetGeoNotOverwritten(t *testing.T) {
	st, _ := mkTestStore(t)
	ev := storeEvent("probe", map[string]any{"id": "t2", "label": "t2", "ip": "223.5.5.5", "layer": "service"}, nil)
	ev["geo"] = map[string]any{"ip": "223.5.5.5", "province": "导入快照", "lon": 100.0, "lat": 30.0}
	out := st.append(ev)
	if asMap(out["geo"])["province"] != "导入快照" {
		t.Fatalf("preset geo overwritten: %v", out["geo"])
	}
}

func TestStoreActorGeo(t *testing.T) {
	st, _ := mkTestStore(t)
	ev := st.append(storeEvent("tcp_scan",
		map[string]any{"id": "web-gz", "label": "web-gz", "ip": "183.60.82.98", "layer": "service"},
		map[string]any{"id": "agent-kali", "label": "Kali", "layer": "attacker", "ip": "114.114.114.114"}))
	if asMap(ev["actor_geo"])["city"] != "南京市" {
		t.Fatalf("actor_geo: %v", ev["actor_geo"])
	}
	snap := st.snapshot()
	found := false
	for _, n := range asSliceAny(snap["nodes"]) {
		m := asMap(n)
		if m["id"] == "agent-kali" {
			found = true
			if asMap(m["geo"])["role"] != "attacker" {
				t.Fatalf("actor node geo role: %v", m["geo"])
			}
		}
	}
	if !found {
		t.Fatal("actor node missing")
	}
}
