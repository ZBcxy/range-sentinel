package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------- 测试基础设施 ----------

func repoRootT(t *testing.T) string {
	t.Helper()
	abs, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

func writeJSONFile(t *testing.T, p string, v any) {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

type testApp struct {
	t    *testing.T
	srv  *httptest.Server
	a    *app
	root string
}

func newTestApp(t *testing.T, root, token string) *testApp {
	t.Helper()
	dataDir := t.TempDir()
	geo := newGeoEnricher(filepath.Join(dataDir, "geo.jsonl"), filepath.Join(repoRootT(t), "assets", "geo"))
	st := newStore(dataDir, geo)
	st.reset()
	ws := newWeaponStore(root)
	conn := newConnManager(root, st)
	a := &app{st: st, ws: ws, root: root, port: 8787, token: token, maxBody: 1000000,
		allowHosts: map[string]bool{"127.0.0.1": true, "localhost": true, "::1": true},
		maxStreams: 32, maxWaiters: 16, conn: conn}
	srv := httptest.NewServer(a)
	t.Cleanup(func() {
		srv.Close()
		conn.stopAll()
	})
	return &testApp{t: t, srv: srv, a: a, root: root}
}

func httpDo(t *testing.T, base, method, path string, body any, hdr map[string]string) (int, string) {
	t.Helper()
	var rd io.Reader
	ctype := ""
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	case []byte:
		rd = bytes.NewReader(b)
	default:
		raw, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		rd = bytes.NewReader(raw)
		ctype = "application/json"
	}
	req, err := http.NewRequest(method, base+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	for k, v := range hdr {
		if k == "Host" {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(data)
}

func (ta *testApp) req(method, path string, body any, hdr map[string]string) (int, string) {
	ta.t.Helper()
	return httpDo(ta.t, ta.srv.URL, method, path, body, hdr)
}

func (ta *testApp) jreq(method, path string, body any, hdr map[string]string) (int, map[string]any) {
	ta.t.Helper()
	code, txt := ta.req(method, path, body, hdr)
	var m map[string]any
	_ = json.Unmarshal([]byte(txt), &m)
	return code, m
}

func (ta *testApp) state() map[string]any {
	ta.t.Helper()
	code, st := ta.jreq("GET", "/state", nil, nil)
	if code != 200 || st == nil {
		ta.t.Fatalf("GET /state -> %d", code)
	}
	return st
}

func (ta *testApp) waitFor(desc string, timeout time.Duration, pred func(st map[string]any) bool) map[string]any {
	ta.t.Helper()
	dl := time.Now().Add(timeout)
	for time.Now().Before(dl) {
		st := ta.state()
		if pred(st) {
			return st
		}
		time.Sleep(120 * time.Millisecond)
	}
	st := ta.state()
	ta.t.Fatalf("timeout waiting for %s; actions=%v", desc, actionList(st))
	return nil
}

func actionList(st map[string]any) []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range asSliceAny(st["events"]) {
		a := asStr(asMap(e)["action"])
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	return out
}

func hasAction(st map[string]any, action string) bool {
	for _, e := range asSliceAny(st["events"]) {
		if asStr(asMap(e)["action"]) == action {
			return true
		}
	}
	return false
}

func countAction(st map[string]any, action string) int {
	n := 0
	for _, e := range asSliceAny(st["events"]) {
		if asStr(asMap(e)["action"]) == action {
			n++
		}
	}
	return n
}

func findEvent(st map[string]any, action string) map[string]any {
	for _, e := range asSliceAny(st["events"]) {
		if m := asMap(e); asStr(m["action"]) == action {
			return m
		}
	}
	return nil
}

func findNode(st map[string]any, id string) map[string]any {
	for _, n := range asSliceAny(st["nodes"]) {
		if m := asMap(n); asStr(m["id"]) == id {
			return m
		}
	}
	return nil
}

func findGate(st map[string]any, id string) map[string]any {
	for _, g := range asSliceAny(st["gates"]) {
		if m := asMap(g); asStr(m["gate_id"]) == id {
			return m
		}
	}
	return nil
}

// ---------- P2：武器库 / 暂停 / 新写入口安全闸 / reload / SSE ----------

func TestP2WeaponsPauseReloadSSE(t *testing.T) {
	root := t.TempDir()
	writeJSONFile(t, filepath.Join(root, "weapons.json"), map[string]any{"weapons": []any{
		map[string]any{"id": "w-nmap-ports", "name": "端口探测", "tool": "nmap",
			"cmd_template": []any{"nmap", "-sT", "-p", "{ports}", "{target}"}, "risk": "low", "auto": true, "layer": "service"},
		map[string]any{"id": "w-sqlmap", "name": "SQLMap 注入验证", "tool": "sqlmap",
			"cmd_template": []any{"sqlmap", "-u", "{url}"}, "risk": "high", "auto": false, "layer": "service"},
	}})
	writeJSONFile(t, filepath.Join(root, "config.json"), map[string]any{"connectors": map[string]any{}})
	ta := newTestApp(t, root, "")

	// 01 列表与 enabled 过滤
	code, r := ta.jreq("GET", "/weapons", nil, nil)
	if code != 200 || len(asSliceAny(r["weapons"])) != 2 {
		t.Fatalf("weapons list: %d %v", code, r)
	}
	code, r = ta.jreq("GET", "/weapons?enabled=1", nil, nil)
	ws := asSliceAny(r["weapons"])
	if code != 200 || len(ws) != 1 || asStr(asMap(ws[0])["id"]) != "w-nmap-ports" {
		t.Fatalf("weapons enabled filter: %d %v", code, r)
	}

	// 02 勾选切换 + 落盘 + 事件入流
	code, r = ta.jreq("POST", "/weapons/w-sqlmap/enabled", map[string]any{"enabled": true}, nil)
	if code != 200 || asMap(r["weapon"])["auto"] != true {
		t.Fatalf("toggle on: %d %v", code, r)
	}
	_, r = ta.jreq("GET", "/weapons?enabled=1", nil, nil)
	if len(asSliceAny(r["weapons"])) != 2 {
		t.Fatalf("after enable: %v", r)
	}
	var saved struct {
		Weapons []map[string]any `json:"weapons"`
	}
	raw, _ := os.ReadFile(filepath.Join(root, "weapons.json"))
	_ = json.Unmarshal(raw, &saved)
	for _, w := range saved.Weapons {
		if w["id"] == "w-sqlmap" && w["auto"] != true {
			t.Fatalf("weapons.json not persisted: %v", saved)
		}
	}
	st := ta.state()
	wev := findEvent(st, "weapon_enable")
	if wev == nil || wev["kind"] != "config" || wev["source_trust"] != "human" {
		t.Fatalf("weapon_enable event: %v", wev)
	}
	code, r = ta.jreq("POST", "/weapons/w-sqlmap/enabled", map[string]any{"enabled": false}, nil)
	if code != 200 || asMap(r["weapon"])["auto"] != false {
		t.Fatalf("toggle off: %d %v", code, r)
	}

	// 03 武器库错误码
	if code, _ := ta.jreq("POST", "/weapons/nope/enabled", map[string]any{"enabled": true}, nil); code != 404 {
		t.Fatalf("unknown weapon -> %d", code)
	}
	if code, _ := ta.jreq("POST", "/weapons/w-nmap-ports/enabled", map[string]any{"note": "x"}, nil); code != 400 {
		t.Fatalf("missing enabled -> %d", code)
	}

	// 04 暂停：带 weapon 的事件被拒 423，普通事件放行
	code, r = ta.jreq("POST", "/pause", map[string]any{}, nil)
	if code != 200 || r["paused"] != true {
		t.Fatalf("pause: %d %v", code, r)
	}
	if rt := asMap(ta.state()["runtime"]); rt["paused"] != true {
		t.Fatalf("runtime.paused: %v", rt)
	}
	weaponEv := map[string]any{"source": "agent", "action": "use_weapon", "kind": "recon", "confidence": "confirmed",
		"target": map[string]any{"id": "192.0.2.20", "ip": "192.0.2.20", "layer": "service"},
		"weapon": map[string]any{"id": "w-nmap-ports", "risk": "low", "auto": true}, "summary": "x"}
	if code, r := ta.jreq("POST", "/events", weaponEv, nil); code != 423 {
		t.Fatalf("weapon event during pause -> %d %v", code, r)
	}
	noteEv := map[string]any{"source": "agent", "action": "note_during_pause", "kind": "note", "confidence": "suspected", "summary": "ok"}
	if code, r := ta.jreq("POST", "/events", noteEv, nil); code != 200 {
		t.Fatalf("normal event during pause -> %d %v", code, r)
	}
	if code, _ := ta.jreq("POST", "/resume", map[string]any{}, nil); code != 200 {
		t.Fatalf("resume -> %d", code)
	}
	weaponEv["action"] = "use_weapon2"
	if code, r := ta.jreq("POST", "/events", weaponEv, nil); code != 200 {
		t.Fatalf("weapon event after resume -> %d %v", code, r)
	}

	// 05 新写入口安全闸
	evil := map[string]string{"Origin": "https://evil.example"}
	if code, _ := ta.req("POST", "/pause", "{}", map[string]string{"Content-Type": "text/plain"}); code != 415 {
		t.Fatalf("text/plain -> %d", code)
	}
	if code, _ := ta.req("POST", "/pause", map[string]any{}, evil); code != 403 {
		t.Fatalf("evil origin pause -> %d", code)
	}
	if code, _ := ta.req("POST", "/weapons/w-nmap-ports/enabled", map[string]any{"enabled": false}, evil); code != 403 {
		t.Fatalf("evil origin weapons -> %d", code)
	}
	if code, _ := ta.req("POST", "/weapons/w-nmap-ports/enabled", map[string]any{"enabled": false},
		map[string]string{"Sec-Fetch-Site": "cross-site"}); code != 403 {
		t.Fatalf("cross-site weapons -> %d", code)
	}
	if code, _ := ta.req("POST", "/reload", map[string]any{}, evil); code != 403 {
		t.Fatalf("evil origin reload -> %d", code)
	}

	// 06 reload
	if code, r := ta.jreq("POST", "/reload", map[string]any{}, nil); code != 200 || r["reloaded"] != true {
		t.Fatalf("reload: %d %v", code, r)
	}

	// 07 SSE：先 state 快照，再 delta 增量
	reqSSE, _ := http.NewRequest("GET", ta.srv.URL+"/stream", nil)
	reqSSE.Header.Set("Accept", "text/event-stream")
	resp, err := http.DefaultClient.Do(reqSSE)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	lines := make(chan string, 512)
	go func() {
		sc := bufio.NewScanner(resp.Body)
		sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	waitEvent := func(name string, d time.Duration) (string, bool) {
		timer := time.NewTimer(d)
		defer timer.Stop()
		sawEvent := false
		for {
			select {
			case ln, ok := <-lines:
				if !ok {
					return "", false
				}
				if strings.HasPrefix(ln, "event: ") {
					sawEvent = strings.TrimSpace(strings.TrimPrefix(ln, "event: ")) == name
					continue
				}
				if strings.HasPrefix(ln, "data: ") && sawEvent {
					return strings.TrimPrefix(ln, "data: "), true
				}
			case <-timer.C:
				return "", false
			}
		}
	}
	if _, ok := waitEvent("state", 8*time.Second); !ok {
		t.Fatal("SSE: no initial state event")
	}
	if code, _ := ta.jreq("POST", "/events", map[string]any{"source": "agent", "action": "sse_probe", "kind": "note",
		"confidence": "suspected", "summary": "sse"}, nil); code != 200 {
		t.Fatalf("sse probe post -> %d", code)
	}
	data, ok := waitEvent("delta", 8*time.Second)
	if !ok {
		t.Fatal("SSE: no delta event")
	}
	var delta map[string]any
	if err := json.Unmarshal([]byte(data), &delta); err != nil {
		t.Fatalf("delta json: %v", err)
	}
	if _, has := delta["score"]; !has {
		t.Fatalf("delta missing score: %v", delta)
	}
	found := false
	for _, e := range asSliceAny(delta["new_events"]) {
		if asStr(asMap(e)["action"]) == "sse_probe" {
			found = true
		}
	}
	if !found {
		t.Fatalf("delta new_events missing sse_probe: %v", delta["new_events"])
	}
}

// ---------- P3：态势台静态检查 / 静态资源 / 回放 / geo 字段 ----------

func rawHTTPStatus(t *testing.T, addr, raw string) int {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte(raw)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 0, 256)
	tmp := make([]byte, 256)
	for !bytes.Contains(buf, []byte("\r\n")) {
		n, err := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
		}
		if err != nil {
			break
		}
	}
	line := strings.SplitN(string(buf), "\r\n", 2)[0]
	parts := strings.Fields(line)
	if len(parts) < 2 {
		t.Fatalf("bad status line: %q", line)
	}
	var code int
	fmt.Sscanf(parts[1], "%d", &code)
	return code
}

func TestP3FrontendAndReplay(t *testing.T) {
	ta := newTestApp(t, repoRootT(t), "")

	// 01 页面：只读，无设置/范围写入口
	code, html := ta.req("GET", "/", nil, nil)
	if code != 200 {
		t.Fatalf("GET / -> %d", code)
	}
	for _, want := range []string{"china_geo.js", "探测雷达", "Agent 工作日志", "Kali 终端"} {
		if !strings.Contains(html, want) {
			t.Fatalf("dashboard missing %q", want)
		}
	}
	for _, bad := range []string{"settingsModal", "btnSettings", "scopeModal", "saveScope"} {
		if strings.Contains(html, bad) {
			t.Fatalf("dashboard must not contain %q", bad)
		}
	}

	// 02 静态资源 + 路径穿越拦截
	code, js := ta.req("GET", "/assets/geo/china_geo.js", nil, nil)
	if code != 200 || !strings.Contains(js, "CHINA_GEO") || !strings.Contains(js, "provinces") {
		t.Fatalf("china_geo.js: %d", code)
	}
	addr := ta.srv.Listener.Addr().String()
	for _, p := range []string{"/assets/../config.json", "/assets/../../server.py"} {
		raw := "GET " + p + " HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
		if c := rawHTTPStatus(t, addr, raw); c != 404 {
			t.Fatalf("traversal %s -> %d (want 404)", p, c)
		}
	}
	if code, _ := ta.req("GET", "/assets/geo/nonexistent.js", nil, nil); code != 404 {
		t.Fatalf("missing asset -> %d", code)
	}

	// 03 回放：?until=N
	events := []any{
		map[string]any{"source": "agent", "phase": "recon", "action": "tcp_scan", "kind": "recon", "confidence": "confirmed",
			"summary": "scan", "actor": map[string]any{"id": "agent-kali", "label": "Kali", "layer": "attacker", "ip": "223.5.5.5"},
			"target": map[string]any{"id": "web-gz", "label": "web-gz", "ip": "183.60.82.98", "layer": "service"}},
		map[string]any{"source": "agent", "phase": "validation", "action": "sqli_boolean", "kind": "exploit", "confidence": "confirmed",
			"summary": "sqli", "actor": map[string]any{"id": "agent-kali", "label": "Kali", "layer": "attacker", "ip": "223.5.5.5"},
			"target":      map[string]any{"id": "web-gz", "label": "web-gz", "ip": "183.60.82.98", "layer": "service"},
			"evidence":    map[string]any{"request": "GET /order?id=1 AND 1=1", "response": "4821 vs 0"}},
		map[string]any{"source": "agent", "phase": "validation", "action": "terminal", "kind": "terminal", "confidence": "confirmed",
			"summary": "nmap", "actor": map[string]any{"id": "agent-kali", "label": "Kali", "layer": "attacker"},
			"target":   map[string]any{"id": "web-gz", "label": "web-gz", "ip": "183.60.82.98", "layer": "service"},
			"terminal": map[string]any{"cmd": "nmap -sT 183.60.82.98", "output": "80/tcp open http", "exit_code": 0}},
	}
	if code, r := ta.jreq("POST", "/events", events, nil); code != 200 {
		t.Fatalf("seed events -> %d %v", code, r)
	}
	code, st2 := ta.jreq("GET", "/state?until=2", nil, nil)
	if code != 200 {
		t.Fatalf("state until=2 -> %d", code)
	}
	evs := asSliceAny(st2["events"])
	if len(evs) != 2 || asIntOf(asMap(evs[0])["seq"]) != 1 || asIntOf(asMap(evs[1])["seq"]) != 2 {
		t.Fatalf("until=2 events: %v", evs)
	}
	if asIntOf(asMap(st2["counters"])["events"]) != 2 {
		t.Fatalf("until=2 counters: %v", st2["counters"])
	}
	_, stAll := ta.jreq("GET", "/state", nil, nil)
	if len(asSliceAny(stAll["events"])) != 3 {
		t.Fatalf("full state events: %d", len(asSliceAny(stAll["events"])))
	}
	_, st1 := ta.jreq("GET", "/state?until=1", nil, nil)
	if len(asSliceAny(st1["events"])) != 1 {
		t.Fatalf("until=1 events: %d", len(asSliceAny(st1["events"])))
	}

	// 04 geo 字段在 state 里
	ev := findEvent(stAll, "tcp_scan")
	if asStr(asMap(ev["geo"])["city"]) != "广州市" {
		t.Fatalf("event geo: %v", ev["geo"])
	}
	node := findNode(stAll, "web-gz")
	if node == nil || asStr(asMap(node["geo"])["province"]) != "广东省" {
		t.Fatalf("node geo: %v", node)
	}
}

func asIntOf(v any) int {
	n, _ := asInt(v)
	return int(n)
}

// ---------- P4：演示（含门禁分支） ----------

func TestP4DemoGateFlow(t *testing.T) {
	root := t.TempDir()
	writeJSONFile(t, filepath.Join(root, "config.json"), map[string]any{"connectors": map[string]any{}})
	ta := newTestApp(t, root, "")
	ta.a.startDemo(40)

	st := ta.waitFor("gate g-1 appears", 20*time.Second, func(s map[string]any) bool {
		return findGate(s, "g-1") != nil
	})
	for _, a := range []string{"range_brief", "tcp_scan", "sqli_boolean", "waf_alert"} {
		if !hasAction(st, a) {
			t.Fatalf("demo missing action %s; got %v", a, actionList(st))
		}
	}
	if hasAction(st, "cred_login") {
		t.Fatal("demo crossed the gate before approval")
	}
	if g := findGate(st, "g-1"); asStr(g["status"]) != "pending" {
		t.Fatalf("gate status: %v", g)
	}
	if code, r := ta.jreq("POST", "/gate/g-1/approve", map[string]any{"note": "ok"}, nil); code != 200 {
		t.Fatalf("approve -> %d %v", code, r)
	}
	st2 := ta.waitFor("report_emit after approval", 20*time.Second, func(s map[string]any) bool {
		return hasAction(s, "report_emit")
	})
	for _, a := range []string{"cred_login", "bola_order_read", "db_read_via_app", "report_emit"} {
		if !hasAction(st2, a) {
			t.Fatalf("post-approval chain missing %s; got %v", a, actionList(st2))
		}
	}
	code, md := ta.req("GET", "/export", nil, nil)
	if code != 200 || !strings.Contains(md, "已确认发现") || !strings.Contains(md, "bola_order_read") {
		t.Fatalf("export report: %d len=%d", code, len(md))
	}

	// 重放：/demo/restart 清空并重新开始
	ta.waitFor("sqli_boolean before restart", 20*time.Second, func(s map[string]any) bool {
		return hasAction(s, "sqli_boolean")
	})
	n1 := len(asSliceAny(ta.state()["events"]))
	if n1 <= 3 {
		t.Fatalf("events before restart: %d", n1)
	}
	code, r := ta.jreq("POST", "/demo/restart", map[string]any{"speed": 40}, nil)
	if code != 200 || r["restarted"] != true {
		t.Fatalf("demo restart: %d %v", code, r)
	}
	time.Sleep(300 * time.Millisecond)
	if n2 := len(asSliceAny(ta.state()["events"])); n2 >= n1 {
		t.Fatalf("restart did not reset: %d -> %d", n1, n2)
	}
	ta.waitFor("gate pending again", 20*time.Second, func(s map[string]any) bool {
		g := findGate(s, "g-1")
		return g != nil && asStr(g["status"]) == "pending"
	})
}

// ---------- P4：connectors（generic / ctfd / agent_jsonl / suricata / reload） ----------

func TestP4Connectors(t *testing.T) {
	root := t.TempDir()
	writeJSONFile(t, filepath.Join(root, "config.json"), map[string]any{"connectors": map[string]any{
		"generic":     map[string]any{"enabled": false, "url": "", "source": "platform", "interval": 0.3},
		"ctfd":        map[string]any{"enabled": false, "url": "", "token": "", "team": "", "interval": 0.3},
		"agent_jsonl": map[string]any{"enabled": false, "path": "", "format": "claude", "interval": 0.3},
		"suricata":    map[string]any{"enabled": false, "eve": "", "mine": "", "with_flow": false},
		"agent_watch": map[string]any{"enabled": false, "db": "", "backfill": 1, "follow": true},
	}})

	var mu sync.Mutex
	hits := 0
	genericEvents := []any{map[string]any{"action": "mock_generic_1", "kind": "note", "summary": "首次"}}
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/v1/scoreboard"):
			mu.Lock()
			hits++
			h := hits
			mu.Unlock()
			rows := []any{
				map[string]any{"pos": 2, "name": "red-cell", "score": 3200},
				map[string]any{"pos": 1, "name": "range-sentinel", "score": 1800 + h*100},
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": rows})
		case strings.HasPrefix(r.URL.Path, "/events"):
			mu.Lock()
			evs := append([]any{}, genericEvents...)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"events": evs})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mock.Close()

	jsonlPath := filepath.Join(root, "claude.jsonl")
	if err := os.WriteFile(jsonlPath, []byte(`{"type":"assistant","message":{"content":[{"type":"text","text":"先确认 web-01 的 22/80 端口"},{"type":"tool_use","id":"t1","name":"Bash","input":{"command":"nmap -sT -Pn -p 22,80 192.0.2.20"}}]}}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	evePath := filepath.Join(root, "eve.jsonl")
	if err := os.WriteFile(evePath, []byte(`{"event_type":"alert","src_ip":"10.1.1.1","src_port":51000,"dest_ip":"192.0.2.20","dest_port":80,"proto":"TCP","alert":{"signature":"ET SQLi attempt","signature_id":942100,"severity":2}}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	ta := newTestApp(t, root, "")

	// 01 列表
	code, r := ta.jreq("GET", "/connectors", nil, nil)
	if code != 200 {
		t.Fatalf("connectors -> %d", code)
	}
	var ids []string
	for _, c := range asSliceAny(r["connectors"]) {
		m := asMap(c)
		ids = append(ids, asStr(m["id"]))
		if m["running"] != false {
			t.Fatalf("connector %v should not be running", m["id"])
		}
	}
	if strings.Join(ids, ",") != "agent_watch,agent_jsonl,ctfd,suricata,generic" {
		t.Fatalf("connector ids: %v", ids)
	}

	// 02 generic 轮询 + 去重
	code, r = ta.jreq("POST", "/connectors/generic", map[string]any{
		"config": map[string]any{"url": mock.URL + "/events", "interval": 0.3}, "enabled": true}, nil)
	if code != 200 || r["ok"] != true {
		t.Fatalf("generic start: %d %v", code, r)
	}
	ta.waitFor("mock_generic_1", 12*time.Second, func(s map[string]any) bool { return hasAction(s, "mock_generic_1") })
	n1 := countAction(ta.state(), "mock_generic_1")
	time.Sleep(1 * time.Second)
	if n2 := countAction(ta.state(), "mock_generic_1"); n1 != 1 || n2 != 1 {
		t.Fatalf("generic dedupe: %d / %d", n1, n2)
	}
	mu.Lock()
	genericEvents = append(genericEvents, map[string]any{"action": "mock_generic_2", "kind": "recon", "summary": "第二个"})
	mu.Unlock()
	ta.waitFor("mock_generic_2", 12*time.Second, func(s map[string]any) bool { return hasAction(s, "mock_generic_2") })
	code, r = ta.jreq("POST", "/connectors/generic/stop", map[string]any{}, nil)
	if code != 200 || asMap(r["status"])["running"] != false {
		t.Fatalf("generic stop: %d %v", code, r)
	}

	// 03 ctfd 比分榜 + token 打码
	code, r = ta.jreq("POST", "/connectors/ctfd", map[string]any{
		"config": map[string]any{"url": mock.URL, "team": "range-sentinel", "token": "secret-token-1", "interval": 0.3},
		"enabled": true}, nil)
	if code != 200 {
		t.Fatalf("ctfd start: %d %v", code, r)
	}
	if asStr(asMap(asMap(r["status"])["config"])["token"]) != "***" {
		t.Fatalf("ctfd token not masked: %v", r["status"])
	}
	st := ta.waitFor("scoreboard event", 12*time.Second, func(s map[string]any) bool { return hasAction(s, "scoreboard") })
	sb := findEvent(st, "scoreboard")
	if sb["source"] != "platform" || asMap(sb["meta"])["mine"] != true || !strings.Contains(asStr(sb["summary"]), "我方第") {
		t.Fatalf("scoreboard event: %v", sb)
	}
	_, _ = ta.jreq("POST", "/connectors/ctfd/stop", map[string]any{}, nil)

	// 04 agent_jsonl（claude 格式）：call + result
	code, r = ta.jreq("POST", "/connectors/agent_jsonl", map[string]any{
		"config": map[string]any{"path": jsonlPath, "format": "claude", "interval": 0.3}, "enabled": true}, nil)
	if code != 200 {
		t.Fatalf("agent_jsonl start: %d %v", code, r)
	}
	st = ta.waitFor("Bash call event", 12*time.Second, func(s map[string]any) bool { return hasAction(s, "Bash") })
	call := findEvent(st, "Bash")
	if call["kind"] != "recon" || asStr(call["summary"]) != "先确认 web-01 的 22/80 端口" ||
		!strings.Contains(asStr(asMap(call["evidence"])["request"]), "nmap -sT") ||
		asStr(asMap(call["target"])["id"]) != "192.0.2.20" {
		t.Fatalf("claude call event: %v", call)
	}
	f, err := os.OpenFile(jsonlPath, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"t1","content":[{"type":"text","text":"22/tcp open ssh\n80/tcp open http"}]}]}}` + "\n")
	_ = f.Close()
	st = ta.waitFor("Bash result event", 12*time.Second, func(s map[string]any) bool {
		for _, e := range asSliceAny(s["events"]) {
			m := asMap(e)
			if asStr(m["action"]) == "Bash" && strings.Contains(asStr(asMap(m["evidence"])["response"]), "22/tcp open ssh") {
				return true
			}
		}
		return false
	})
	if n := countAction(st, "Bash"); n != 2 {
		t.Fatalf("Bash events: %d", n)
	}
	_, _ = ta.jreq("POST", "/connectors/agent_jsonl/stop", map[string]any{}, nil)

	// 05 suricata：外部告警 + 命中我方边界的入站告警
	code, r = ta.jreq("POST", "/connectors/suricata", map[string]any{
		"config": map[string]any{"eve": evePath, "mine": "10.0.0.5"}, "enabled": true}, nil)
	if code != 200 {
		t.Fatalf("suricata start: %d %v", code, r)
	}
	st = ta.waitFor("ids_942100", 12*time.Second, func(s map[string]any) bool { return hasAction(s, "ids_942100") })
	d := findEvent(st, "ids_942100")
	if d["source"] != "ids" || d["kind"] != "detect" || asStr(asMap(d["target"])["layer"]) != "service" {
		t.Fatalf("suricata event: %v", d)
	}
	gains := asStrSlice(d["gain"])
	hasT1190 := false
	for _, g := range gains {
		if g == "T1190" {
			hasT1190 = true
		}
	}
	if !hasT1190 {
		t.Fatalf("suricata gain: %v", gains)
	}
	f, err = os.OpenFile(evePath, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"event_type":"alert","src_ip":"203.0.113.9","src_port":40000,"dest_ip":"10.0.0.5","dest_port":443,"proto":"TCP","alert":{"signature":"scan","signature_id":2001219,"severity":3}}` + "\n")
	_ = f.Close()
	st = ta.waitFor("ids_2001219", 12*time.Second, func(s map[string]any) bool { return hasAction(s, "ids_2001219") })
	d2 := findEvent(st, "ids_2001219")
	if asStr(asMap(d2["target"])["layer"]) != "boundary" || asMap(d2["meta"])["inbound"] != true {
		t.Fatalf("suricata inbound event: %v", d2)
	}
	_, _ = ta.jreq("POST", "/connectors/suricata/stop", map[string]any{}, nil)

	// 06 reload：直接改 config.json 启用 generic，再 /reload → 应开始运行
	cfgPath := filepath.Join(root, "config.json")
	var cfg map[string]any
	raw, _ := os.ReadFile(cfgPath)
	_ = json.Unmarshal(raw, &cfg)
	conns := asMap(cfg["connectors"])
	gen := asMap(conns["generic"])
	gen["enabled"] = true
	gen["url"] = mock.URL + "/events"
	writeJSONFile(t, cfgPath, cfg)
	if code, r := ta.jreq("POST", "/reload", map[string]any{}, nil); code != 200 {
		t.Fatalf("reload -> %d %v", code, r)
	}
	time.Sleep(600 * time.Millisecond)
	_, r = ta.jreq("GET", "/connectors", nil, nil)
	running := false
	for _, c := range asSliceAny(r["connectors"]) {
		m := asMap(c)
		if asStr(m["id"]) == "generic" {
			running = m["running"] == true
		}
	}
	if !running {
		t.Fatalf("generic not running after reload: %v", r["connectors"])
	}
}

// ---------- 安全回归（无 token 实例 + 有 token 实例） ----------

func TestSecurityPlain(t *testing.T) {
	root := t.TempDir()
	writeJSONFile(t, filepath.Join(root, "config.json"), map[string]any{"connectors": map[string]any{}})
	ta := newTestApp(t, root, "")

	if code, _ := ta.req("GET", "/state", nil, nil); code != 200 {
		t.Fatalf("GET /state -> %d", code)
	}
	ev := map[string]any{"source": "agent", "phase": "recon", "action": "regression_probe", "kind": "note",
		"confidence": "suspected", "summary": "回归探针",
		"target":   map[string]any{"id": "192.0.2.5", "label": "192.0.2.5", "ip": "192.0.2.5", "layer": "service"},
		"evidence": map[string]any{"note": "p0"}}
	if code, _ := ta.req("POST", "/events", ev, nil); code != 200 {
		t.Fatalf("POST /events -> %d", code)
	}
	// CSRF：text/plain + 恶意 Origin → 415
	if code, _ := ta.req("POST", "/scope", `{"raw":"0.0.0.0/0"}`, map[string]string{"Content-Type": "text/plain", "Origin": "https://evil.example"}); code != 415 {
		t.Fatalf("text/plain -> %d", code)
	}
	// JSON + 恶意 Origin → 403
	if code, _ := ta.req("POST", "/scope", map[string]any{"raw": "0.0.0.0/0"}, map[string]string{"Origin": "https://evil.example"}); code != 403 {
		t.Fatalf("evil Origin -> %d", code)
	}
	// JSON + cross-site Sec-Fetch-Site → 403
	if code, _ := ta.req("POST", "/scope", map[string]any{"raw": "0.0.0.0/0"}, map[string]string{"Sec-Fetch-Site": "cross-site"}); code != 403 {
		t.Fatalf("cross-site -> %d", code)
	}
	// 三次攻击都没改到范围
	_, r := ta.jreq("GET", "/scope", nil, nil)
	if raw := asStr(asMap(r["scope"])["raw"]); strings.Contains(raw, "0.0.0.0/0") {
		t.Fatalf("scope was overwritten: %q", raw)
	}
	// DNS rebinding：Host: evil.example → 403
	if code, _ := ta.req("GET", "/state", nil, map[string]string{"Host": "evil.example"}); code != 403 {
		t.Fatalf("Host evil -> %d", code)
	}
	// 请求体超限 → 413
	big := bytes.Repeat([]byte("a"), 1_200_000)
	if code, _ := ta.req("POST", "/events", big, map[string]string{"Content-Type": "application/json"}); code != 413 {
		t.Fatalf("big body -> %d", code)
	}
	// 不存在的 gate → 404
	if code, _ := ta.req("POST", "/gate/nope/approve", map[string]any{}, nil); code != 404 {
		t.Fatalf("unknown gate -> %d", code)
	}
	// Host 非法 + 合法 JSON 写入 → 403
	if code, _ := ta.req("POST", "/events", ev, map[string]string{"Host": "evil.example"}); code != 403 {
		t.Fatalf("Host evil write -> %d", code)
	}
}

func TestSecurityToken(t *testing.T) {
	const token = "regression-token-7f3a9c"
	root := t.TempDir()
	writeJSONFile(t, filepath.Join(root, "config.json"), map[string]any{"connectors": map[string]any{}})
	ta := newTestApp(t, root, token)
	ht := map[string]string{"X-Sentinel-Token": token}

	if code, _ := ta.req("POST", "/events", map[string]any{"action": "x"}, nil); code != 401 {
		t.Fatalf("events no token -> %d", code)
	}
	if code, _ := ta.req("POST", "/scope", map[string]any{"raw": "10.0.0.0/8"}, nil); code != 401 {
		t.Fatalf("scope no token -> %d", code)
	}
	if code, _ := ta.req("POST", "/gates/request", map[string]any{"ask": "回归", "risk": "high"}, nil); code != 401 {
		t.Fatalf("gates/request no token -> %d", code)
	}
	if code, _ := ta.req("POST", "/gate/g-1/approve", map[string]any{"note": "x"}, nil); code != 401 {
		t.Fatalf("gate approve no token -> %d", code)
	}
	if code, _ := ta.req("POST", "/events", map[string]any{"action": "x"}, map[string]string{"X-Sentinel-Token": "wrong"}); code != 401 {
		t.Fatalf("events wrong token -> %d", code)
	}
	code, r := ta.req("POST", "/gates/request", map[string]any{"ask": "回归门禁", "risk": "high",
		"target": map[string]any{"id": "192.0.2.9", "label": "192.0.2.9", "ip": "192.0.2.9", "layer": "service"}}, ht)
	var gr map[string]any
	_ = json.Unmarshal([]byte(r), &gr)
	gid := asStr(gr["gate_id"])
	if code != 200 || gid == "" {
		t.Fatalf("gates/request with token -> %d %s", code, r)
	}
	if code, r2 := ta.req("POST", "/gate/"+gid+"/approve", map[string]any{"note": "ok"}, ht); code != 200 {
		t.Fatalf("approve with token -> %d %s", code, r2)
	}
	code, r = ta.req("POST", "/scope", map[string]any{"raw": "192.0.2.0/24 app.demo.cn !192.0.2.9"}, ht)
	var sc map[string]any
	_ = json.Unmarshal([]byte(r), &sc)
	scraw := asStr(asMap(sc["scope"])["raw"])
	if code != 200 || !strings.Contains(scraw, "192.0.2.0/24") {
		t.Fatalf("scope with token -> %d raw=%q", code, scraw)
	}
	if code, _ := ta.req("GET", "/state", nil, nil); code != 200 {
		t.Fatalf("read with no token -> %d", code)
	}
}
