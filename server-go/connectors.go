package main

import (
	"bufio"
	"crypto/sha1"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	_ "modernc.org/sqlite"
)

// 原生 Go connectors（替换 Python 版 connectors.py + agent_watch.py / watch_jsonl.py / adapters/*）。
// 全部在进程内运行，只读外部数据并 append 到事件流；不下结论。
// 配置仍在 <root>/config.json 的 connectors 段（与 v1 格式兼容）。

type connSpec struct {
	ID       string
	Label    string
	Defaults map[string]any
}

var connSpecs = []connSpec{
	{"agent_watch", "Agent 镜像（Hermes 会话）", map[string]any{"enabled": false, "db": "", "backfill": 10, "follow": true}},
	{"agent_jsonl", "外部 Agent（JSONL 会话：Claude Code 等）", map[string]any{"enabled": false, "path": "", "format": "claude", "interval": 1.5}},
	{"ctfd", "比分源（CTFd / 攻防平台）", map[string]any{"enabled": false, "url": "", "token": "", "team": "", "interval": 10}},
	{"suricata", "防守遥测（Suricata eve.json）", map[string]any{"enabled": false, "eve": "", "mine": "", "with_flow": false}},
	{"generic", "自研靶场（通用 JSON）", map[string]any{"enabled": false, "url": "", "source": "platform", "interval": 8}},
}

type connector struct {
	id, label string
	spec      connSpec
	m         *connManager
	mu        sync.Mutex
	cfg       map[string]any
	cancel    chan struct{}
	running   bool
	since     float64
	logs      []string
	cancelSet bool
	intent    string
	intentTs  float64
	callMeta  map[string]map[string]any
}

type connManager struct {
	st    *store
	root  string
	mu    sync.Mutex
	items map[string]*connector
	order []string
}

func newConnManager(root string, st *store) *connManager {
	m := &connManager{st: st, root: root, items: map[string]*connector{}}
	for _, sp := range connSpecs {
		c := &connector{id: sp.ID, label: sp.Label, spec: sp, cfg: cloneMap(sp.Defaults), m: m,
			callMeta: map[string]map[string]any{}}
		m.items[sp.ID] = c
		m.order = append(m.order, sp.ID)
	}
	m.load()
	return m
}

func (m *connManager) load() {
	b, err := os.ReadFile(filepath.Join(m.root, "config.json"))
	if err != nil {
		return
	}
	var raw map[string]any
	if json.Unmarshal(b, &raw) != nil {
		return
	}
	conns := asMap(raw["connectors"])
	for cid, v := range conns {
		c := m.items[cid]
		if c == nil {
			continue
		}
		cm := asMap(v)
		c.mu.Lock()
		for k, vv := range cm {
			if _, ok := c.cfg[k]; ok {
				c.cfg[k] = vv
			}
		}
		en, _ := asBool(cm["enabled"])
		c.cfg["enabled"] = en
		c.mu.Unlock()
	}
}

func (m *connManager) save() {
	m.mu.Lock()
	defer m.mu.Unlock()
	conns := map[string]any{}
	for _, id := range m.order {
		c := m.items[id]
		c.mu.Lock()
		d := map[string]any{"enabled": c.cfg["enabled"]}
		for k, v := range c.cfg {
			if k != "enabled" {
				d[k] = v
			}
		}
		c.mu.Unlock()
		conns[id] = d
	}
	b, err := json.MarshalIndent(map[string]any{"connectors": conns}, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(filepath.Join(m.root, "config.json"), append(b, '\n'), 0o600)
}

func (m *connManager) list() []any {
	out := []any{}
	for _, id := range m.order {
		out = append(out, m.items[id].status())
	}
	return out
}

func (m *connManager) get(id string) *connector { return m.items[id] }

func (m *connManager) configure(id string, cfg map[string]any, enabled *bool) map[string]any {
	c := m.items[id]
	if c == nil {
		return map[string]any{"ok": false, "error": "unknown connector"}
	}
	c.mu.Lock()
	for k, v := range cfg {
		if v == nil {
			continue
		}
		if _, ok := c.cfg[k]; !ok {
			continue
		}
		if (k == "token" || k == "password" || k == "secret") && asStr(v) == "***" {
			continue
		}
		c.cfg[k] = v
	}
	if enabled != nil {
		c.cfg["enabled"] = *enabled
	}
	en, _ := asBool(c.cfg["enabled"])
	c.mu.Unlock()
	var res map[string]any
	if en {
		if err := c.start(); err != nil {
			res = map[string]any{"ok": false, "error": err.Error()}
		} else {
			res = map[string]any{"ok": true}
		}
	} else {
		c.stop()
		res = map[string]any{"ok": true}
	}
	m.save()
	res["status"] = c.status()
	return res
}

func (m *connManager) autostart() {
	for _, id := range m.order {
		c := m.items[id]
		c.mu.Lock()
		en, _ := asBool(c.cfg["enabled"])
		c.mu.Unlock()
		if !en {
			continue
		}
		if err := c.start(); err != nil {
			fmt.Printf("[connectors] %s 自启失败：%v\n", id, err)
		} else {
			fmt.Printf("[connectors] %s 自启 ok\n", id)
		}
	}
}

func (m *connManager) stopAll() {
	for _, id := range m.order {
		m.items[id].stop()
	}
}

// applyEnabled：按 config.json 的 enabled 调整运行状态（/reload 用）
func (m *connManager) applyEnabled() {
	for _, id := range m.order {
		c := m.items[id]
		c.mu.Lock()
		en, _ := asBool(c.cfg["enabled"])
		run := c.running
		c.mu.Unlock()
		if en && !run {
			_ = c.start()
		} else if !en && run {
			c.stop()
		}
	}
}

// ---------- connector ----------

func (c *connector) logf(format string, a ...any) {
	line := fmt.Sprintf(format, a...)
	c.mu.Lock()
	c.logs = append(c.logs, line)
	if len(c.logs) > 200 {
		c.logs = c.logs[len(c.logs)-200:]
	}
	c.mu.Unlock()
}

func (c *connector) cfgStr(k string) string { c.mu.Lock(); defer c.mu.Unlock(); return asStr(c.cfg[k]) }
func (c *connector) cfgFloat(k string, def float64) float64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if f, ok := asFloat(c.cfg[k]); ok && f > 0 {
		return f
	}
	return def
}
func (c *connector) cfgBool(k string, def bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if b, ok := asBool(c.cfg[k]); ok {
		return b
	}
	return def
}
func (c *connector) cfgInt(k string, def int) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if i, ok := asInt(c.cfg[k]); ok {
		return int(i)
	}
	return def
}

func (c *connector) start() error {
	c.stop()
	// 必填参数检查
	req := map[string]string{"agent_jsonl": "path", "ctfd": "url", "suricata": "eve", "generic": "url"}
	if k := req[c.id]; k != "" && strings.TrimSpace(c.cfgStr(k)) == "" {
		return fmt.Errorf("缺少必填参数（%s）", k)
	}
	ch := make(chan struct{})
	c.mu.Lock()
	c.cancel = ch
	c.running = true
	c.since = float64(time.Now().UnixNano()) / 1e9
	c.logs = nil
	c.intent = ""
	c.intentTs = 0
	c.callMeta = map[string]map[string]any{}
	c.mu.Unlock()
	go func() {
		defer func() {
			c.mu.Lock()
			c.running = false
			c.mu.Unlock()
			c.logf("[connector] %s 退出", c.id)
		}()
		switch c.id {
		case "agent_watch":
			c.runAgentWatch(ch)
		case "agent_jsonl":
			c.runAgentJSONL(ch)
		case "suricata":
			c.runSuricata(ch)
		case "ctfd":
			c.runCtfd(ch)
		case "generic":
			c.runGeneric(ch)
		default:
			c.logf("[connector] 未知类型 %s", c.id)
		}
	}()
	return nil
}

func (c *connector) stop() {
	c.mu.Lock()
	if c.cancel != nil {
		close(c.cancel)
		c.cancel = nil
	}
	c.running = false
	c.since = 0
	c.mu.Unlock()
}

func (c *connector) status() map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	cfg := cloneMap(c.cfg)
	for _, k := range []string{"token", "password", "secret"} {
		if s := asStr(cfg[k]); s != "" {
			cfg[k] = "***"
		}
	}
	logs := []any{}
	start := 0
	if len(c.logs) > 12 {
		start = len(c.logs) - 12
	}
	for _, l := range c.logs[start:] {
		logs = append(logs, l)
	}
	var since any
	if c.running {
		since = c.since
	}
	return map[string]any{"id": c.id, "label": c.label, "running": c.running, "pid": nil,
		"since": since, "config": cfg, "defaults": cloneMap(c.spec.Defaults), "logs": logs}
}

func sleepCancel(ch chan struct{}, d time.Duration) bool {
	select {
	case <-ch:
		return false
	case <-time.After(d):
		return true
	}
}

func expandHome(p string) string {
	p = strings.TrimSpace(p)
	if strings.HasPrefix(p, "~") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, strings.TrimLeft(p[1:], "/\\"))
		}
	}
	return p
}

// tailLines：从 offset 起读完整行（以 \n 结尾才消费），返回新的 offset。
func tailLines(path string, offset int64, fn func(line string)) int64 {
	f, err := os.Open(path)
	if err != nil {
		return offset
	}
	defer f.Close()
	st, err := f.Stat()
	if err == nil && st.Size() < offset {
		offset = 0 // 轮转 / 截断
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return offset
	}
	r := bufio.NewReaderSize(f, 64*1024)
	for {
		line, err := r.ReadBytes('\n')
		if len(line) > 0 && line[len(line)-1] == '\n' {
			offset += int64(len(line))
			s := strings.TrimSpace(string(line))
			if s != "" {
				fn(s)
			}
		}
		if err != nil {
			break
		}
	}
	return offset
}

// ---------- agent_jsonl ----------

func (c *connector) runAgentJSONL(ch chan struct{}) {
	path := expandHome(c.cfgStr("path"))
	format := orDefault(c.cfgStr("format"), "claude")
	interval := c.cfgFloat("interval", 1.5)
	if path == "" {
		c.logf("[watch_jsonl] 缺少 path")
		return
	}
	c.logf("[watch_jsonl] %s format=%s", path, format)
	var offset int64
	seenFile := false
	for {
		if _, err := os.Stat(path); err != nil {
			if !seenFile {
				c.logf("[watch_jsonl] 等文件出现：%s", path)
				seenFile = true
			}
		} else {
			seenFile = false
			offset = tailLines(path, offset, func(line string) {
				var obj map[string]any
				if json.Unmarshal([]byte(line), &obj) != nil {
					return
				}
				if format == "claude" {
					c.parseClaude(obj, format)
				} else {
					c.parseGenericJSONL(obj, format)
				}
			})
		}
		if !sleepCancel(ch, time.Duration(interval*float64(time.Second))) {
			return
		}
	}
}

func joinTextParts(content any) (string, bool) {
	switch t := content.(type) {
	case string:
		return t, true
	case []any:
		parts := []string{}
		for _, x := range t {
			if m, ok := x.(map[string]any); ok {
				parts = append(parts, asStr(m["text"]))
			}
		}
		return strings.Join(parts, " "), true
	}
	return "", false
}

func (c *connector) parseClaude(obj map[string]any, format string) {
	typ := asStr(obj["type"])
	msg := asMap(obj["message"])
	content := msg["content"]
	if s, ok := content.(string); ok {
		if typ == "assistant" && strings.TrimSpace(s) != "" {
			c.setIntent(s)
		}
		return
	}
	arr, ok := content.([]any)
	if !ok {
		return
	}
	if typ == "assistant" {
		texts := []string{}
		for _, v := range arr {
			m, _ := v.(map[string]any)
			if asStr(m["type"]) == "text" {
				texts = append(texts, asStr(m["text"]))
			}
		}
		txt := strings.TrimSpace(strings.Join(texts, " "))
		if txt != "" {
			c.setIntent(txt)
		}
		intent := c.getIntent()
		for _, v := range arr {
			m, _ := v.(map[string]any)
			if asStr(m["type"]) == "tool_use" {
				c.jsonlCall(format, asStr(m["id"]), asStr(m["name"]), m["input"], txt, intent)
			}
		}
	} else if typ == "user" || typ == "tool" {
		for _, v := range arr {
			m, _ := v.(map[string]any)
			if asStr(m["type"]) == "tool_result" {
				res, _ := joinTextParts(m["content"])
				c.jsonlResult(format, asStr(m["tool_use_id"]), res)
			}
		}
	}
}

func digPath(obj any, path string) any {
	cur := obj
	for _, part := range strings.Split(path, ".") {
		if part == "" {
			continue
		}
		switch t := cur.(type) {
		case map[string]any:
			cur = t[part]
		case []any:
			i, err := strconv.Atoi(part)
			if err != nil || i < 0 || i >= len(t) {
				return nil
			}
			cur = t[i]
		default:
			return nil
		}
	}
	return cur
}

func (c *connector) parseGenericJSONL(obj map[string]any, format string) {
	kind := strings.ToLower(asStr(digPath(obj, "kind")))
	tool := asStr(digPath(obj, "tool"))
	args := digPath(obj, "args")
	result := digPath(obj, "result")
	intent := asStr(digPath(obj, "intent"))
	cid := asStr(digPath(obj, "id"))
	if result != nil && asStr(result) != "" && (kind == "" || kind == "result" || kind == "tool_result") {
		c.jsonlResult(format, cid, asStr(result))
		return
	}
	if tool != "" {
		if cid == "" {
			h := sha1.Sum(marshalNoEscape(obj))
			cid = fmt.Sprintf("%s-%04x", tool, int(h[0])<<8|int(h[1]))
		}
		c.jsonlCall(format, cid, tool, args, intent, c.getIntent())
		return
	}
	if intent != "" {
		c.setIntent(intent)
	}
}

func (c *connector) setIntent(s string) {
	c.mu.Lock()
	c.intent = truncateRunes(s, 90)
	c.intentTs = float64(time.Now().UnixNano()) / 1e9
	c.mu.Unlock()
}
func (c *connector) getIntent() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.intent
}

func (c *connector) jsonlCall(format, cid, tool string, payload any, hint, intent string) {
	if tool == "" {
		tool = "tool"
	}
	cmd := ""
	if m, ok := payload.(map[string]any); ok {
		cmd = firstNonEmpty(asStr(m["command"]), asStr(m["code"]), asStr(m["file_path"]), asStr(m["prompt"]))
		if cmd == "" {
			cmd = string(marshalNoEscape(m))
		}
	} else if payload != nil && asStr(payload) != "" {
		cmd = asStr(payload)
	}
	k, phase, cat := classifyTool(tool, cmd)
	tgt := pickTarget(cmd)
	summary := firstNonEmpty(hint, intent, "调用 "+tool)
	c.mu.Lock()
	c.callMeta[cid] = map[string]any{"target": tgt, "kind": k, "phase": phase, "category": cat,
		"summary": hint, "tool": tool}
	c.mu.Unlock()
	c.m.st.append(map[string]any{
		"source": "agent", "action": tool, "kind": k, "phase": phase, "confidence": "confirmed",
		"actor":  map[string]any{"id": "agent-remote", "label": "外部 Agent", "layer": "attacker"},
		"target": tgt, "summary": truncateRunes(summary, 90),
		"evidence": map[string]any{"request": truncateRunes(cmd, 900), "response": "", "note": "jsonl · " + format},
		"meta":     map[string]any{"tool": tool, "category": cat, "status": "running", "call_id": cid, "format": format},
	})
}

func (c *connector) jsonlResult(format, cid, out string) {
	c.mu.Lock()
	m := c.callMeta[cid]
	c.mu.Unlock()
	mm := asMap(m)
	target := mm["target"]
	if target == nil {
		cut := out
		if utf8.RuneCountInString(cut) > 300 {
			cut = string([]rune(cut)[:300])
		}
		target = pickTarget(cut)
	}
	c.m.st.append(map[string]any{
		"source": "agent", "action": orDefault(asStr(mm["tool"]), "tool"),
		"kind": orDefault(asStr(mm["kind"]), "note"), "phase": orDefault(asStr(mm["phase"]), "analysis"),
		"confidence": "confirmed",
		"actor":      map[string]any{"id": "agent-remote", "label": "外部 Agent", "layer": "attacker"},
		"target":     target, "summary": truncateRunes(firstNonEmpty(asStr(mm["summary"]), "返回结果"), 90),
		"evidence": map[string]any{"request": "", "response": truncateRunes(out, 800), "note": "jsonl · " + format},
		"meta": map[string]any{"tool": mm["tool"], "category": orDefault(asStr(mm["category"]), "ops"),
			"status": "done", "call_id": cid, "format": format},
	})
}

// ---------- suricata ----------

var suricataAttackHints = []string{"sqlmap", "nmap", "nikto", "nuclei", "ffuf", "dirb", "gobuster", "masscan"}

func guessLayer(port string) string {
	p, err := strconv.Atoi(strings.TrimSpace(port))
	if err != nil {
		return "service"
	}
	switch p {
	case 3306, 5432, 1433, 27017, 6379:
		return "data"
	}
	return "service"
}

func (c *connector) runSuricata(ch chan struct{}) {
	eve := expandHome(c.cfgStr("eve"))
	if eve == "" {
		c.logf("[suricata] 缺少 eve 路径")
		return
	}
	ours := map[string]bool{"127.0.0.1": true}
	for _, x := range strings.Split(c.cfgStr("mine"), ",") {
		if x = strings.TrimSpace(x); x != "" {
			ours[x] = true
		}
	}
	withFlow := c.cfgBool("with_flow", false)
	var offset int64
	warned := false
	for {
		if _, err := os.Stat(eve); err != nil {
			if !warned {
				c.logf("[suricata] 等文件出现：%s", eve)
				warned = true
			}
		} else {
			warned = false
			offset = tailLines(eve, offset, func(line string) {
				var rec map[string]any
				if json.Unmarshal([]byte(line), &rec) != nil {
					return
				}
				et := asStr(rec["event_type"])
				if et != "alert" && !(withFlow && (et == "flow" || et == "http")) {
					return
				}
				alert := asMap(rec["alert"])
				sig := orDefault(asStr(alert["signature"]), et)
				sev, _ := asInt(alert["severity"])
				if sev == 0 {
					sev = 3
				}
				src, dst := asStr(rec["src_ip"]), asStr(rec["dest_ip"])
				dport := asStr(rec["dest_port"])
				inbound := ours[dst]
				ip := dst
				layer := guessLayer(dport)
				if inbound {
					ip = src
					layer = "boundary"
				}
				phase, summary := "validation", "检测命中："+sig+"（"+src+" → "+dst+":"+dport+"）"
				if inbound {
					phase = "recon"
					summary = "我方边界被探测：" + src + " → " + dst + ":" + dport + " · " + sig
				}
				evID, _ := asInt(alert["signature_id"])
				action := "ids_" + itoa(evID)
				if evID == 0 {
					action = "ids_flow"
				}
				resp := alert
				if len(resp) == 0 {
					resp = rec
				}
				lowAll := strings.ToLower(string(marshalNoEscape(rec)))
				hint := false
				for _, k := range suricataAttackHints {
					if strings.Contains(lowAll, k) {
						hint = true
						break
					}
				}
				gain := []any{}
				if et == "alert" {
					gain = append(gain, "T1190")
				}
				c.m.st.append(map[string]any{
					"source": "ids", "action": action, "kind": "detect", "phase": phase,
					"confidence": "confirmed",
					"actor":      map[string]any{"id": "ids-adapter", "label": "ids adapter", "layer": "boundary"},
					"target": map[string]any{"id": src + "->" + dst, "label": src + " → " + dst + ":" + dport,
						"ip": ip, "layer": layer, "service": ""},
					"summary": truncateRunes(summary, 200),
					"evidence": map[string]any{
						"request":  src + ":" + asStr(rec["src_port"]) + " → " + dst + ":" + dport,
						"response": cutRunes(string(marshalNoEscape(resp)), 600),
						"note":     "severity=" + itoa(sev) + " proto=" + asStr(rec["proto"]),
					},
					"meta": map[string]any{"sig": sig, "sev": sev, "inbound": inbound, "tool_hint": hint},
					"gain": gain,
				})
			})
		}
		if !sleepCancel(ch, 2*time.Second) {
			return
		}
	}
}

// ---------- ctfd ----------

func httpGetJSON(urlStr, token string) (any, error) {
	req, err := http.NewRequest("GET", urlStr, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Token "+token)
	}
	cl := &http.Client{Timeout: 10 * time.Second}
	resp, err := cl.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, err
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *connector) runCtfd(ch chan struct{}) {
	base := strings.TrimRight(c.cfgStr("url"), "/")
	token, team := c.cfgStr("token"), c.cfgStr("team")
	interval := c.cfgFloat("interval", 10)
	lastSig := "\x00"
	for {
		data, err := httpGetJSON(base+"/api/v1/scoreboard", token)
		if err != nil {
			c.logf("[ctfd] 抓取失败：%v", err)
		} else {
			var rows []any
			switch t := data.(type) {
			case map[string]any:
				rows = asSliceAny(t["data"])
			case []any:
				rows = t
			}
			type row struct {
				pos   int
				name  string
				score any
			}
			norm := make([]row, 0, len(rows))
			for i, rv := range rows {
				rm := asMap(rv)
				pos := i + 1
				if p, ok := asInt(rm["pos"]); ok && p > 0 {
					pos = int(p)
				} else if p, ok := asInt(rm["position"]); ok && p > 0 {
					pos = int(p)
				}
				name := firstNonEmpty(asStr(rm["name"]), asStr(rm["team"]), "?")
				sc := rm["score"]
				if sc == nil {
					sc = float64(0)
				}
				norm = append(norm, row{pos, name, sc})
			}
			if len(norm) > 0 {
				sort.SliceStable(norm, func(i, j int) bool { return norm[i].pos < norm[j].pos })
				me := -1
				if team != "" {
					for i, r := range norm {
						if r.name == team {
							me = i
							break
						}
					}
				}
				top := norm
				if len(top) > 5 {
					top = top[:5]
				}
				sigB := &strings.Builder{}
				lines := []string{}
				for _, r := range top {
					fmt.Fprintf(sigB, "%d|%s|%v;", r.pos, r.name, r.score)
					nm := r.name
					if utf8.RuneCountInString(nm) > 26 {
						nm = string([]rune(nm)[:26])
					}
					lines = append(lines, fmt.Sprintf("#%2d %-28s %v", r.pos, nm, r.score))
				}
				if me >= 0 {
					fmt.Fprintf(sigB, "me=%v", norm[me].score)
				}
				sig := sigB.String()
				if sig != lastSig {
					lastSig = sig
					summary := "榜首 " + top[0].name + " " + asStr(top[0].score) + " 分（未指定 team，仅对照）"
					pos, score := top[0].pos, top[0].score
					mine := false
					if me >= 0 {
						summary = fmt.Sprintf("我方第 %d/%d 名，%v 分", norm[me].pos, len(norm), norm[me].score)
						pos, score, mine = norm[me].pos, norm[me].score, true
					}
					c.m.st.append(map[string]any{
						"source": "platform", "action": "scoreboard", "kind": "note", "phase": "report",
						"confidence": "confirmed",
						"actor":      map[string]any{"id": "platform-adapter", "label": "platform adapter", "layer": "boundary"},
						"target":     map[string]any{"id": "scoreboard", "label": "比分板 / 平台", "ip": "", "layer": "boundary", "service": "platform"},
						"summary":    truncateRunes(summary, 200),
						"evidence":   map[string]any{"request": "GET " + base + "/api/v1/scoreboard", "response": strings.Join(lines, "\n")},
						"meta":       map[string]any{"pos": pos, "score": score, "teams": len(norm), "mine": mine},
					})
				}
			}
		}
		if !sleepCancel(ch, time.Duration(interval*float64(time.Second))) {
			return
		}
	}
}

// ---------- generic ----------

func (c *connector) runGeneric(ch chan struct{}) {
	urlStr := c.cfgStr("url")
	source := orDefault(c.cfgStr("source"), "platform")
	interval := c.cfgFloat("interval", 8)
	seen := map[string]bool{}
	for {
		data, err := httpGetJSON(urlStr, "")
		if err != nil {
			c.logf("[generic] 抓取失败：%v", err)
		} else {
			var items []any
			switch t := data.(type) {
			case map[string]any:
				items = asSliceAny(t["events"])
			case []any:
				items = t
			}
			for _, iv := range items {
				raw, ok := iv.(map[string]any)
				if !ok {
					continue
				}
				ev := cloneMap(raw)
				if asStr(ev["source"]) == "" {
					ev["source"] = source
				}
				if asStr(ev["kind"]) == "" {
					ev["kind"] = "note"
				}
				if asStr(ev["phase"]) == "" {
					ev["phase"] = "recon"
				}
				if asStr(ev["confidence"]) == "" {
					ev["confidence"] = "confirmed"
				}
				if asStr(ev["action"]) == "" {
					ev["action"] = "generic_event"
				}
				ev["target"] = normalizeTarget(ev["target"])
				if _, ok := ev["actor"]; !ok {
					ev["actor"] = map[string]any{"id": source + "-adapter", "label": source + " adapter", "layer": "boundary"}
				}
				if _, ok := ev["evidence"]; !ok {
					ev["evidence"] = map[string]any{}
				}
				if _, ok := ev["meta"]; !ok {
					ev["meta"] = map[string]any{}
				}
				h := sha1.Sum(marshalNoEscape(ev))
				sig := hex.EncodeToString(h[:])[:12]
				if seen[sig] {
					continue
				}
				seen[sig] = true
				c.m.st.append(ev)
			}
		}
		if !sleepCancel(ch, time.Duration(interval*float64(time.Second))) {
			return
		}
	}
}

// ---------- agent_watch（Hermes state.db，只读 SQLite） ----------

func findHermesDB() string {
	cands := []string{}
	if v := os.Getenv("HERMES_STATE_DB"); v != "" {
		cands = append(cands, v)
	}
	if la := os.Getenv("LOCALAPPDATA"); la != "" {
		cands = append(cands, filepath.Join(la, "hermes", "state.db"))
	}
	if home, err := os.UserHomeDir(); err == nil {
		cands = append(cands, filepath.Join(home, ".hermes", "state.db"))
		cands = append(cands, filepath.Join(home, "AppData", "Local", "hermes", "state.db"))
	}
	for _, p := range cands {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

func (c *connector) runAgentWatch(ch chan struct{}) {
	dbPath := expandHome(c.cfgStr("db"))
	if dbPath == "" {
		dbPath = findHermesDB()
	}
	if dbPath == "" {
		c.logf("[agent_watch] 找不到 Hermes state.db（可在配置里填 db 路径）")
		return
	}
	backfill := c.cfgInt("backfill", 10)
	follow := c.cfgBool("follow", true)
	dsn := "file:" + dbPath + "?mode=ro&_pragma=busy_timeout(4000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		c.logf("[agent_watch] 打开失败：%v", err)
		return
	}
	defer db.Close()
	c.logf("[agent_watch] %s（follow=%v backfill=%d）", dbPath, follow, backfill)

	resolveSession := func() string {
		var sid string
		if err := db.QueryRow("SELECT session_id FROM messages ORDER BY timestamp DESC LIMIT 1").Scan(&sid); err != nil {
			return ""
		}
		return sid
	}
	maxID := func() int64 {
		var m int64
		if err := db.QueryRow("SELECT COALESCE(MAX(id),0) FROM messages").Scan(&m); err != nil {
			return 0
		}
		return m
	}
	session := resolveSession()
	if session == "" {
		c.logf("[agent_watch] 会话库为空或不可读")
		return
	}
	// 用最近一条 assistant 文本作为当前意图
	var lastText sql.NullString
	if err := db.QueryRow("SELECT content FROM messages WHERE session_id=? AND role='assistant' AND content IS NOT NULL AND TRIM(content)<>'' ORDER BY id DESC LIMIT 1", session).Scan(&lastText); err == nil && lastText.Valid {
		c.setIntent(lastText.String)
	}
	if backfill > 0 {
		rows, err := db.Query("SELECT id, tool_calls FROM messages WHERE session_id=? AND tool_calls IS NOT NULL ORDER BY id DESC LIMIT ?", session, backfill)
		if err == nil {
			type rec struct {
				id int64
				tc string
			}
			var list []rec
			for rows.Next() {
				var r rec
				var tc sql.NullString
				if rows.Scan(&r.id, &tc) == nil {
					r.tc = tc.String
					list = append(list, r)
				}
			}
			rows.Close()
			for i := len(list) - 1; i >= 0; i-- {
				c.callMeta = map[string]map[string]any{}
				for _, call := range parseToolCalls(list[i].tc) {
					c.awEmitCall(list[i].id, call, "（历史回填）", true, session)
				}
			}
		}
	}
	lastID := maxID()
	for {
		if follow {
			if s := resolveSession(); s != "" && s != session {
				session, lastID = s, maxID()
				c.logf("[agent_watch] 切换会话 %s", session)
			}
		}
		rows, err := db.Query("SELECT id, role, content, tool_calls, tool_name, tool_call_id FROM messages WHERE id > ? AND session_id = ? ORDER BY id", lastID, session)
		if err != nil {
			c.logf("[agent_watch] 查询失败：%v", err)
		} else {
			for rows.Next() {
				var id int64
				var role, content, toolCalls, toolName, toolCallID sql.NullString
				if rows.Scan(&id, &role, &content, &toolCalls, &toolName, &toolCallID) != nil {
					continue
				}
				if id > lastID {
					lastID = id
				}
				if toolCalls.Valid && strings.TrimSpace(toolCalls.String) != "" && toolCalls.String != "[]" {
					if strings.TrimSpace(content.String) != "" {
						c.setIntent(content.String)
					}
					for _, call := range parseToolCalls(toolCalls.String) {
						c.awEmitCall(id, call, c.getIntent(), false, session)
					}
				} else if role.String == "tool" {
					name := toolName.String
					if name == "" {
						name = "tool"
					}
					c.awEmitResult(id, name, toolCallID.String, content.String, session)
				} else if role.String == "assistant" && strings.TrimSpace(content.String) != "" {
					c.setIntent(content.String)
				}
			}
			rows.Close()
		}
		if !sleepCancel(ch, time.Second) {
			return
		}
	}
}

func parseToolCalls(s string) []map[string]any {
	var arr []any
	if json.Unmarshal([]byte(s), &arr) != nil {
		return nil
	}
	out := []map[string]any{}
	for _, v := range arr {
		if m, ok := v.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func (c *connector) awEmitCall(msgID int64, call map[string]any, intent string, backfill bool, session string) string {
	fn := asMap(call["function"])
	name := orDefault(asStr(fn["name"]), "unknown")
	var args map[string]any
	if s, ok := fn["arguments"].(string); ok {
		if json.Unmarshal([]byte(s), &args) != nil || args == nil {
			args = map[string]any{"raw": s}
		}
	} else if m, ok := fn["arguments"].(map[string]any); ok {
		args = m
	} else {
		args = map[string]any{}
	}
	cmd := firstNonEmpty(asStr(args["command"]), asStr(args["code"]), asStr(args["query"]),
		asStr(args["url"]), asStr(args["prompt"]))
	if cmd == "" {
		cmd = string(marshalNoEscape(args))
	}
	kind, phase, category := classifyTool(name, cmd)
	target := pickTarget(cmd)
	if category == "security" {
		target["service"] = name
	}
	nowS := float64(time.Now().UnixNano()) / 1e9
	c.mu.Lock()
	age := nowS - c.intentTs
	if c.intentTs == 0 {
		age = 9e9
	}
	summary, src := "", ""
	curIntent := c.intent
	c.mu.Unlock()
	if curIntent != "" && age <= 180 {
		summary, src = curIntent, "prose"
	} else {
		line := cmd
		if i := strings.IndexByte(cmd, '\n'); i >= 0 {
			line = cmd[:i]
		}
		if utf8.RuneCountInString(line) > 64 {
			line = string([]rune(line)[:64])
		}
		summary, src = "执行 "+name+"："+strings.TrimSpace(line), "command"
	}
	cid := firstNonEmpty(asStr(call["call_id"]), asStr(call["id"]))
	status := "running"
	if backfill {
		status = "done"
	}
	var ageVal any
	if age < 9e8 {
		ageVal = int(age)
	}
	c.m.st.append(map[string]any{
		"source": "agent", "phase": phase, "kind": kind, "confidence": "confirmed",
		"actor":  map[string]any{"id": "agent-kali", "label": "Hermes Agent", "layer": "attacker"},
		"target": target, "action": name, "summary": truncateRunes(summary, 90),
		"evidence": map[string]any{"request": truncateRunes(cmd, 900), "response": "",
			"note": "tool_call · " + cid},
		"meta": map[string]any{"tool": name, "category": category, "session": session,
			"msg_id": msgID, "call_id": cid, "status": status,
			"intent_source": src, "intent_age_s": ageVal},
	})
	if cid != "" {
		c.mu.Lock()
		c.callMeta[cid] = map[string]any{"target": target, "kind": kind, "phase": phase,
			"category": category, "tool": name, "summary": summary}
		c.mu.Unlock()
	}
	return cid
}

func (c *connector) awEmitResult(msgID int64, toolName, callID, content, session string) {
	out := content
	var parsed map[string]any
	if json.Unmarshal([]byte(content), &parsed) == nil && parsed != nil {
		if v := parsed["output"]; v != nil && asStr(v) != "" {
			out = asStr(v)
		} else if v := parsed["result"]; v != nil && asStr(v) != "" {
			out = asStr(v)
		} else {
			out = string(marshalNoEscape(parsed))
		}
	}
	c.mu.Lock()
	m := c.callMeta[callID]
	intent := c.intent
	c.mu.Unlock()
	mm := asMap(m)
	target := mm["target"]
	if target == nil {
		target = pickTarget(cutRunes(out, 400))
	}
	sum := firstNonEmpty(asStr(mm["summary"]), intent, "返回 "+itoa(int64(utf8.RuneCountInString(out)))+" 字符")
	c.m.st.append(map[string]any{
		"source": "agent", "phase": orDefault(asStr(mm["phase"]), "analysis"),
		"kind": orDefault(asStr(mm["kind"]), "note"), "confidence": "confirmed",
		"actor":  map[string]any{"id": "agent-kali", "label": "Hermes Agent", "layer": "attacker"},
		"target": target, "action": toolName, "summary": truncateRunes(sum, 90),
		"evidence": map[string]any{"request": "", "response": truncateRunes(out, 800),
			"note": "tool_result · " + callID},
		"meta": map[string]any{"tool": toolName, "category": orDefault(asStr(mm["category"]), "ops"),
			"msg_id": msgID, "call_id": callID, "status": "done", "chars": utf8.RuneCountInString(out)},
	})
}
