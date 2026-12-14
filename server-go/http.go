package main

import (
	"crypto/hmac"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type app struct {
	st         *store
	conn       *connManager
	demoMu     sync.Mutex
	demo       *demo
	ws         *weaponStore
	root       string
	port       int
	token      string
	maxBody    int64
	allowHosts map[string]bool
	maxStreams int
	maxWaiters int
	verbose    bool
	mu         sync.Mutex
	streams    int
	waiters    int
}

// ---------- 响应 ----------

func writeJSON(w http.ResponseWriter, code int, obj any) {
	body := marshalNoEscape(obj)
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_, _ = w.Write(body)
}

func writeText(w http.ResponseWriter, code int, ctype, text string) {
	h := w.Header()
	h.Set("Content-Type", ctype)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_, _ = w.Write([]byte(text))
}

// ---------- 安全闸（与 server.py 的 guard_headers / guard_write 等价） ----------

func hostOnly(hostport string) string {
	hostport = strings.TrimSpace(hostport)
	if hostport == "" {
		return ""
	}
	if strings.HasPrefix(hostport, "[") {
		if i := strings.Index(hostport, "]"); i > 0 {
			return strings.ToLower(hostport[1:i])
		}
	}
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return strings.ToLower(strings.Trim(h, "[]"))
	}
	if i := strings.LastIndex(hostport, ":"); i > 0 && strings.Count(hostport, ":") == 1 {
		return strings.ToLower(hostport[:i])
	}
	return strings.ToLower(strings.Trim(hostport, "[]"))
}

func (a *app) guardHeaders(r *http.Request) (int, string) {
	host := hostOnly(r.Host)
	if host != "" && !a.allowHosts[host] {
		return http.StatusForbidden, "host not allowed: " + host
	}
	return 0, ""
}

func (a *app) guardWrite(r *http.Request) (int, string) {
	if code, msg := a.guardHeaders(r); code != 0 {
		return code, msg
	}
	ct := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))
	if ct != "application/json" {
		return http.StatusUnsupportedMediaType, "Content-Type must be application/json"
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		if u, err := url.Parse(origin); err != nil || !a.allowHosts[strings.ToLower(u.Hostname())] {
			return http.StatusForbidden, "cross-origin blocked: " + origin
		}
	}
	sfs := strings.ToLower(r.Header.Get("Sec-Fetch-Site"))
	if sfs != "" && sfs != "same-origin" && sfs != "none" {
		return http.StatusForbidden, "cross-site blocked: " + sfs
	}
	if a.token != "" {
		tok := r.Header.Get("X-Sentinel-Token")
		if !hmac.Equal([]byte(tok), []byte(a.token)) {
			return http.StatusUnauthorized, "bad token"
		}
	}
	return 0, ""
}

func isLoopbackRemote(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	if host == "::1" || host == "localhost" {
		return true
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.IsLoopback() {
		return true
	}
	return false
}

// ---------- 路由 ----------

func (a *app) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if rec := recover(); rec != nil {
			writeJSON(w, 500, map[string]any{"ok": false, "error": fmt.Sprint("internal error: ", rec)})
		}
	}()
	if a.verbose {
		fmt.Printf("[http] %s %s\n", r.Method, r.URL.Path)
	}
	switch r.Method {
	case http.MethodGet:
		a.handleGet(w, r)
	case http.MethodPost:
		a.handlePost(w, r)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
	}
}

func (a *app) handleGet(w http.ResponseWriter, r *http.Request) {
	if code, msg := a.guardHeaders(r); code != 0 {
		writeJSON(w, code, map[string]any{"ok": false, "error": msg})
		return
	}
	path := r.URL.Path
	q := r.URL.Query()
	switch {
	case path == "/" || path == "/index.html":
		body, err := os.ReadFile(filepath.Join(a.root, "dashboard.html"))
		if err != nil {
			writeText(w, 500, "text/plain; charset=utf-8", "dashboard.html missing")
			return
		}
		h := w.Header()
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Length", itoa(int64(len(body))))
		w.WriteHeader(200)
		_, _ = w.Write(body)
	case path == "/state":
		if u := q.Get("until"); u != "" {
			if n, err := parseFloat(u); err == nil && n > 0 {
				writeJSON(w, 200, a.st.snapshotUntil(int(n)))
				return
			}
		}
		writeJSON(w, 200, a.st.snapshot())
	case strings.HasPrefix(path, "/assets/"):
		a.serveAsset(w, r)
	case path == "/health":
		writeJSON(w, 200, map[string]any{"ok": true, "events": a.st.eventCount()})
	case path == "/export":
		writeText(w, 200, "text/markdown; charset=utf-8", renderReport(a.st.snapshot()))
	case path == "/score":
		snap := a.st.snapshot()
		writeJSON(w, 200, map[string]any{"ok": true, "score": snap["score"], "counters": snap["counters"]})
	case path == "/alerts":
		writeJSON(w, 200, map[string]any{"ok": true, "alerts": a.st.snapshot()["alerts"]})
	case path == "/connectors":
		writeJSON(w, 200, map[string]any{"ok": true, "connectors": a.conn.list()})
	case strings.HasPrefix(path, "/connectors/") && strings.HasSuffix(path, "/logs"):
		parts := strings.Split(strings.Trim(path, "/"), "/")
		cid := ""
		if len(parts) >= 2 {
			cid = parts[1]
		}
		c := a.conn.get(cid)
		if c == nil {
			writeJSON(w, 200, map[string]any{"ok": false, "logs": []any{}})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "logs": c.status()["logs"]})
	case path == "/scope":
		writeJSON(w, 200, map[string]any{"ok": true, "scope": a.st.snapshot()["scope"]})
	case path == "/weapons":
		enabledOnly := q.Get("enabled") == "1" || q.Get("enabled") == "true"
		writeJSON(w, 200, map[string]any{"ok": true, "weapons": a.ws.all(enabledOnly)})
	case path == "/gates/pending":
		pending := []any{}
		for _, v := range asSliceAny(a.st.snapshot()["gates"]) {
			g := asMap(v)
			if asStr(g["status"]) == "pending" {
				pending = append(pending, g)
			}
		}
		writeJSON(w, 200, map[string]any{"ok": true, "gates": pending})
	case path == "/gates/wait":
		a.handleGateWait(w, r)
	case path == "/stream":
		a.handleStream(w, r)
	default:
		writeText(w, 404, "text/plain; charset=utf-8", "not found")
	}
}

func (a *app) handleGateWait(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	a.mu.Lock()
	if a.waiters >= a.maxWaiters {
		a.mu.Unlock()
		writeJSON(w, 503, map[string]any{"ok": false, "error": "too many waiters"})
		return
	}
	a.waiters++
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.waiters--
		a.mu.Unlock()
	}()
	timeout := 60.0
	if s := q.Get("timeout"); s != "" {
		if v, err := parseFloat(s); err == nil {
			timeout = v
		}
	}
	if timeout < 1 {
		timeout = 1
	}
	if timeout > 300 {
		timeout = 300
	}
	gid := q.Get("gate_id")
	deadline := time.Now().Add(time.Duration(timeout * float64(time.Second)))
	for time.Now().Before(deadline) {
		for _, v := range asSliceAny(a.st.snapshot()["gates"]) {
			g := asMap(v)
			if asStr(g["status"]) != "pending" && (gid == "" || asStr(g["gate_id"]) == gid) {
				writeJSON(w, 200, map[string]any{"ok": true, "gate": g})
				return
			}
		}
		select {
		case <-r.Context().Done():
			return
		case <-time.After(500 * time.Millisecond):
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true, "gate": nil, "timeout": true})
}

func (a *app) handleStream(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	if a.streams >= a.maxStreams {
		a.mu.Unlock()
		writeJSON(w, 503, map[string]any{"ok": false, "error": "too many streams"})
		return
	}
	a.streams++
	a.mu.Unlock()
	ch := a.st.subscribe()
	defer func() {
		a.st.unsubscribe(ch)
		a.mu.Lock()
		a.streams--
		a.mu.Unlock()
	}()
	fl, ok := w.(http.Flusher)
	if !ok {
		writeJSON(w, 500, map[string]any{"ok": false, "error": "streaming unsupported"})
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/event-stream; charset=utf-8")
	h.Set("Cache-Control", "no-cache, no-transform")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(200)
	snap := a.st.snapshot()
	_, _ = fmt.Fprintf(w, "event: state\ndata: %s\n\n", marshalNoEscape(snap))
	fl.Flush()
	lastSeq := 0
	if evs := asSliceAny(snap["events"]); len(evs) > 0 {
		lastSeq = int(asIntOr(asMap(evs[len(evs)-1])["seq"], 0))
	}
	last := snap
	ping := time.NewTicker(15 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ch:
			cur := a.st.snapshot()
			d := diffState(last, cur, lastSeq)
			_, _ = fmt.Fprintf(w, "event: delta\ndata: %s\n\n", marshalNoEscape(d))
			fl.Flush()
			last = cur
			lastSeq = int(asIntOr(d["seq"], lastSeq))
		case <-ping.C:
			_, _ = fmt.Fprint(w, ": ping\n\n")
			fl.Flush()
		}
	}
}

// ---------- POST ----------

func (a *app) handlePost(w http.ResponseWriter, r *http.Request) {
	if code, msg := a.guardWrite(r); code != 0 {
		writeJSON(w, code, map[string]any{"ok": false, "error": msg})
		return
	}
	if r.ContentLength > a.maxBody {
		writeJSON(w, 413, map[string]any{"ok": false, "error": fmt.Sprintf("body too large (> %d bytes)", a.maxBody)})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, a.maxBody+1))
	if err != nil {
		writeJSON(w, 400, map[string]any{"ok": false, "error": "read body failed"})
		return
	}
	if int64(len(raw)) > a.maxBody {
		writeJSON(w, 413, map[string]any{"ok": false, "error": fmt.Sprintf("body too large (> %d bytes)", a.maxBody)})
		return
	}
	path := r.URL.Path
	var decoded any
	payload := map[string]any{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &decoded); err != nil {
			writeJSON(w, 400, map[string]any{"ok": false, "error": "invalid json: " + err.Error(),
				"hint": "确保请求体是 UTF-8 编码的合法 JSON"})
			return
		}
		if m, ok := decoded.(map[string]any); ok {
			payload = m
		}
	}

	switch {
	case path == "/kiosk/close":
		dir := filepath.Join(a.root, "data")
		_ = os.MkdirAll(dir, 0o755)
		f := filepath.Join(dir, fmt.Sprintf("kiosk-close-%d.flag", a.port))
		if err := os.WriteFile(f, nil, 0o644); err != nil {
			writeJSON(w, 500, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "closing": true})

	case path == "/shutdown":
		if !isLoopbackRemote(r.RemoteAddr) {
			writeJSON(w, 403, map[string]any{"ok": false, "error": "loopback only"})
			return
		}
		fmt.Printf("[sentinel] 收到 /shutdown（来自 %s），退出\n", r.RemoteAddr)
		writeJSON(w, 200, map[string]any{"ok": true, "shutdown": true})
		go func() {
			time.Sleep(250 * time.Millisecond)
			os.Exit(0)
		}()

	case path == "/hook" || path == "/hook/tool":
		a.handleHook(w, payload)

	case path == "/events" || path == "/api/events":
		a.handleEvents(w, decoded, payload)

	case path == "/scope":
		rawScope := strings.TrimSpace(asStr(payload["raw"]))
		if rawScope == "" {
			writeJSON(w, 400, map[string]any{"ok": false, "error": "raw required"})
			return
		}
		note := asStr(payload["note"])
		if note == "" {
			note = "面板录入"
		}
		ev := a.st.append(map[string]any{
			"source": "human", "phase": "recon", "action": "scope_set", "kind": "note",
			"confidence": "confirmed",
			"actor":       map[string]any{"id": "human-operator", "label": "人工授权", "layer": "attacker"},
			"target":      map[string]any{"id": "range-a", "label": "授权范围", "ip": "", "layer": "boundary", "service": "scope"},
			"summary":     rawScope,
			"evidence":    map[string]any{"request": rawScope, "note": note},
			"source_trust": "human",
		})
		writeJSON(w, 200, map[string]any{"ok": true, "event": ev["event_id"], "scope": a.st.snapshot()["scope"]})

	case path == "/gates/request":
		ask := strings.TrimSpace(asStr(payload["ask"]))
		if ask == "" {
			writeJSON(w, 400, map[string]any{"ok": false, "error": "ask required"})
			return
		}
		gid := asStr(payload["gate_id"])
		if gid == "" {
			gid = fmt.Sprintf("g-%d", (time.Now().UnixMilli())%1000000)
		}
		var tgt any
		if t, ok := payload["target"]; ok && t != nil && asStr(t) != "" {
			tgt = t
		} else {
			tgt = map[string]any{"id": "agent-host", "label": "本机 / Agent 宿主", "ip": "", "layer": "attacker", "service": "shell"}
		}
		risk := asStr(payload["risk"])
		if risk == "" {
			risk = "high"
		}
		note := asStr(payload["note"])
		if note == "" {
			note = "由面板/适配器发起"
		}
		ev := a.st.append(map[string]any{
			"source": "agent", "phase": "chain", "action": "gate_request", "kind": "gate",
			"confidence":  "suspected",
			"actor":       map[string]any{"id": "agent-kali", "label": "Hermes Agent", "layer": "attacker"},
			"target":      tgt,
			"summary":     "待批准：" + ask,
			"gate":        map[string]any{"gate_id": gid, "risk": risk, "ask": ask, "status": "pending"},
			"evidence": map[string]any{"note": note},
		})
		writeJSON(w, 200, map[string]any{"ok": true, "gate_id": gid, "event": ev["event_id"]})

	case strings.HasPrefix(path, "/gate/"):
		a.handleGateDecision(w, path, payload)

	case strings.HasPrefix(path, "/weapons/") && strings.HasSuffix(path, "/enabled"):
		parts := strings.Split(strings.Trim(path, "/"), "/")
		if len(parts) != 3 {
			writeJSON(w, 400, map[string]any{"ok": false, "error": "bad path"})
			return
		}
		id := parts[1]
		enabled, ok := asBool(payload["enabled"])
		if !ok {
			if a2, ok2 := asBool(payload["auto"]); ok2 {
				enabled, ok = a2, true
			}
		}
		if !ok {
			writeJSON(w, 400, map[string]any{"ok": false, "error": "enabled (bool) required"})
			return
		}
		it, found := a.ws.setEnabled(id, enabled)
		if !found {
			writeJSON(w, 404, map[string]any{"ok": false, "error": "unknown weapon"})
			return
		}
		action := "weapon_disable"
		word := "停用"
		if enabled {
			action, word = "weapon_enable", "启用"
		}
		ev := a.st.append(map[string]any{
			"source": "human", "phase": "recon", "action": action, "kind": "config",
			"confidence": "confirmed",
			"actor":      map[string]any{"id": "human-operator", "label": "人工操作", "layer": "attacker"},
			"target":     map[string]any{"id": "weapons", "label": "武器库", "ip": "", "layer": "boundary", "service": "weapons"},
			"summary":    "武器库：" + id + " " + word,
			"evidence":   map[string]any{"note": "auto=" + boolWord(enabled)},
			"weapon":     map[string]any{"id": id, "auto": enabled},
			"source_trust": "human",
		})
		writeJSON(w, 200, map[string]any{"ok": true, "weapon": it, "event": ev["event_id"]})

	case path == "/reload":
		a.ws.reload()
		if a.st.geo != nil {
			a.st.geo.reloadFixture(true)
		}
		a.conn.load()
		a.conn.applyEnabled()
		writeJSON(w, 200, map[string]any{"ok": true, "reloaded": true})

	case path == "/pause" || path == "/resume":
		pause := path == "/pause"
		a.st.setPaused(pause)
		action := "resume"
		if pause {
			action = "pause"
		}
		ev := a.st.append(map[string]any{
			"source": "human", "phase": "recon", "action": action, "kind": "config",
			"confidence": "confirmed",
			"actor":      map[string]any{"id": "human-operator", "label": "人工操作", "layer": "attacker"},
			"target":     map[string]any{"id": "range-a", "label": "运行开关", "ip": "", "layer": "boundary", "service": "scope"},
			"summary":    map[bool]string{true: "已暂停：拒绝一切带 weapon 的事件", false: "已恢复运行"}[pause],
			"evidence":   map[string]any{"note": "kill switch"},
			"source_trust": "human",
		})
		writeJSON(w, 200, map[string]any{"ok": true, "paused": pause, "event": ev["event_id"]})

	case path == "/demo/restart":
		speed := 1.0
		if f, ok := asFloat(payload["speed"]); ok && f > 0 {
			speed = f
		}
		a.restartDemo(speed)
		writeJSON(w, 200, map[string]any{"ok": true, "restarted": true})

	case strings.HasPrefix(path, "/connectors/"):
		a.handleConnector(w, path, payload)

	default:
		writeJSON(w, 404, map[string]any{"ok": false, "error": "not found"})
	}
}

func boolWord(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func (a *app) handleHook(w http.ResponseWriter, payload map[string]any) {
	tool := firstNonEmpty(asStr(payload["tool"]), asStr(payload["name"]), "tool")
	args := payload["args"]
	if args == nil {
		args = payload["input"]
	}
	if args == nil {
		args = map[string]any{}
	}
	cmd := ""
	if am, ok := args.(map[string]any); ok {
		cmd = firstNonEmpty(asStr(am["command"]), asStr(am["code"]), asStr(am["file_path"]), asStr(am["prompt"]))
		if cmd == "" {
			cmd = string(marshalNoEscape(am))
		}
	} else {
		cmd = asStr(args)
	}
	result, hasResult := payload["result"]
	intent := firstNonEmpty(asStr(payload["intent"]), asStr(payload["summary"]))
	kind, phase, cat := classifyTool(tool, cmd)
	var tgt any
	if t, ok := payload["target"]; ok && t != nil && asStr(t) != "" {
		tgt = t
	} else {
		tgt = pickTarget(cmd)
	}
	if ts, ok := tgt.(string); ok {
		ip := ""
		if strings.Count(ts, ".") == 3 {
			ip = ts
		}
		tgt = map[string]any{"id": ts, "label": ts, "ip": ip, "layer": "service", "service": ""}
	}
	conf := asStr(payload["confidence"])
	if conf == "" {
		conf = "confirmed"
	}
	summary := intent
	if summary == "" {
		summary = "调用 " + tool
	}
	resp := ""
	if hasResult {
		if s, ok := result.(string); ok {
			resp = s
		} else if result != nil {
			resp = string(marshalNoEscape(result))
		}
	}
	status := "running"
	if hasResult {
		status = "done"
	}
	ev := a.st.append(map[string]any{
		"source": "agent", "action": tool, "kind": kind, "phase": phase,
		"confidence": conf,
		"actor":      map[string]any{"id": "agent-remote", "label": "外部 Agent", "layer": "attacker"},
		"target":     tgt,
		"summary":    truncateRunes(summary, 90),
		"evidence": map[string]any{"request": truncateRunes(cmd, 900),
			"response": truncateRunes(resp, 800), "note": "hook"},
		"meta": map[string]any{"tool": tool, "category": cat, "status": status,
			"call_id": payload["id"], "hook": true},
		"source_trust": "tool_output",
	})
	writeJSON(w, 200, map[string]any{"ok": true, "event_id": ev["event_id"], "kind": kind,
		"target": asStr(asMap(ev["target"])["id"])})
}

func (a *app) handleEvents(w http.ResponseWriter, decoded any, payload map[string]any) {
	var items []any
	switch t := decoded.(type) {
	case []any:
		items = t
	case map[string]any:
		if arr, ok := t["events"].([]any); ok {
			items = arr
		} else {
			items = []any{t}
		}
	default:
		items = []any{payload}
	}
	if len(items) == 0 {
		writeJSON(w, 400, map[string]any{"ok": false, "error": "need action field"})
		return
	}
	first := asMap(items[0])
	if asStr(first["action"]) == "" {
		writeJSON(w, 400, map[string]any{"ok": false, "error": "need action field"})
		return
	}
	if a.st.isPaused() {
		for _, it := range items {
			if m := asMap(it); m["weapon"] != nil {
				writeJSON(w, 423, map[string]any{"ok": false, "error": "paused: weapon events rejected"})
				return
			}
		}
	}
	ids := []any{}
	for _, it := range items {
		m, ok := it.(map[string]any)
		if !ok {
			writeJSON(w, 400, map[string]any{"ok": false, "error": "event must be object"})
			return
		}
		ev := a.st.append(m)
		ids = append(ids, ev["event_id"])
	}
	writeJSON(w, 200, map[string]any{"ok": true, "event_ids": ids, "count": len(ids)})
}

func (a *app) handleGateDecision(w http.ResponseWriter, path string, payload map[string]any) {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) != 3 || (parts[2] != "approve" && parts[2] != "deny") {
		writeJSON(w, 400, map[string]any{"ok": false, "error": "bad path"})
		return
	}
	gid := parts[1]
	decision := "approved"
	if parts[2] == "deny" {
		decision = "denied"
	}
	var gate map[string]any
	for _, v := range asSliceAny(a.st.snapshot()["gates"]) {
		g := asMap(v)
		if asStr(g["gate_id"]) == gid {
			gate = g
			break
		}
	}
	if gate == nil {
		writeJSON(w, 404, map[string]any{"ok": false, "error": "gate not found"})
		return
	}
	if asStr(gate["status"]) != "pending" {
		writeJSON(w, 409, map[string]any{"ok": false, "error": "already " + asStr(gate["status"])})
		return
	}
	summary := asStr(payload["note"])
	if summary == "" {
		if decision == "approved" {
			summary = "人工批准：仅放行该单一动作"
		} else {
			summary = "人工拒绝：该分支终止"
		}
	}
	tgtID := asStr(gate["target"])
	ev := a.st.append(map[string]any{
		"source": "human", "phase": "chain", "action": "gate_" + decision,
		"kind": "gate", "confidence": "confirmed",
		"actor":      map[string]any{"id": "human-operator", "label": "人工审批", "layer": "attacker"},
		"target":     map[string]any{"id": tgtID, "label": tgtID, "ip": "", "layer": "service"},
		"summary":    summary,
		"gate":       map[string]any{"gate_id": gid, "risk": asStr(gate["risk"]), "ask": asStr(gate["ask"]), "status": decision},
		"evidence":   map[string]any{"note": "via dashboard"},
		"source_trust": "human",
	})
	writeJSON(w, 200, map[string]any{"ok": true, "event": ev["event_id"], "decision": decision})
}

func asIntOr(v any, def int) int {
	if i, ok := asInt(v); ok {
		return int(i)
	}
	return def
}

var assetTypes = map[string]string{
	".js": "application/javascript; charset=utf-8", ".json": "application/json; charset=utf-8",
	".png": "image/png", ".ico": "image/x-icon", ".svg": "image/svg+xml", ".css": "text/css; charset=utf-8",
}

func (a *app) serveAsset(w http.ResponseWriter, r *http.Request) {
	rel := strings.TrimPrefix(r.URL.Path, "/assets/")
	if rel == "" || strings.Contains(rel, "..") || strings.Contains(rel, "\\") {
		writeText(w, 404, "text/plain; charset=utf-8", "not found")
		return
	}
	ct, ok := assetTypes[strings.ToLower(filepath.Ext(rel))]
	if !ok {
		writeText(w, 404, "text/plain; charset=utf-8", "not found")
		return
	}
	base := filepath.Join(a.root, "assets")
	full := filepath.Join(base, filepath.FromSlash(rel))
	if !strings.HasPrefix(full, base+string(filepath.Separator)) {
		writeText(w, 404, "text/plain; charset=utf-8", "not found")
		return
	}
	body, err := os.ReadFile(full)
	if err != nil {
		writeText(w, 404, "text/plain; charset=utf-8", "not found")
		return
	}
	h := w.Header()
	h.Set("Content-Type", ct)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(200)
	_, _ = w.Write(body)
}


// ---------- demo / connectors 控制 ----------

func (a *app) startDemo(speed float64) {
	d := newDemo(a.st, speed)
	a.demoMu.Lock()
	a.demo = d
	a.demoMu.Unlock()
	d.start()
}

func (a *app) restartDemo(speed float64) {
	a.demoMu.Lock()
	old := a.demo
	a.demoMu.Unlock()
	if old != nil {
		old.halt()
		time.Sleep(120 * time.Millisecond)
	}
	a.st.reset()
	a.startDemo(speed)
}

func (a *app) handleConnector(w http.ResponseWriter, path string, payload map[string]any) {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) < 2 {
		writeJSON(w, 400, map[string]any{"ok": false, "error": "bad path"})
		return
	}
	cid := parts[1]
	action := "configure"
	if len(parts) >= 3 {
		action = parts[2]
	}
	c := a.conn.get(cid)
	if c == nil {
		writeJSON(w, 404, map[string]any{"ok": false, "error": "unknown connector"})
		return
	}
	if action == "stop" {
		no := false
		res := a.conn.configure(cid, nil, &no)
		writeJSON(w, 200, res)
		return
	}
	if action != "configure" {
		writeJSON(w, 400, map[string]any{"ok": false, "error": "bad action"})
		return
	}
	cfg := asMap(payload["config"])
	var enabled *bool
	if b, ok := asBool(payload["enabled"]); ok {
		enabled = &b
	}
	writeJSON(w, 200, a.conn.configure(cid, cfg, enabled))
}
