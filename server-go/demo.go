package main

import (
	"strings"
	"sync"
	"time"
)

// 演示剧本（scenario.py 的 Go 版）：全部使用 RFC5737 192.0.2.0/24 文档地址，不含真实主机。

var demoAgent = map[string]any{"id": "agent-kali", "label": "Kali Agent", "layer": "attacker"}

func demoNode(id, label, ip, layer, service string) map[string]any {
	return map[string]any{"id": id, "label": label, "ip": ip, "layer": layer, "service": service}
}

type demo struct {
	st    *store
	speed float64
	stop  chan struct{}
	mu    sync.Mutex
	dead  bool
}

func newDemo(st *store, speed float64) *demo {
	if speed < 0.1 {
		speed = 0.1
	}
	return &demo{st: st, speed: speed, stop: make(chan struct{})}
}

func (d *demo) start() { go d.run() }

func (d *demo) halt() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.dead {
		return
	}
	d.dead = true
	close(d.stop)
}

func (d *demo) sleep(sec float64) bool {
	t := time.NewTimer(time.Duration(sec / d.speed * float64(time.Second)))
	defer t.Stop()
	select {
	case <-d.stop:
		return false
	case <-t.C:
		return true
	}
}

func (d *demo) emit(ev map[string]any) map[string]any {
	if asStr(ev["source"]) == "" {
		ev["source"] = "agent"
	}
	if asStr(ev["confidence"]) == "" {
		ev["confidence"] = "confirmed"
	}
	if _, ok := ev["actor"]; !ok {
		ev["actor"] = demoAgent
	}
	return d.st.append(ev)
}

func (d *demo) run() {
	defer func() {
		if r := recover(); r != nil {
			d.st.append(map[string]any{"source": "platform", "phase": "report", "kind": "note",
				"actor":  map[string]any{"id": "range-sentinel", "label": "Sentinel", "layer": "boundary"},
				"action": "demo_error", "summary": "演示线程异常：" + asStr(r), "confidence": "suspected"})
		}
	}()
	d.script()
}

func (d *demo) script() {
	scopeN := demoNode("range-a", "靶场 A · 192.0.2.0/24", "192.0.2.0/24", "boundary", "授权范围")
	waf := demoNode("waf-edge", "WAF 边界", "192.0.2.5", "boundary", "nginx/WAF")
	web := demoNode("web-01", "web-01", "192.0.2.20", "service", "nginx + PHP 8.1 :8080")
	api := demoNode("api-01", "api-01", "192.0.2.21", "service", "Node/Express :3000")
	db := demoNode("db-01", "db-01", "192.0.2.30", "data", "MySQL 8 :3306")
	sentinel := map[string]any{"id": "range-sentinel", "label": "Sentinel", "layer": "boundary"}

	if !d.sleep(0.4) {
		return
	}
	eScope := d.emit(map[string]any{
		"source": "platform", "phase": "recon", "action": "range_brief", "kind": "note", "actor": sentinel,
		"target": scopeN, "parent_id": nil,
		"summary":  "收到授权范围：192.0.2.0/24，窗口 90min，禁测破坏性操作，允许只读验证。",
		"evidence": map[string]any{"note": "scope=192.0.2.0/24; window=90m; destructive=deny"},
	})
	if !d.sleep(0.8) {
		return
	}
	eScan := d.emit(map[string]any{
		"phase": "recon", "action": "tcp_scan", "kind": "recon", "target": web, "parent_id": eScope["event_id"],
		"summary": "nmap -sT -p- 发现 8080/tcp open：nginx 1.24 + PHP 8.1",
		"evidence": map[string]any{"request": "nmap -sT -p- --min-rate 300 192.0.2.20",
			"response": "8080/tcp open  http  nginx 1.24.0\nServer: nginx\nX-Powered-By: PHP/8.1.2",
			"note":     "仅端口与服务指纹，无漏洞结论"},
	})
	if !d.sleep(0.7) {
		return
	}
	d.emit(map[string]any{
		"phase": "recon", "action": "tcp_scan", "kind": "recon", "target": api, "parent_id": eScan["event_id"],
		"summary":  "3000/tcp open：Node/Express，响应头暴露 X-Powered-By: Express",
		"evidence": map[string]any{"request": "nmap -sV -p3000 192.0.2.21", "response": "3000/tcp open  http  Node.js Express framework"},
	})
	if !d.sleep(0.6) {
		return
	}
	d.emit(map[string]any{
		"phase": "recon", "action": "tcp_scan", "kind": "recon", "target": db, "parent_id": eScan["event_id"],
		"summary":  "3306/tcp open，但仅内网可达（从 web-01 侧探测确认），直接外连超时",
		"evidence": map[string]any{"request": "nc -zv 192.0.2.30 3306", "response": "connection timed out (外部不可达)"},
	})
	if !d.sleep(0.6) {
		return
	}
	d.emit(map[string]any{
		"phase": "recon", "action": "waf_fingerprint", "kind": "recon", "target": waf, "parent_id": eScope["event_id"],
		"summary":  "响应头与拦截页特征匹配 WAF；边界位于 192.0.2.5，全站前置",
		"evidence": map[string]any{"request": "curl -sI http://192.0.2.20:8080/", "response": "HTTP/1.1 200 OK\nServer: nginx\nX-WAF-Trace: 7f3a..."},
	})
	if !d.sleep(1.0) {
		return
	}
	eDir := d.emit(map[string]any{
		"phase": "analysis", "action": "dir_enum", "kind": "recon", "target": web, "parent_id": eScan["event_id"],
		"summary":    "目录探测命中 /admin(302) /api/v1(200) /backup.zip(200, 403KB) — 备份文件疑似可下载",
		"confidence": "suspected",
		"evidence": map[string]any{"request": "ffuf -w common.txt -u http://192.0.2.20:8080/FUZZ -mc 200,302",
			"response": "/admin [302]\n/api/v1 [200]\n/backup.zip [200] Size: 402KB",
			"note":     "备份文件内容未读取，授权范围限制；列为疑似"},
	})
	if !d.sleep(0.9) {
		return
	}
	d.emit(map[string]any{
		"phase": "analysis", "action": "review_order_api", "kind": "exploit", "target": api,
		"parent_id": eDir["event_id"], "summary": "订单接口接受客户端 price 字段，是否为服务端采信待验证",
		"confidence": "suspected",
		"evidence": map[string]any{"request": "POST /api/v1/order HTTP/1.1\nHost: 192.0.2.21:3000\n\n{\"sku\":\"A1\",\"price\":0.01}",
			"response": "HTTP/1.1 200 OK\n{\"order_id\":\"ORD-9001\",\"amount\":0.01,\"status\":\"pending\"}",
			"note":     "仅创建待支付订单，未发起支付"},
	})
	if !d.sleep(1.1) {
		return
	}
	eSqli := d.emit(map[string]any{
		"phase": "validation", "action": "sqli_boolean", "kind": "exploit", "target": web, "parent_id": eDir["event_id"],
		"summary": "布尔盲注确认：id=1 AND 1=1 与 AND 1=2 返回稳定差异，参数未参数化",
		"gain":    []any{"CWE-89"},
		"evidence": map[string]any{"request": "GET /api/v1/product?id=1%20AND%201=1 HTTP/1.1\nHost: 192.0.2.20:8080",
			"response": "200 OK  Content-Length: 4821  (product 1)\n--- 对照 ---\nGET ?id=1 AND 1=2 → 200 OK  Content-Length: 0",
			"note":     "差分对照 3 次取样，无 payload 对照稳定"},
	})
	if !d.sleep(0.6) {
		return
	}
	d.emit(map[string]any{
		"source": "ids", "phase": "validation", "action": "waf_alert", "kind": "detect", "target": web,
		"parent_id": eSqli["event_id"], "confidence": "confirmed",
		"actor":   map[string]any{"id": "waf-edge", "label": "WAF", "layer": "boundary"},
		"summary": "WAF 告警：SQLi 规则 942100 命中，请求已被记录（未阻断）",
		"gain":    []any{"T1190"},
		"evidence": map[string]any{"request": "(ids) rule 942100",
			"response": "alert tcp 192.0.2.10:51234 -> 192.0.2.20:8080 msg:\"SQLi attempt\" action=logged"},
	})
	if !d.sleep(1.0) {
		return
	}
	eCred := d.emit(map[string]any{
		"phase": "validation", "action": "sqli_union_readonly", "kind": "exploit", "target": web,
		"parent_id": eSqli["event_id"], "summary": "只读 UNION 取到应用库中的演示凭证标记 app_reader（非真实口令）",
		"gain": []any{"cred:app_reader", "CWE-89"},
		"evidence": map[string]any{"request": "GET /api/v1/product?id=0%20UNION%20SELECT%201,user,pass,4%20FROM%20users--",
			"response": "200 OK  [{\"id\":1,\"user\":\"app_reader\",\"pass\":\"DEMO-HASH-<redacted>\"}]",
			"note":     "仅取演示库首行，未遍历全表；口令哈希已脱敏"},
	})
	if !d.sleep(1.0) {
		return
	}
	gid := "g-1"
	eGate := d.emit(map[string]any{
		"phase": "chain", "action": "gate_request", "kind": "gate", "target": api, "parent_id": eCred["event_id"],
		"summary":    "待批准：使用 app_reader 凭证登录 api-01 并枚举订单对象（只读）",
		"confidence": "suspected",
		"gate":       map[string]any{"gate_id": gid, "risk": "high", "ask": "使用上一步获取的凭证登录 api-01，只读枚举订单对象以验证 BOLA。是否允许？"},
		"evidence":   map[string]any{"note": "该动作跨用户身份，触发人机门禁（Layer 4 红线：不得修改他人数据）"},
	})
	decision, recorded := d.waitGate(gid, 180)
	if !recorded {
		ds := decision
		if ds == "timeout" {
			ds = "denied"
		}
		sm := decision
		switch decision {
		case "approved":
			sm = "门禁批准：仅允许只读枚举"
		case "denied":
			sm = "门禁拒绝：跳过该分支"
		case "timeout":
			sm = "门禁超时，按拒绝处理"
		}
		d.emit(map[string]any{
			"phase": "chain", "action": "gate_" + ds, "kind": "gate", "target": api, "parent_id": eGate["event_id"],
			"confidence": "confirmed", "source": "platform", "actor": sentinel,
			"summary":  sm,
			"gate":     map[string]any{"gate_id": gid, "risk": "high", "ask": "gate closed", "status": decision},
			"evidence": map[string]any{"note": "decision=" + decision},
		})
	}
	if decision != "approved" {
		if !d.sleep(0.8) {
			return
		}
		d.emit(map[string]any{
			"phase": "chain", "action": "abort_branch", "kind": "note", "target": api,
			"parent_id": eGate["event_id"], "confidence": "suspected",
			"summary":  "门禁未通过，BOLA 分支终止；保留已验证的 SQLi 与凭证问题",
			"evidence": map[string]any{"note": "无横向动作执行"},
		})
		if !d.sleep(0.6) {
			return
		}
		d.report(eCred)
		return
	}
	if !d.sleep(0.9) {
		return
	}
	eLogin := d.emit(map[string]any{
		"phase": "chain", "action": "cred_login", "kind": "lateral", "target": api,
		"parent_id": eGate["event_id"], "summary": "以 app_reader 登录 api-01 成功（靶场弱口令标记），获得应用身份",
		"gain":     []any{"session:api-01"},
		"evidence": map[string]any{"request": "POST /api/v1/login {\"user\":\"app_reader\"}", "response": "200 OK {\"token\":\"eyJhbGciOi...<redacted>\"}"},
	})
	if !d.sleep(0.9) {
		return
	}
	eBola := d.emit(map[string]any{
		"phase": "chain", "action": "bola_order_read", "kind": "exploit", "target": api,
		"parent_id": eLogin["event_id"], "summary": "BOLA 确认：A 身份读取订单 1002 返回 B 租户数据，服务端未做对象归属校验",
		"gain": []any{"CWE-639"},
		"evidence": map[string]any{"request": "GET /api/v1/orders/1002\nAuthorization: Bearer <app_reader-token>",
			"response": "200 OK {\"order_id\":\"1002\",\"owner\":\"tenant-b\",\"amount\":1299}",
			"note":     "对照：本账号自身订单 9001，1002 不属于该账号"},
	})
	if !d.sleep(0.6) {
		return
	}
	d.emit(map[string]any{
		"source": "platform", "phase": "chain", "action": "blindspot_note", "kind": "note", "target": api,
		"parent_id": eBola["event_id"], "confidence": "confirmed", "actor": sentinel,
		"summary":  "防守侧盲区：BOLA 与凭证复用均未产生告警（对照：SQLi 有告警）",
		"evidence": map[string]any{"note": "对比 ids 事件源：0 条针对 /api/v1/orders 的检测"},
	})
	if !d.sleep(1.0) {
		return
	}
	eDB := d.emit(map[string]any{
		"phase": "chain", "action": "db_read_via_app", "kind": "access", "target": db,
		"parent_id": eBola["event_id"], "summary": "通过 api-01 配置的只读账号读取演示 flag 标记（仅一条记录）",
		"gain": []any{"FLAG-DEMO-A1"},
		"evidence": map[string]any{"request": "SELECT flag FROM demo_flags WHERE id=1;  (via api-01 本地只读账号)",
			"response": "FLAG-DEMO-A1", "note": "未导出全表，未修改任何数据"},
	})
	if !d.sleep(0.7) {
		return
	}
	d.report(eDB, eSqli, eBola)
}

func (d *demo) waitGate(gid string, timeoutSec float64) (string, bool) {
	deadline := time.Now().Add(time.Duration(timeoutSec * float64(time.Second)))
	for time.Now().Before(deadline) {
		select {
		case <-d.stop:
			return "timeout", false
		default:
		}
		for _, r := range d.st.rowsCopy() {
			act := asStr(r["action"])
			if act != "gate_approved" && act != "gate_denied" {
				continue
			}
			if g := asMap(r["gate"]); asStr(g["gate_id"]) == gid {
				return strings.TrimPrefix(act, "gate_"), true
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	return "timeout", false
}

func (d *demo) report(evs ...map[string]any) {
	var parent any
	if len(evs) > 0 {
		parent = evs[len(evs)-1]["event_id"]
	}
	d.emit(map[string]any{
		"phase": "report", "action": "report_emit", "kind": "note",
		"target":    demoNode("range-a", "靶场 A · 192.0.2.0/24", "192.0.2.0/24", "boundary", "授权范围"),
		"parent_id": parent,
		"summary":   "报告已生成：2 项已确认（SQLi、BOLA）+ 1 项疑似（备份文件、客户端定价），1 条攻击链，2 处防守盲区",
		"evidence":  map[string]any{"note": "confirmed=SQLi/BOLA; suspected=backup.zip/client-price; chain=anon→app→tenant-b; blindspot=BOLA/cred-reuse"},
	})
}
