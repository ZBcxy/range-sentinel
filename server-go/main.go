package main

import (
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func parseFloat(s string) (float64, error) { return strconv.ParseFloat(strings.TrimSpace(s), 64) }

func (s *store) eventCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.rows)
}

func (s *store) setPaused(v bool) {
	s.mu.Lock()
	s.paused = v
	s.mu.Unlock()
}

func (s *store) isPaused() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.paused
}

func findRoot(explicit string) string {
	if explicit != "" {
		return explicit
	}
	if _, err := os.Stat("dashboard.html"); err == nil {
		wd, _ := os.Getwd()
		return wd
	}
	if exe, err := os.Executable(); err == nil {
		d := filepath.Dir(exe)
		for _, cand := range []string{d, filepath.Dir(d), filepath.Dir(filepath.Dir(d))} {
			if _, err := os.Stat(filepath.Join(cand, "dashboard.html")); err == nil {
				return cand
			}
		}
		return d
	}
	wd, _ := os.Getwd()
	return wd
}

func main() {
	port := flag.Int("port", 8787, "监听端口")
	host := flag.String("host", "127.0.0.1", "绑定地址（非回环必须配 SENTINEL_TOKEN）")
	gateTTL := flag.Float64("gate-ttl", 180.0, "门禁超时秒数（超时按拒绝处理）")
	keep := flag.Bool("keep", false, "保留上次事件，不清空")
	rootFlag := flag.String("root", "", "工程根目录（含 dashboard.html / assets / data）")
	allowInsecure := flag.Bool("allow-insecure-bind", false, "非回环且无 token 时也允许启动（危险）")
	verbose := flag.Bool("v", false, "打印 HTTP 日志")
	demoFlag := flag.Bool("demo", false, "启动后自动重放演示")
	speed := flag.Float64("speed", 1.0, "演示速度倍率")
	flag.Parse()

	root := findRoot(*rootFlag)
	token := os.Getenv("SENTINEL_TOKEN")
	maxBody := int64(1000000)
	if v := os.Getenv("SENTINEL_MAX_BODY"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			maxBody = n
		}
	}
	allowHosts := map[string]bool{"127.0.0.1": true, "localhost": true, "::1": true}
	for _, h := range strings.Split(os.Getenv("SENTINEL_ALLOW_HOSTS"), ",") {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			allowHosts[h] = true
		}
	}

	if *host != "127.0.0.1" && *host != "localhost" && *host != "::1" && token == "" && !*allowInsecure {
		fmt.Println("[sentinel] 拒绝启动：绑定到非回环地址却没有 SENTINEL_TOKEN。\n" +
			"  设置环境变量 SENTINEL_TOKEN=<随机串> 再启动；确实要裸奔加 --allow-insecure-bind。")
		os.Exit(2)
	}

	dataDir := filepath.Join(root, "data", strconv.Itoa(*port))
	_ = os.MkdirAll(dataDir, 0o755)
	geo := newGeoEnricher(filepath.Join(dataDir, "geo.jsonl"), filepath.Join(root, "assets", "geo"))
	st := newStore(dataDir, geo)
	if !*keep {
		st.reset()
	}
	ws := newWeaponStore(root)
	conn := newConnManager(root, st)
	a := &app{st: st, ws: ws, root: root, port: *port, token: token, maxBody: maxBody,
		allowHosts: allowHosts, maxStreams: 32, maxWaiters: 16, verbose: *verbose, conn: conn}
	conn.autostart()
	if *demoFlag {
		a.startDemo(*speed)
	}

	// 门禁超时自动拒绝
	go func() {
		for {
			time.Sleep(3 * time.Second)
			now := time.Now().In(cstZone())
			snap := st.snapshot()
			for _, v := range asSliceAny(snap["gates"]) {
				g := asMap(v)
				if asStr(g["status"]) != "pending" {
					continue
				}
				t, err := time.Parse(time.RFC3339Nano, asStr(g["ts"]))
				if err != nil {
					continue
				}
				if now.Sub(t).Seconds() <= *gateTTL {
					continue
				}
				tgt := asStr(g["target"])
				if tgt == "" {
					tgt = "agent-host"
				}
				st.append(map[string]any{
					"source": "platform", "phase": "chain", "action": "gate_timeout", "kind": "gate",
					"confidence": "confirmed",
					"actor":      map[string]any{"id": "range-sentinel", "label": "Sentinel", "layer": "boundary"},
					"target":     map[string]any{"id": tgt, "label": tgt, "ip": "", "layer": "service"},
					"summary":    "门禁 " + asStr(g["gate_id"]) + " 超过 " + strconv.Itoa(int(*gateTTL)) + "s 未决，按拒绝处理",
					"gate": map[string]any{"gate_id": asStr(g["gate_id"]),
						"risk": orDefault(asStr(g["risk"]), "high"), "ask": asStr(g["ask"]), "status": "timeout"},
					"evidence": map[string]any{"note": "auto timeout"},
				})
			}
		}
	}()

	addr := fmt.Sprintf("%s:%d", *host, *port)
	srv := &http.Server{Addr: addr, Handler: a}
	fmt.Printf("[sentinel-go] http://127.0.0.1:%d/  (root=%s)\n", *port, root)
	if err := srv.ListenAndServe(); err != nil {
		fmt.Println("[sentinel-go] 退出：", err)
		os.Exit(1)
	}
}
