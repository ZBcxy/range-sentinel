package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	expectedAssets = 6
	plannedChain   = 4
)

var layers = []string{"attacker", "boundary", "service", "data", "target"}
var phases = []string{"recon", "analysis", "validation", "chain", "report"}

type store struct {
	mu       sync.Mutex
	root     string
	jsonl    string
	rows     []map[string]any
	seq      int
	geo      *geoEnricher
	subs     map[chan struct{}]struct{}
	paused   bool
	weapons  *weaponStore
	started  time.Time
	lastErr  string
}

func newStore(root string, geo *geoEnricher) *store {
	s := &store{root: root, jsonl: filepath.Join(root, "events.jsonl"), geo: geo,
		subs: map[chan struct{}]struct{}{}, started: time.Now()}
	_ = os.MkdirAll(root, 0o755)
	s.boot()
	return s
}

func (s *store) boot() {
	f, err := os.Open(s.jsonl)
	if err != nil {
		_ = os.WriteFile(s.jsonl, nil, 0o644)
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1024*1024), 16*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var ev map[string]any
		if json.Unmarshal(line, &ev) != nil {
			continue
		}
		seq, _ := asInt(ev["seq"])
		if int(seq) > s.seq {
			s.seq = int(seq)
		}
		s.rows = append(s.rows, ev)
	}
}

// snapshotUntil：只投影 seq <= until 的事件（until<=0 表示全部），用于前端回放游标。
func (s *store) snapshotUntil(until int) map[string]any {
	if until <= 0 {
		return s.snapshot()
	}
	s.mu.Lock()
	rows := make([]map[string]any, 0, len(s.rows))
	for _, r := range s.rows {
		if seq, ok := asInt(r["seq"]); ok && int(seq) <= until {
			rows = append(rows, r)
		}
	}
	paused := s.paused
	s.mu.Unlock()
	return s.buildSnapshot2(rows, paused)
}

func (s *store) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rows = nil
	s.seq = 0
	_ = os.WriteFile(s.jsonl, nil, 0o644)
}

func nowISO() string {
	return time.Now().In(cstZone()).Format("2006-01-02T15:04:05.000-07:00")
}

func cstZone() *time.Location {
	return time.FixedZone("CST", 8*3600)
}

func (s *store) rowsCopy() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]map[string]any, len(s.rows))
	copy(out, s.rows)
	return out
}

func (s *store) notify() {
	for ch := range s.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (s *store) subscribe() chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	ch := make(chan struct{}, 1)
	s.subs[ch] = struct{}{}
	return ch
}

func (s *store) unsubscribe(ch chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.subs, ch)
}

// append 归一化 -> 富化 -> 落盘(jsonl) -> 入内存 -> 广播
func (s *store) append(ev map[string]any) map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	ev = normalizeEvent(ev)
	if s.geo != nil {
		tip := asStr(asMap(ev["target"])["ip"])
		aip := asStr(asMap(ev["actor"])["ip"])
		if _, has := ev["geo"].(map[string]any); !has {
			if tip != "" {
				if g := s.geo.enrich(tip, "target"); g != nil {
					ev["geo"] = g
				}
			}
		}
		if _, has := ev["actor_geo"].(map[string]any); !has && aip != "" {
			if g := s.geo.enrich(aip, "attacker"); g != nil {
				ev["actor_geo"] = g
			}
		}
	}
	s.seq++
	if asStr(ev["event_id"]) == "" {
		ev["event_id"] = fmt.Sprintf("e-%04d", s.seq)
	}
	if asStr(ev["ts"]) == "" {
		ev["ts"] = nowISO()
	}
	ev["seq"] = s.seq
	// 事件 ID 冲突：加后缀，绝不覆盖
	eid := asStr(ev["event_id"])
	for _, r := range s.rows {
		if asStr(r["event_id"]) == eid {
			eid = fmt.Sprintf("%s-%d", eid, s.seq)
			ev["event_id"] = eid
			break
		}
	}
	if b, err := json.Marshal(ev); err == nil {
		f, ferr := os.OpenFile(s.jsonl, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if ferr == nil {
			_, _ = f.Write(append(b, '\n'))
			_ = f.Sync()
			_ = f.Close()
		} else {
			s.lastErr = ferr.Error()
		}
	}
	s.rows = append(s.rows, ev)
	s.notify()
	return ev
}

// ---------- 授权范围 ----------

type scopeRules struct {
	CIDRs     []string
	IPs       []uint32
	Ranges    [][2]uint32
	Domains   []string
	Wildcards []string
}

func (r scopeRules) empty() bool {
	return len(r.CIDRs) == 0 && len(r.IPs) == 0 && len(r.Ranges) == 0 && len(r.Domains) == 0 && len(r.Wildcards) == 0
}

func (r scopeRules) toMap() map[string]any {
	ips := make([]any, len(r.IPs))
	for i, v := range r.IPs {
		ips[i] = int64(v)
	}
	ranges := make([]any, len(r.Ranges))
	for i, v := range r.Ranges {
		ranges[i] = []any{int64(v[0]), int64(v[1])}
	}
	cidrs := make([]any, len(r.CIDRs))
	for i, v := range r.CIDRs {
		cidrs[i] = v
	}
	doms := make([]any, len(r.Domains))
	for i, v := range r.Domains {
		doms[i] = v
	}
	wild := make([]any, len(r.Wildcards))
	for i, v := range r.Wildcards {
		wild[i] = v
	}
	return map[string]any{"cidrs": cidrs, "ips": ips, "ranges": ranges, "domains": doms, "wildcards": wild}
}

func (r scopeRules) matchIP(addr uint32) bool {
	for _, v := range r.IPs {
		if v == addr {
			return true
		}
	}
	for _, rg := range r.Ranges {
		lo, hi := rg[0], rg[1]
		if lo > hi {
			lo, hi = hi, lo
		}
		if addr >= lo && addr <= hi {
			return true
		}
	}
	for _, c := range r.CIDRs {
		if p, ok := parsePrefixLoose(c); ok && p.Contains(addrToAddr(addr)) {
			return true
		}
	}
	return false
}

func (r scopeRules) matchHost(host string) bool {
	for _, d := range r.Domains {
		if host == d || endsWithDot(host, d) {
			return true
		}
	}
	for _, w := range r.Wildcards {
		if host == w || endsWithDot(host, w) {
			return true
		}
	}
	return false
}

func endsWithDot(host, d string) bool {
	return len(host) > len(d)+1 && host[len(host)-len(d)-1] == '.' && host[len(host)-len(d):] == d
}
