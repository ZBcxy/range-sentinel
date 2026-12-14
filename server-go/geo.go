package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// ---------- 离线 GeoIP 富化（与 geoip.py 对齐，纯标准库） ----------

const (
	xdbHeader = 256
	xdbVecLen = 256 * 256 * 8
	xdbEntry  = 14
)

var fallbackCenter = [2]float64{104.0, 35.0} // lon, lat
var fallbackLabel = "靶场/本地"

var rfc5737 = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
}

var provSuffixes = []string{"维吾尔自治区", "壮族自治区", "回族自治区", "特别行政区", "自治区", "省", "市"}

// Python ipaddress.is_private 视作私有但 Go 不认的保留段（与 geoip.py 行为对齐）
var extraReserved = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.0.0/29"),
	netip.MustParsePrefix("192.0.0.170/31"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("255.255.255.255/32"),
}

func inExtraReserved(a netip.Addr) bool {
	for _, p := range extraReserved {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

type xdbV4 struct {
	buf []byte
}

func newXdb(path string) (*xdbV4, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(b) < xdbHeader+xdbVecLen {
		return nil, errBadXdb
	}
	ver := binary.LittleEndian.Uint16(b[0:2])
	ipVer := uint16(4)
	if ver >= 3 {
		ipVer = binary.LittleEndian.Uint16(b[16:18])
	}
	if ver != 2 && ver != 3 {
		return nil, errBadXdb
	}
	if ver >= 3 && ipVer != 4 {
		return nil, errBadXdb
	}
	return &xdbV4{buf: b}, nil
}

var errBadXdb = &xdbError{"bad xdb"}

type xdbError struct{ s string }

func (e *xdbError) Error() string { return e.s }

func (x *xdbV4) search(addr netip.Addr) string {
	a4 := addr.As4()
	idx := xdbHeader + (int(a4[0])*256+int(a4[1]))*8
	sPtr := binary.LittleEndian.Uint32(x.buf[idx : idx+4])
	ePtr := binary.LittleEndian.Uint32(x.buf[idx+4 : idx+8])
	if sPtr == 0 || ePtr == 0 || ePtr < sPtr {
		return ""
	}
	low, high := uint32(0), (ePtr-sPtr)/xdbEntry
	target := binary.BigEndian.Uint32(a4[:])
	for low <= high {
		mid := (low + high) >> 1
		ptr := int(sPtr + mid*xdbEntry)
		start := binary.LittleEndian.Uint32(x.buf[ptr : ptr+4])
		end := binary.LittleEndian.Uint32(x.buf[ptr+4 : ptr+8])
		if target < start {
			if mid == 0 {
				return ""
			}
			high = mid - 1
		} else if target > end {
			low = mid + 1
		} else {
			dLen := binary.LittleEndian.Uint16(x.buf[ptr+8 : ptr+10])
			dPtr := binary.LittleEndian.Uint32(x.buf[ptr+10 : ptr+14])
			if dLen == 0 {
				return ""
			}
			endp := int(dPtr) + int(dLen)
			if endp > len(x.buf) {
				return ""
			}
			return string(x.buf[dPtr:endp])
		}
	}
	return ""
}

type regionInfo struct {
	Country, Province, City, ISP, CC string
}

func parseRegion(region string) regionInfo {
	raw := strings.Split(region, "|")
	parts := make([]string, len(raw))
	for i, p := range raw {
		p = strings.TrimSpace(p)
		if p == "0" {
			p = ""
		}
		parts[i] = p
	}
	var r regionInfo
	isISO := func(s string) bool {
		if len(s) != 2 {
			return false
		}
		for i := 0; i < 2; i++ {
			if !(s[i] >= 'A' && s[i] <= 'Z') {
				return false
			}
		}
		return true
	}
	switch {
	case len(parts) >= 5 && isISO(parts[4]):
		r.Country, r.Province, r.City, r.ISP, r.CC = parts[0], parts[1], parts[2], parts[3], parts[4]
	case len(parts) >= 5:
		r.Country, r.Province, r.City, r.ISP = parts[0], parts[2], parts[3], parts[4]
	case len(parts) == 4:
		r.Country, r.Province, r.City, r.ISP = parts[0], parts[1], parts[2], parts[3]
	}
	return r
}

func shortProv(name string) string {
	n := strings.TrimSpace(name)
	for _, suf := range provSuffixes {
		if strings.HasSuffix(n, suf) && len(n) > len(suf) {
			return n[:len(n)-len(suf)]
		}
	}
	return n
}

func stripIP(ip string) string {
	s := strings.TrimSpace(ip)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "[") {
		if i := strings.Index(s, "]"); i > 0 {
			return s[1:i]
		}
	}
	if strings.Count(s, ":") == 1 && strings.Contains(s, ".") {
		if i := strings.Index(s, ":"); i > 0 {
			return s[:i]
		}
	}
	return s
}

func jitter(ip string, span float64) (float64, float64) {
	h := sha256.Sum256([]byte(ip))
	dx := (float64(h[0])/255.0 - 0.5) * span
	dy := (float64(h[1])/255.0 - 0.5) * span
	return round4(dx), round4(dy)
}

func round4(v float64) float64 {
	return float64(int64(v*10000+sign(v)*0.5)) / 10000
}

func sign(v float64) float64 {
	if v < 0 {
		return -1
	}
	return 1
}

type provInfo struct {
	Name   string
	Adcode any
	Lon    float64
	Lat    float64
}

type cityInfo struct {
	Adcode any
	Lon    float64
	Lat    float64
}

type geoEnricher struct {
	mu        sync.RWMutex
	assetsDir string
	fixture   string
	fixMtime  int64
	fixExists bool
	prov      map[string]provInfo
	cities    map[string]cityInfo
	xdb       *xdbV4
	cache     map[string]map[string]any
	entries   []fixtureEntry
	fallback  [2]float64
	fbLabel   string
}

func newGeoEnricher(fixture, assetsDir string) *geoEnricher {
	g := &geoEnricher{
		assetsDir: assetsDir, fixture: fixture,
		prov: map[string]provInfo{}, cities: map[string]cityInfo{},
		cache: map[string]map[string]any{}, fallback: fallbackCenter, fbLabel: fallbackLabel,
	}
	g.loadStatic()
	g.reloadFixture(true)
	return g
}

func (g *geoEnricher) loadStatic() {
	if b, err := os.ReadFile(filepath.Join(g.assetsDir, "china_full.json")); err == nil {
		var d struct {
			Features []struct {
				Properties struct {
					Name   string    `json:"name"`
					Adcode any       `json:"adcode"`
					Center []float64 `json:"center"`
				} `json:"properties"`
			} `json:"features"`
		}
		if json.Unmarshal(b, &d) == nil {
			for _, f := range d.Features {
				p := f.Properties
				if p.Name == "" || len(p.Center) < 2 {
					continue
				}
				ad := p.Adcode
				if f, ok := asFloat(ad); ok {
					ad = int64(f)
				}
				g.prov[shortProv(p.Name)] = provInfo{Name: p.Name, Adcode: ad,
					Lon: round4(p.Center[0]), Lat: round4(p.Center[1])}
			}
		}
	}
	if b, err := os.ReadFile(filepath.Join(g.assetsDir, "cities.json")); err == nil {
		var raw map[string]map[string]any
		if json.Unmarshal(b, &raw) == nil {
			for k, v := range raw {
				lon, _ := asFloat(v["lon"])
				lat, _ := asFloat(v["lat"])
				ad := v["adcode"]
				if f, ok := asFloat(ad); ok {
					ad = int64(f)
				}
				g.cities[k] = cityInfo{Adcode: ad, Lon: lon, Lat: lat}
			}
		}
	}
	if x, err := newXdb(filepath.Join(g.assetsDir, "ip2region_v4.xdb")); err == nil {
		g.xdb = x
	}
}

type fixtureEntry struct {
	IP       string
	CIDR     *netip.Prefix
	Fallback bool
	Fields   map[string]any
	HasLon   bool
	HasLat   bool
	Lon, Lat float64
}

func (g *geoEnricher) loadFixture() []fixtureEntry {
	var out []fixtureEntry
	if g.fixture == "" {
		return out
	}
	f, err := os.Open(g.fixture)
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var obj map[string]any
		if json.Unmarshal([]byte(line), &obj) != nil {
			continue
		}
		e := fixtureEntry{Fields: obj}
		e.IP = asStr(obj["ip"])
		if c := asStr(obj["cidr"]); c != "" {
			if p, err := netip.ParsePrefix(c); err == nil {
				e.CIDR = &p
			}
		}
		if fb, ok := asBool(obj["fallback"]); ok && fb {
			e.Fallback = true
		}
		if lon, ok := asFloat(obj["lon"]); ok {
			e.Lon = lon
			e.HasLon = true
		}
		if lat, ok := asFloat(obj["lat"]); ok {
			e.Lat = lat
			e.HasLat = true
		}
		out = append(out, e)
	}
	return out
}

func (g *geoEnricher) reloadFixture(force bool) []fixtureEntry {
	g.mu.Lock()
	defer g.mu.Unlock()
	var mtime int64
	if g.fixture != "" {
		if st, err := os.Stat(g.fixture); err == nil && !st.IsDir() {
			mtime = st.ModTime().UnixNano()
		}
	}
	if !force && mtime == g.fixMtime && g.fixExists == (mtime != 0) {
		return g.entries
	}
	g.fixMtime, g.fixExists = mtime, mtime != 0
	entries := g.loadFixture()
	for _, e := range entries {
		if e.Fallback && e.HasLon && e.HasLat {
			g.fallback = [2]float64{e.Lon, e.Lat}
			if l := asStr(e.Fields["label"]); l != "" {
				g.fbLabel = l
			}
		}
	}
	for k := range g.cache {
		delete(g.cache, k)
	}
	g.entries = entries
	return entries
}

func (g *geoEnricher) fixtureMatch(ip string, addr netip.Addr, entries []fixtureEntry) *fixtureEntry {
	var hit *fixtureEntry
	for i := range entries {
		e := &entries[i]
		if e.Fallback {
			continue
		}
		if e.IP != "" && stripIP(e.IP) == ip {
			hit = e
			continue
		}
		if e.CIDR != nil && e.CIDR.Contains(addr) {
			hit = e
		}
	}
	return hit
}

func (g *geoEnricher) enrich(ip, role string) map[string]any {
	ip = stripIP(ip)
	if ip == "" {
		return nil
	}
	entries := g.reloadFixture(false)
	g.mu.RLock()
	base, ok := g.cache[ip]
	g.mu.RUnlock()
	if !ok {
		base = g.compute(ip, entries)
		g.mu.Lock()
		if len(g.cache) >= 4096 {
			for k := range g.cache {
				delete(g.cache, k)
			}
		}
		g.cache[ip] = base
		g.mu.Unlock()
	}
	out := cloneMap(base)
	if role != "" {
		out["role"] = role
	}
	return out
}

func (g *geoEnricher) fallbackGeo(ip, reason string) map[string]any {
	return map[string]any{"ip": ip, "country": "", "province": "", "city": "", "adcode": nil,
		"lon": g.fallback[0], "lat": g.fallback[1], "precision": "fallback", "source": "fallback",
		"approx": true, "label": g.fbLabel, "reason": reason}
}

func (g *geoEnricher) cityCoord(city string) (float64, float64, bool) {
	if city == "" {
		return 0, 0, false
	}
	for _, k := range []string{city, city + "市", shortProv(city)} {
		if c, ok := g.cities[k]; ok {
			return c.Lon, c.Lat, true
		}
	}
	return 0, 0, false
}

func (g *geoEnricher) compute(ip string, entries []fixtureEntry) map[string]any {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return g.fallbackGeo(ip, "invalid")
	}
	if addr.Is6() {
		if addr.Is4In6() {
			addr = addr.Unmap()
		} else {
			return g.fallbackGeo(ip, "ipv6")
		}
	}
	ip4 := addr.String()

	if fx := g.fixtureMatch(ip4, addr, entries); fx != nil {
		gd := map[string]any{"ip": ip4, "country": "中国", "province": "", "city": "", "adcode": nil,
			"lon": nil, "lat": nil, "precision": "fixture", "source": "fixture", "approx": true}
		for _, k := range []string{"country", "province", "city", "adcode", "label"} {
			if v, ok := fx.Fields[k]; ok && v != nil && asStr(v) != "" {
				gd[k] = v
			}
		}
		if fx.HasLon && fx.HasLat {
			gd["lon"], gd["lat"] = fx.Lon, fx.Lat
		}
		if gd["lon"] == nil || gd["lat"] == nil {
			for _, k := range []string{"city", "province"} {
				name := asStr(gd[k])
				if name == "" {
					continue
				}
				if lon, lat, ok := g.cityCoord(name); ok {
					gd["lon"], gd["lat"] = lon, lat
					break
				}
				if p, ok := g.prov[shortProv(name)]; ok {
					gd["lon"], gd["lat"] = p.Lon, p.Lat
					if gd["adcode"] == nil {
						gd["adcode"] = p.Adcode
					}
					break
				}
			}
		}
		if gd["lon"] == nil || gd["lat"] == nil {
			gd["lon"], gd["lat"] = g.fallback[0], g.fallback[1]
			gd["precision"] = "fallback"
		}
		return gd
	}

	// 私网 / 回环 / RFC5737 / 保留
	isRFC := false
	for _, n := range rfc5737 {
		if n.Contains(addr) {
			isRFC = true
			break
		}
	}
	isPrivate := addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() ||
		addr.IsInterfaceLocalMulticast() || inExtraReserved(addr)
	if isPrivate || isRFC {
		reason := "private"
		if isRFC {
			reason = "rfc5737"
		}
		return g.fallbackGeo(ip4, reason)
	}

	if g.xdb == nil {
		return g.fallbackGeo(ip4, "no_xdb")
	}
	region := g.xdb.search(addr)
	if region == "" {
		return g.fallbackGeo(ip4, "not_found")
	}
	r := parseRegion(region)
	gd := map[string]any{"ip": ip4, "country": r.Country, "province": r.Province, "city": r.City,
		"adcode": nil, "lon": nil, "lat": nil, "precision": "country", "source": "ip2region", "approx": true}
	if gd["country"] == "" {
		gd["country"] = "未知"
	}
	if r.Country != "" && r.Country != "中国" {
		return gd
	}
	p, ok := g.prov[shortProv(r.Province)]
	if !ok {
		p, ok = g.prov[shortProv(r.Province+"省")]
	}
	if !ok {
		return gd
	}
	gd["province"], gd["adcode"] = p.Name, p.Adcode
	if lon, lat, ok := g.cityCoord(r.City); ok {
		dx, dy := jitter(ip4, 0.04)
		gd["lon"], gd["lat"], gd["precision"] = round4(lon+dx), round4(lat+dy), "city"
	} else {
		dx, dy := jitter(ip4, 0.5)
		gd["lon"], gd["lat"], gd["precision"] = round4(p.Lon+dx), round4(p.Lat+dy), "province"
	}
	return gd
}
