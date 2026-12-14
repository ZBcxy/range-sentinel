# assets/geo —— 离线地理数据源

| 文件 | 来源 | 许可 | sha256 | 大小 |
|---|---|---|---|---|
| `ip2region_v4.xdb` | https://github.com/lionsoul2014/ip2region `data/ip2region_v4.xdb`（2026-12-14 取，经 jsDelivr） | Apache-2.0 | `a29fb3e8b204dfdf45b9bc082e12845b5eaac18cd467849d2888baa9fde383c8` | 11,123,858 B |
| `china_full.json` | https://geo.datav.aliyun.com/areas_v3/bound/100000_full.json | 阿里云 DataV.GeoAtlas（内部使用） | `99adfeded5223848bbe37a0a12f8023e11ee12161c7800521c27db42fdeac275` | 582,522 B |
| `cities.json` | 由 `{adcode}_full.json`（34 省，台湾 `710000_full.json` 404 跳过）汇总：地级市/区名称 → adcode/lon/lat/province | 同上 | `dd9ab7a5b9248f1e4d1a5054ed9821356929f228b32095e78e0f3dc2874b79e1` | 48,833 B |
| `china_geo.js` | 由 `china_full.json` 简化生成（Douglas-Peucker 容差 0.02°，12,221 点，坐标 3 位小数），`window.CHINA_GEO={provinces:[{n,ad,c,r}],jd:[...]}`，供前端地图用 | 同上（派生） | 运行 `assets/geo/` 生成脚本可得 | 205,311 B |

说明：
- `china_full.json` 35 个 feature = 34 省级（含台湾省、香港、澳门）+ `100000_JD`（南海诸岛九段线，无 name，渲染只描线不填充）。
- `ip2region_v4.xdb` 文本格式为 `国家|省份|城市|ISP|国家码`（新版）或 `国家|区域|省份|城市|ISP`（旧版），`geoip.parse_region` 两种都认。
- 运行时**不联网**；启动器环境检查可校验上表 sha256。
- 内部使用；对外公开展示地图数据需确认审图号。
