# Range Sentinel v2 设计稿

日期：2026-12-14 · 状态：方向已拍板，待排期
基准：`README.md` / `SECURITY.md` / `ONBOARD.md`（v1 的边界与回归结论继续有效）

## 0. 已拍板决策

| # | 决策 | 结论 |
|---|---|---|
| D1 | 终端是否需要交互 | **不需要**，只读观察 Agent 在 Kali 上的操作回显 → 传输层保持 **SSE**，不上 WebSocket |
| D2 | 武器库勾选语义 | 列表 + 勾选 = **勾选的 Agent 自动使用，未勾选的不下发**（预授权白名单）；**实战模式下高风险条目强制逐次门禁**（见 §14.5） |
| D3 | 地图边界 | **完整国界**（含台湾、港澳、南海诸岛九段线） |
| D4 | 缓存 | **不用 Redis**，离线 GeoIP 库进程内查询 |
| D5 | 设置入口 | 态势台 / 大屏不再有设置入口，**统一进启动器** |
| D6 | 授权范围入口 | 态势台 / 大屏取消**写入口**，保留**只读展示** |
| D7 | 启动器点启动后的行为 | 只启动服务，**不自动打开态势台大屏/态势台页面**；由用户在「快捷入口」手动点 |
| D8 | 服务内核 | **统一 Go**（D8 取代 D2 里的双内核设想）：启动器只起 `rangesentinel-go.exe`，设置里不再有 Python/Go 选项；演示重放与 connectors 已用 Go 原生实现；Python 文件仅作对拍基线 |

## 1. 架构不变式（v2 重写也必须守）

1. `data/<port>/events.jsonl` 仍是**唯一事实源**；地图、飞线、比分、泳道、报告全是它的投影。
2. `geo` / `score` 是**派生字段**，但 `geo` 快照随事件落盘，保证历史回放不因 GeoIP 库更新而漂移。
3. 服务只绑 `127.0.0.1`；全部写入口走同一个 `guard_write()`（Content-Type json → Origin/Sec-Fetch-Site 同源 → Host 白名单 → token `hmac.compare_digest`）。
4. 无账号体系，信任边界是「本机同用户」；不得在日志/大屏/报告中输出未脱敏凭证。

## 2. 技术栈：Go 单二进制 + SSE，无 Redis

- **分发形态**：Go 单 exe + `go:embed` 打包 `dashboard.html` 与 GeoJSON；目标机不再需要 Python —— ONBOARD 里「不需要 Docker / Node / 数据库」继续成立。
- **传输**：`GET /stream` 保持 `text/event-stream`。v2 改为**增量推送** `{seq, event, derived}`，30ms 合批 + 15s 心跳；客户端断线按 `Last-Event-ID` 补发。Go 标准库 `net/http` 即可，不引第三方 WS 库。
- **写接口**（全部走 `guard_write`）：
  - `POST /events`、`/api/events`、`/hook`、`/hook/tool`（复用 v1）
  - `POST /scope`（仅接受启动器/本机 CLI 写；每次变更写 `source=human, kind=config, action=scope_change` 事件）
  - `POST /weapons/{id}/enabled`（勾选/取消，写 `source=human, kind=config, action=weapon_enable|weapon_disable`）
  - `POST /gates/request`、`POST /gate/{id}/approve|reject`（复用 v1；面板上的门禁按钮属于交互，仍保留）
  - `POST /shutdown`（仅回环）
- **读接口**：`/state`、`/health`、`/export`、`/score`、`/alerts`、`/scope`、`/weapons`、`/stream`、`/connectors*`。
- **不做的**：不做 `/exec` 之类的远程执行端点；武器库不提供「在面板里点一下跑」——勾选是配置，执行者是 Agent。

## 3. 事件契约 v2

v1 字段全部保留（`event_id, seq, ts, source, phase, actor, action, kind, confidence, target, parent_id, summary, evidence, gain, gate`），新增：

```jsonc
{
  "source_trust": "tool_output | agent_claim | platform | ids | human",  // 来源可信度，界面与报告必须区分
  "geo": {                                   // 派生快照，入流时写入，回放不再重算
    "ip": "203.0.113.7",
    "country": "中国", "province": "广东省", "city": "深圳市",
    "adcode": 440300, "lon": 114.06, "lat": 22.54,
    "role": "attacker | target | source",
    "source": "ip2region | fixture | fallback",
    "approx": true                           // 恒为 true：估算，非归因
  },
  "terminal": { "stream_id": "kali-1", "chunk_id": 128, "cmd": "nmap -sT ...", "exit_code": 0 },
  "weapon": { "id": "w-nmap-ports", "risk": "low", "auto": true }
}
```

- 新增 `kind: "config"`（范围变更、武器库勾选）与 `kind: "terminal"`（终端回显块）：**均不计分、不入拓扑**（`ATTACK_KINDS` 不含两者）。
- `source_trust` 用于「Agent 说的」和「工具干出来的」分色：报告里 `agent_claim` 不能单独作为已确认证据（沿用 v1 报告规范）。
- 派生层（geo / score / 拓扑 / 泳道）只由后端计算；前端不自己算分数。

## 4. GeoIP 富化（离线）

**数据源**
- 主：`ip2region` xdb（离线、免费、国内省市精度够用）。
- 禁：任何在线 GeoIP API（把靶场 IP 发给第三方 = 泄密）。

**流程（事件入流时同步执行）**

```
ip → ① 私网 / RFC5737 → fallback: 靶场中心点（"本地/靶场"，不查库）
   → ② fixture: data/<port>/geo.jsonl 人工映射（演示 192.0.2.0/24、NAT 后真实出口）
   → ③ ip2region → 省/市 → GeoJSON properties.center 取经纬度 + adcode
   → 写入 event.geo 快照 → 再进 jsonl 与广播
```

- 缓存：进程内 `map[ip]geo` + 10k 上限 LRU 即可，无需 Redis。
- ip2region 只给到「省|市|ISP」，不给经纬度；**坐标取同一份 GeoJSON 的 `center`**，避免省市点与边界错位。
- 同城多 IP：按 `adcode` 聚合到城市点，飞线起点加确定性抖动（以 ip 哈希为种子）。
- 飞线方向：`attacker → target` 与 `ids 源 IP → 我方目标` 是两条语义，不同颜色；图例标注「基于流量源 IP 的估算，不代表攻击者真实身份」。

## 5. 中国地图（完整国界）

**数据源（已实测）**：`https://geo.datav.aliyun.com/areas_v3/bound/100000_full.json`
- 582 KB，35 个 feature：34 个省级行政区（含台湾省、香港、澳门）+ `100000_JD`（南海诸岛九段线附图）。
- properties 自带 `adcode / name / center / centroid`。
- 处理规则：
  - `100000_JD`：**只描线不填充、不参与 hover 与攻击聚合**（图形是九段线示意）。
  - 台湾省、香港、澳门按省级正常参与配色与打点。
  - 打包进二进制（`go:embed`）或随 `assets/` 分发，不运行时联网取。
  - 坐标系统一用该 GeoJSON 的 `center`（GCJ-02 与 WGS84 差异在城市级精度下可忽略）。
  - 内部使用；若对外公开展示需另行确认审图号。
- 渲染：单 canvas/WebGL，省级多边形填充 + 攻击飞线 + 目标点；地图为全屏最大块。

## 6. 布局（无边框，与动态背景融合）

```
┌──────────────────────────────────────────────────────────────────────┐
│ 标题  | 全局比分 / 攻防维度条      | 时间 · 筛选 · 运行状态 · 只读范围   │
├──────────────┬───────────────────────────────────┬───────────────────┤
│ 探测雷达(PPI) │                                   │ Agent 工作日志     │
│              │         中国地图（最大块）           │ 流式滚动           │
│ 比分/攻防维度  │      IP 点 · 动态飞线              │ 过滤/搜索 · 告警高亮 │
├──────────────┴───────────────────────────────────┴───────────────────┤
│ 泳道：攻击链 / 攻防阶段 / Agent 任务时间线（含回放游标，联动日志+飞线）  │
├──────────────────────────────────────────────────────────────────────┤
│ 折叠区（Tab）：Kali 终端回显(只读) ｜ Agent 对话 ｜ 武器库清单 ｜ 学习卡   │
└──────────────────────────────────────────────────────────────────────┘
```

- 所有模块**无边框**：用背景明度分档 + 细分割线 + 留白分层；禁止靠边框区分可交互元素。
- 设置按钮移除；顶栏只保留**只读** scope 指示（如 `范围 192.0.2.0/24 · 3 域`），点开只显示不编辑。
- 门禁待批：模块边缘闪烁 + 提示音（无边框后不能只靠描边）。
- 「低动效模式」：关 3D 背景与飞线动画，保留数据；大屏模式默认开启节流。

## 7. Kali 终端回显（只读）

- **采集**：Kali 侧 `tmux pipe-pane` 追加到 `terminal.jsonl`（或 `script` / asciinema 录制）；由 mirror 侧 tail 后按 chunk POST 到 `/events`（`kind=terminal`）。不依赖 `.bash_history`（退出才落盘）。
- **渲染**：`textContent` + `<pre>`，先剥离 ANSI 转义控制序列；**禁止 `innerHTML`**（终端输出是 XSS 注入面）。
- **只读**：不提供输入框、不允许前端发送任何内容。
- **脱敏（强制）**：`password=`、`token`、`api[_-]?key`、`Authorization:`、`flag{...}`、`SENTINEL_TOKEN` 一律打码；投屏模式恒开。
- **缓冲**：服务端与前端各限 1000 行环形缓冲，旧块按 `chunk_id` 丢弃。
- 终端内容里**同时解析出命令**，生成 `terminal.cmd` 供学习卡统计。

## 8. Agent 对话 vs 工具输出（来源分离）

- **Agent 对话栏**（说给人听的）：assistant 文本（比 v1 的 90 字 `intent` 更长），标注 `agent_claim`。
- **终端栏**（工具干的）：真实 stdout/stderr，标注 `tool_output`。
- `agent_watch.py` 隐私边界改为：读 assistant 文本 + 工具调用/输出；**仍不读用户消息、不读 reasoning**；同步更新 ONBOARD / SECURITY 的说明。
- **学习卡**：从事件流聚合本场用过的每个工具 → 命令示例、输出摘要、CWE/ATT&CK 映射、用途与「怎么从输出看出问题」，可离线导出 `.md`。

## 9. 武器库（人机共享 · 白名单）

文件：项目根 `weapons.json`（全局配置，不按端口隔离），勾选状态写回该文件并同步写 `kind=config` 事件。

```jsonc
{
  "id": "w-nmap-ports",
  "name": "端口探测",
  "tool": "nmap",
  "cmd_template": ["nmap", "-sT", "-p", "{ports}", "{target}"],  // 参数化数组，禁止自由 shell 字符串
  "params": { "ports": {"type": "portlist", "default": "22,80,443"}, "target": {"type": "ip_or_host"} },
  "risk": "low",                       // low | medium | high
  "maps": { "cwe": [], "attack": "T1046" },
  "layer": "service",                  // 适用目标层
  "auto": true,                        // 勾选状态 = 允许 Agent 自动使用
  "docs": "references/nmap.md"
}
```

- **勾选语义**：`auto=true` → Agent 的可用武器清单（`GET /weapons?enabled=1`）包含它，Agent 可自动调用并上报 `weapon.id`；`auto=false` → 不出现在 Agent 清单，仅人可见（学习/查阅）。
- **硬约束（不可勾掉）**：每次执行仍过 scope 校验；超出授权范围直接拒绝并记 `kind=alert` 事件。执行结果作为事件入流（`action=武器 id`，`evidence` 含命令、退出码、输出摘要，已脱敏）。
- **高风险条目**：靶场/演练模式下，`risk=high` 的条目在启动器勾选时弹一次二次确认（一次性预授权），之后执行不再逐次阻塞；**实战模式（§14）下不适用预授权：`risk=high` 与 `risk=medium` 即使已勾选也必须逐次过门禁**。
- **面板侧**：武器库只读展示列表 + 勾选状态；写勾选只走 `POST /weapons/{id}/enabled`（`guard_write`），或直接在启动器里切。
- 人机共享的含义：人和 Agent 读同一份清单；人只做「开/关」，不替 Agent 执行。

## 10. 启动器（C# WinForms 小窗）

- 新增设置页（唯一设置入口）：服务端口、token（掩码显示）、重放演示、WSL 启动、授权范围编辑、武器库勾选、大屏低动效。
- **启动服务后不自动打开任何页面**（D7）：已移除「启动后自动打开大屏」选项与自动跳转代码（C# 与 Python 两版启动器一致）；快捷入口里保留「打开态势台 / 打开大屏（kiosk）」。
- 写 `config.json` 后 `POST /reload`（新增）或服务端文件监听热加载；标出「需重启」项（端口、绑定地址）。
- 环境检测新增 **本地智能体**：
  - Hermes：`state.db` 路径存在（`HERMES_STATE_DB` → `%LOCALAPPDATA%\hermes\state.db` → `~/.hermes/`）+ 最近 N 分钟有会话（只查存在性/时间，不读内容）；
  - Claude Code / Codex CLI：在 PATH 中可执行；
  - mirror 进程是否在跑。
  - 失败时直接给对应接管命令。
- 保持：普通 900×680 窗口形态、一键启动/停止、运行日志、快捷入口（态势台/大屏/导出/自检/数据目录）。

## 11. 授权范围

- 写入口：启动器 + 本机 CLI（`/scope` 仍然存在，但需带 `X-Sentinel-Client: launcher` 之类的来源标记或直接由启动器调用；同样受 `guard_write` 约束）。
- 态势台 / 大屏：只读指示；取消编辑。
- 每次变更写 `source=human, kind=config, action=scope_change`，带 `before/after`。

## 12. 迁移顺序（Go 重写不丢资产）

| 阶段 | 内容 | 验收 |
|---|---|---|
| P0 | 把 `SECURITY.md` 回归清单脚本化 → `tests/security_regression.py`（**已完成**：无 token + 有 token 两个临时实例，19 项，对 v1 全绿） | 脚本全绿；Go 版落地后同一脚本对 Go 跑通 |
| P1 | 冻结事件契约 v2 + GeoIP 富化（**已完成**：`contract_v2.py` / `geoip.py` / `bus.py` 接入 / `assets/geo/`） | 演示剧本 192.0.2.0/24 走 fallback 靶场点；公网 IP 到省市；`tests/test_p1_geo.py` 26/26 |
| P2 | Go 服务：SSE 增量、`guard_write` 等价实现、`/weapons`、`/reload`、`/pause`（**已完成**：`server-go/` → `rangesentinel-go.exe`） | P0 回归脚本对 Go 19/19；`tests/parity_state.py` 对拍 `/state`+`/export` 一致 |
| P3 | 前端重排：地图 + 无边框 + 泳道回放 + 终端/对话/武器库/学习卡（**已完成**：`dashboard.html` v2，旧版留 `dashboard-v1.html`） | 浏览器实跑无 JS 报错；`tests/test_p3_frontend.py` 4/4 |
| P4 | 启动器：设置页、本地智能体检测、武器库勾选（**已完成**：`launcher-cs/SettingsForm.cs` + `MainForm.cs` 待写范围/设置；D8 后已去内核选项，见 §19） | 构建通过（0 警告 0 错误）；`RangeSentinel.exe` 输出到根目录 |
| P5 | 文档更新：README / ONBOARD / SECURITY（新增执行面与脱敏说明） | 新人按 ONBOARD 能 5 分钟跑起来 |

## 13. 残留风险 / 待确认

1. `100000_JD` 只是九段线示意，若对外展示需确认审图号与底图来源。
2. 武器库勾选等高危预授权需要人工确认；勾选状态是 local 文件，同机进程可改（与 v1 同一边界）。
3. `tmux pipe-pane` 依赖 Kali 侧 tmux 常驻；非 tmux 场景需回退 `script`/asciinema 录制，采集可靠性需实机验证。
4. ip2region 需随包分发 xdb（约十几 MB），二进制体积会上升。
5. 完整国界 GeoJSON 582 KB，`go:embed` 后体积可接受；放大时省级边界简化可能导致渲染锯齿，需实机看效果。

---

## 14. 实战模式（真实授权项目）

系统要进真实项目，和靶场/演练的差别不在界面，而在**授权、数据、失控防护、证据**四件事。v2 增加「模式」开关：`mode = lab | engagement`（启动器选，写进 `config.json` 与 `/engagement` 事件）。

### 14.1 授权与 RoE（最优先）

- 新增结构化 RoE 事件 `engagement_brief`（`source=human, kind=config`），字段：项目/客户名、engagement id、授权书路径 + `sha256`、allow（CIDR/域名/通配）、exclude、**时间窗** `window: {start, end}`、允许测试类别（禁 DoS / 禁社工 / 禁物理…）、速率上限、停止条件、紧急联系人、报告接收人。
- 保留 v1 的 `scope` 文本语法（`!` 排除），但**排除项是硬排除**；时间窗外的事件与执行一律拒绝并记 `kind=alert`。
- 越界两档：`lab` 扣分+告警；`engagement` **拒绝入流/拒绝执行**，同时记告警事件（说明谁、何时、打了哪个越界目标）。
- 新发现资产（子域/新 IP）默认标 `unknown`，**不测试**，等人在启动器里划入范围；面板只读展示三种状态 in-scope / out-of-scope / unknown。
- 时间窗到点自动进入暂停（同 §14.5 kill switch），不依赖人记得点。

### 14.2 数据敏感（默认开启，服务端做）

- **入流即脱敏**：脱敏在服务端 `/events` 入库前执行，而不是只有前端显示层。覆盖 `password|passwd|pwd`、`token`、`api[_-]?key`、`Cookie`、`Authorization:`、`-----BEGIN .* PRIVATE KEY`、`flag{...}`、`SENTINEL_TOKEN`；同时作用于 `evidence`、`summary` 与终端回显块。
- **项目隔离**：`engagement` 模式下数据落 `data/<engagement_id>/events.jsonl`，启动器新建/切换项目；跨项目不混数据、不共用端口。`lab` 模式保持 `data/<port>/`。
- **报告两版**：`/export?view=client`（脱敏，去掉内部命令与工具细节）与 `view=internal`（完整证据链）。
- **保留策略**：`events.jsonl` 默认保留期（如 90 天）与手动归档；导出文件提示敏感，不随手上传聊天工具。

### 14.3 证据链

- 可选开启 **hash chain**：每条事件带 `prev_hash`（`sha256(prev_event_json)`），`events.jsonl` 任何删改/插入可被 `tests/verify_chain.py` 检出；报告附事件段起止 hash 与生成时间。
- 每条 confirmed 发现必须挂 `evidence.request/response`、时间、actor、武器/命令；导出前校验「无证据的 confirmed」并提示（沿用 v1 规范：confirmed 必须有证据）。
- 发现聚合：同一 `target + action` 的多次 confirmed 合并为一条发现入报告，保留最早/最晚时间与全部证据引用。
- 报告补 CWE/CVSS/ATT&CK、复现步骤、影响、修复建议、检测映射（v1 `/export` 已有骨架，v2 补字段）。

### 14.4 资产模型（真实网络）

- 域名 → 多 A / CNAME 展开成资产；识别 CDN/云 WAF 边缘 IP（CNAME 指向已知 CDN 域）时**标为边缘节点，不当作源站打点**，GeoIP 处注明「边缘节点地理，非源站位置」。
- 地图上「目标点」与「攻击源点」分开图层；实战里 GeoIP 只用于**我方视角的位置参考**，不输出对目标/第三方的归因结论。
- 目标条目仍按 v1 的 `actor/target` 去重与 `layer` 分层；`ip` 字段允许域名，`in_scope` 判定沿用 `_in_scope`（IP 优先，其次 host）。

### 14.5 Agent 失控防护（实战必需）

- **kill switch**：`POST /pause` / `POST /resume`（`guard_write` + 写 `kind=config` 事件）。暂停期间：拒绝一切带 `weapon` 的事件、拒绝自动批准门禁、拒绝新武器清单下发；界面顶部常驻「已暂停」指示（只读）。启动器有物理按钮，快捷键也可。
- **实战模式预授权收紧**：`medium` / `high` 风险武器即使勾选也必须逐次门禁（`lab` 模式保留一次性预授权）。
- **速率与并发上限**：武器条目带 `rate_per_min`、`max_concurrent`，服务端计数，超限拒绝并记事件；`engagement` 模式默认低速率。
- **人机共存的终端流**：`terminal.actor = agent | human`，人的手工命令也入流但不计 Agent 分；终端回显块带 actor 标签。
- **输入健壮性**（P0 测试发现）：`/gates/request` 等接口传非对象 `target`（字符串）会抛 `AttributeError`，连接被直接断开且无任何响应（实测 `RemoteDisconnected`，调用方只能等到超时）。v2 统一 `normalize_target()`：非对象 → 400 或包成 `{id: str}`，绝不无响应断连。Agent 工具链上一条脏数据不能拖垮事件流。

### 14.6 系统自身加固（在 v1 基础上补）

- 新增写入口全部进 `guard_write` 并补进 `tests/security_regression.py`：`/weapons/{id}/enabled`、`/reload`、`/pause`、`/resume`、`/engagement`。
- **`engagement` 模式强制 token**：启动器首次进入实战模式生成随机 token（存本地凭据文件，界面掩码显示，不写日志）；无 token 时服务拒绝以 `mode=engagement` 启动，比 v1「非回环才拒」更严。
- 前端全部 `textContent`（终端、证据、对话）；离线可用（已确认 `dashboard.html` 无 CDN 引用，仅 SVG 命名空间）。
- 依赖完整性：`ip2region.xdb`、`china_full.json` 发布时记录 `sha256`，启动器环境检查一项校验。
- 新增 `/engagement` 信息进 `/state`（模式、项目、时间窗、暂停状态、token 是否启用），面板只读展示。

### 14.7 回归脚本

- P0 脚本已覆盖无 token 实例 10 项 + 有 token 实例 9 项 = **19/19 通过**（见 `tests/security_regression.py`）。
- 新增实战项在 P2 加入：`engagement` 模式无 token 拒绝启动、时间窗外执行被拒、暂停期间武器事件被拒、非对象 target 返回 400 而非断开连接、越界事件拒绝入流。

---

## 15. P1 交付记录（2026-12-14）

**新增文件**
- `geoip.py` —— 离线 GeoIP 富化（纯标准库）：xdb v4 读取器、`parse_region`（兼容新旧两种 ip2region 文本格式）、`GeoEnricher.enrich(ip, role)`；解析顺序 fixture → 私网/回环/RFC5737/invalid → ip2region → 省市中心 + 确定性抖动；境外 IP 只到国家级（不编坐标）。
- `contract_v2.py` —— 事件契约 v2 冻结：`normalize_target / normalize_actor / normalize_event`（字符串 target 自动包成对象；`source_trust` 默认映射 agent→agent_claim、human→human、platform/ids 同名；未知字段保留）。
- `assets/geo/` —— `ip2region_v4.xdb`（11.1 MB）、`china_full.json`（35 feature，含 `100000_JD`）、`cities.json`（475 个省/市/区中心点）、`SOURCES.md`（来源/许可/sha256）。
- `tests/test_p1_geo.py` —— 26 项：region 解析、xdb、fallback（私网/RFC5737/ipv6/invalid）、省市坐标与精度、抖动确定性、fixture ip/cidr/fallback 覆盖与热重载、契约归一化、Bus 落盘/回放/快照 `node.geo`。

**`bus.py` 改动**
- `Bus(root, geo=None)`；`append()` 先 `normalize_event`，再给 `target.ip` 富化（写入顶层 `geo`），`actor.ip` 富化写 `actor_geo`；调用方已带 `geo` 时**不覆盖**（回放/导入稳定）。
- SQLite 的 `meta` 列承载 `geo / actor_geo / source_trust`；`_event_public` 暴露顶层 `geo / actor_geo / source_trust`；节点 `geo` 从 `{lat, lon}` 扩为完整快照（`province / city / adcode / precision / source`）。
- 富化任何异常都吞掉，不阻断事实入流。

**验证**
- `python -m unittest discover -s tests -p 'test_p1_geo.py'` → 26/26 OK
- `python tests/security_regression.py` → 19/19 通过（v1 安全回归未回归）
- 冒烟（`--demo --port 8911`）：22 条事件 17 条带 geo；`192.0.2.20` → fallback `靶场/本地`；注入 `183.60.82.98` → 广东省/广州市 (113.30, 23.11) adcode 440000 precision=city；`actor 114.114.114.114` → 江苏省/南京市；`/state` 的 node 带完整 geo。

**geo.jsonl fixture 示例**（放 `data/<端口>/geo.jsonl`，改文件自动热重载，无需重启）
```jsonl
{"ip":"203.0.113.7","province":"四川省","city":"成都市","lon":104.06,"lat":30.57,"label":"客户A出口"}
{"cidr":"198.51.100.0/24","province":"广东省","label":"客户B段"}
{"fallback":true,"lon":117.2,"lat":39.1,"label":"靶场A"}
```
`fallback:true` 行改的是「私网/RFC5737 目标统一落点」的坐标与标签；只给省市名时自动用边界中心补坐标与 adcode。

**启动器 D7 改动**
- C# 与 Python 两版已移除「启动后自动打开大屏」选项与自动跳转；启动即只起服务，日志提示去「快捷入口」手动打开。
- C# 重新构建通过；根目录 `RangeSentinel.exe` 正被运行中的启动器占用未能覆盖，新 exe 在 `launcher-cs/bin/Release/net48/RangeSentinel.Launcher.exe`（关掉旧窗口后复制覆盖即可）。

---

## 16. P2 交付记录（2026-12-14）

**工具链**：本机无 Go，已装 **go1.27.5** 到 `C:\Users\95451\tools\go\bin\go.exe`（zip 解压，未改系统 PATH；构建时 `export PATH="/c/Users/95451/tools/go/bin:$PATH"`）。

**源码 `server-go/`**（纯标准库，无第三方依赖；`go build -o rangesentinel-go.exe .` 产出 10.8 MB 单 exe）

| 文件 | 内容 |
|---|---|
| `main.go` | flags（`--port/--host/--gate-ttl/--keep/--root/--allow-insecure-bind/-v`）、env（`SENTINEL_TOKEN/MAX_BODY/ALLOW_HOSTS`）、root 探测、门禁 TTL 循环 |
| `http.go` | 路由 + `guardHeaders/guardWrite`（Host 白名单、Content-Type json、Origin/Sec-Fetch-Site 同源、`hmac.Equal` token）、413 体积上限、SSE（`event: state` → `event: delta` + 15s ping）、`/gates/wait` 长轮询、停止接口仅回环、`/hook` 归类 |
| `store.go` | jsonl 追加（fsync）+ 内存行 + 订阅广播 + scope 解析 + `paused` |
| `projection.go` | `snapshot()`：nodes/edges/gates/scope/score/alerts/timeline/radar/counters/meta + `runtime{paused,mode}`；`diffState` |
| `geo.go` | xdb v4 读取器、`parseRegion`（新旧格式）、`geoEnricher`（fixture 热重载/私网 RFC5737 fallback/省市中心+抖动），与 `geoip.py` 逐字段对齐 |
| `contract.go` | 事件契约 v2 归一化（字符串 target → 对象、`source_trust` 默认映射、未知字段保留） |
| `weapons.go` | `weapons.json` 读写；`auto=true` 才出现在 `GET /weapons?enabled=1` |
| `hook.go` | `classifyTool / pickTarget / truncateRunes`（对齐 agent_watch） |
| `report.go` | `/export` Markdown（与 v1 输出一致） |

**新增接口（v2）**：`GET /weapons[?enabled=1]`；`POST /weapons/{id}/enabled {"enabled":bool}`（改 `weapons.json` + 写 `kind=config` 事件）；`POST /pause` `/resume`（暂停期间带 `weapon` 的事件返回 423）；`POST /reload`；`/state` 增加 `runtime{paused,mode}`。

**未迁（留在 Python 版）**：`/connectors*`（Go 返回空列表）、`/demo/restart`（501，演示重放走 `server.py --demo`）。前端重排是 P3。

**武器库初版**：`weapons.json` 4 条（nmap/curl 低危默认勾选；sqlmap/hydra 高危默认不勾选）——勾选 = Agent 可用白名单。

**验证（全部实跑）**
- `tests/test_p2_go.py`：7/7（武器库列表/过滤、勾选落盘+config 事件、404/400、暂停 423 与恢复、新写入口 415/403、reload、SSE state→delta）
- `tests/security_regression.py`：Python 19/19，`--bin rangesentinel-go.exe` 19/19
- `tests/parity_state.py`：同 17 条事件 + 2 门禁 + 1 批准喂两个服务，`/state` 与 `/export` 归一化后**全部字段相等**
- `tests/test_p1_geo.py`：26/26（未回归）

**踩坑记录**
- Python 版 `server.py` 自启的 connectors（agent_watch / watch_jsonl）是子进程，只 terminate 父进程会留下孤儿，之后端口复用时会往新实例灌事件 → 测试脚本改用 `taskkill /F /T /PID` 杀进程树，并已清理历史孤儿。
- Go 侧 `ip2region` 文本格式为 `国家|省份|城市|ISP|国家码`；`netip.Addr.IsPrivate()` 不含 RFC5737，需显式判断；`eventPublic` 需要把 `geo/source_trust` 合并进 `meta` 才能与 v1 输出逐字段一致。

---

## 17. P3 交付记录（2026-12-14）

**产物**：`dashboard.html`（v2，单文件，含全部 CSS/JS；旧版留 `dashboard-v1.html`）；`assets/geo/china_geo.js`（205 KB，12,221 点，34 省 + 九段线）。

**后端配合改动**
- Go：`GET /state?until=N`（只投影 `seq<=N` 的事件，用于回放游标）；`GET /assets/*`（白名单 `.js/.json/.png/.ico/.svg/.css`，禁 `..`/反斜杠，前缀校验）。
- Python：同样加 `GET /assets/*`（白名单 + `normpath` 前缀校验），其余不动。

**前端结构（按设计稿 §6）**
- 顶栏：标题 · 比分 · 攻防维度条（12 根）· 源筛选 · 时钟 · 状态（实时/已暂停/回放 seq）· **只读**范围 chip（无编辑入口，无设置按钮）
- 左列：探测雷达 PPI（沿用 v1 算法）+ 比分四格 + 攻防维度列表（12 条）
- 中间：**中国地图**（主图 lon 73–136 / lat 17.5–54.5 等距圆柱 + cos35° 校正；南海诸岛与九段线画在右下附图框；省界按落点/越界着色；目标点按 adcode 聚合、越界红圈；攻击源橙色菱形；事件有 `geo`+`actor_geo` 时画贝塞尔飞线 + 流光；hover 提示、点击开事件抽屉）
- 右列：Agent 工作日志（来源可信度徽标、kind 标签、geo 城市、目标、搜索、源筛选、新→旧、外部主体 detect 行高亮）
- 泳道：`攻防`（攻击类 + detect 竖线）· 5 个 phase · `Agent 任务`，按时间均分定位；底部 range 游标 → `onScrub` → `GET /state?until=N`（120 ms 防抖），回放模式忽略 SSE delta，`回到实时` 恢复；服务不支持 until 时（Python 版）toast 并自动回实时
- 折叠区 Tab：`Kali 终端`（`kind=terminal` 或带 `terminal` 字段；剥离 ANSI、客户端二次脱敏、`esc()` 全转义、只读）· `Agent 对话`（`source_trust=agent_claim`）· `武器库`（`/weapons` 只读列表 + 勾选态）· `学习卡`（按工具聚合命令示例/输出/映射/看什么，支持导出 `.md`）
- 无边框：panel 仅圆角渐变底 + 细分隔线；kiosk 模式沿用 3D 操纵台背景 + 屏保（45s）/Esc 关闭
- 全程无设置/范围写入口；`alertBar` + 日志内 alert 条；critical 新告警触发闪烁

**验证（浏览器实跑 + 自动化）**
- 浏览器（Chromium 1600×900，Go 服务 15 条事件）：`window.__errs=[]`；feed 15 条、维度条 12、泳道 6、地图命中 6 点（目标 4 · 源 2 · 飞线 3）；终端显示 `password=***` 且无明文 `SuperSecret123`；回放 `onScrub(5)` → 5 条事件 + 地图「回放」标注，`backToLive` 恢复 15 条；武器库 4 行、学习卡 8 张、对话 11 条；抽屉可打开；kiosk 模式 `body.kiosk` + `bg3d=block` 正常。
- `tests/test_p3_frontend.py` 4/4：dashboard 无 settings/scope 写入口且含地图脚本；`/assets/geo/china_geo.js` 200、`/assets/../config.json` 404；Go `/state?until=2` 只返回 seq 1..2 且计数=2；`/state` 事件带 geo（广州/广东省）。
- 回归：P1 26/26、P2 7/7、安全回归 Python 19/19 + Go 19/19、对拍一致。
- 截图不入库：开发过程截图不属于项目资产，`assets/` 只保留 `assets/geo/`（地图与 GeoIP 数据）。

**已知小项（未阻塞）**
- 地图在宽屏下按高度适配，左右留白偏多（可后续加“适应宽度”缩放档）。
- 前端把 `terminal`/`agent_claim` 事件直接展示；真正的 Kali 终端回显采集（tmux pipe-pane / mirror）与脱敏入库（服务端）属于下一步数据接入，未做时终端页显示空态提示。

---

## 18. P4 交付记录（2026-12-14）

**C# 启动器（`launcher-cs/`，v1.2，构建通过；根目录 `RangeSentinel.exe` 已更新）**
- 新增 `SettingsForm.cs`（唯一设置入口，模态对话框）：服务端口、**服务内核**（Python / Go 单选，Go 不可用则置灰）、首次重放演示、WSL 启动、**授权范围**（textarea，在线即 `POST /scope`，离线写 `pending_scope` 启动后自动下发）、**武器库**（CheckedListBox 读 `weapons.json`，改 `auto` 落盘并在服务在线时 `POST /weapons/{id}/enabled`）、**接入 connectors**（CheckedListBox 读写 `config.json` 的 `enabled`，Python 版下次启动生效）。
- 配置存 `launcher.json`（port / kernel / demo / wsl / pending_scope）；`--port` 显式传入时优先于存档。
- 「快捷入口」新增「⚙ 设置（唯一入口）」按钮；`MainForm` 增加 `LoadLauncherSettings / OpenSettings / PushPendingScope / DetectLocalAgent / FindInPath`。
- **环境检查新增两项**：
  - `服务内核`：`Go 版（rangesentinel-go.exe）` / `Python 版（server.py）· 检测到 Go 版可切换（设置）` / 选了 Go 但缺 exe → 警告并回退。
  - `本地智能体`：Hermes `state.db`（存在 + 最近活动时间，不读内容）→ Good；否则 PATH 里 `claude` / `codex` → Good；都没有 → Info「未检测到（可选…）」。
- `StartServer` 内核选择：`kernel=go` 且有 exe 且非 WSL 且不需要演示 → 直接起 `rangesentinel-go.exe --port N --root <root>`；需要演示或 WSL → 自动回退 Python 并写日志说明。服务就绪后自动 `PushPendingScope()`。
- 环境检查区加高容纳 8 项（Python / WSL Kali / 端口 / 数据目录 / 服务文件 / 服务内核 / 本地智能体 / 授权范围）；`--shot` 非 autostart 延迟 2.2s → 4.2s（等异步检查完成）；新增 `RS_SHOT_SETTINGS=1` 调试开关用于截设置窗口。

**Python 版启动器（`launcher.py`，降级形态）**
- 环境检查新增 `本地智能体`（`local_agent_check()`：Hermes 会话库存在+最近活动 / claude·codex CLI / 未检测到）与 `服务内核`（是否发现 Go exe）。设置窗口暂只在 C# 启动器里提供（文档已注明）。

**前端小补**
- 大屏低动效：`?lowfx=1` → `body.lowfx` 隐藏 3D 背景、关闭淡入动画（`dashboard.html` / `dashboard-v2.html` 同步）。

**验证**
- `dotnet build -c Release` 0 警告 0 错误；`RangeSentinel.exe --shot` 截图显示 8 项检查（服务内核「Python 版 · 检测到 Go 版可切换（设置）」、本地智能体「Hermes 会话库（最近活动 0 分钟前）」）与 6 个快捷按钮；`RS_SHOT_SETTINGS=1 --shot` 截到设置窗口：端口 / 内核单选（Go 可选）/ 演示 / WSL / 授权范围 / 武器库 4 条（低危已勾、高危未勾）/ 接入 5 条 / 保存·取消。
- 回归：`tests/test_p3_frontend.py` 4/4（dashboard 无设置/范围写入口）；其他测试未受影响。

**遗留 / 下一步**
- P5 文档收尾（SECURITY.md 需补 v2 新写入口 `/weapons/{id}/enabled`、`/pause` `/resume`、`/reload`、`/assets/` 的边界说明）；Kali 终端回显采集（tmux pipe-pane）与服务端入库脱敏尚未实现；connectors / 演示重放仍在 Python 版。
- 启动器「设置」改动端口需下次启动启动器生效（对话框提示已写明）。


---

## 19. 全 Go 收口（D8，2026-12-14）

**目标**：用户反馈设置里同时出现「Python 版 / Go 版」像半成品 → 统一为 Go 单实现，设置窗口不再提 Python。

**Go 服务新增（`server-go/`，新增依赖 `modernc.org/sqlite v1.64.0`，纯 Go 无 CGO；exe 10.8 MB → 18.1 MB）**
- `demo.go`：`scenario.py` 的 Go 版（`--demo` / `--speed` / `POST /demo/restart`）。剧本 22 步含门禁 `g-1`：等待 `gate_approved|gate_denied`，未批则 `abort_branch` + 报告，批准则走 `cred_login → bola_order_read → db_read_via_app → report_emit`。
- `connectors.go`：5 个原生 in-process connectors，读 `config.json` 的 `connectors` 段（与 v1 格式兼容）：
  | id | 行为 |
  |---|---|
  | `agent_watch` | 只读 SQLite 打开 Hermes `state.db`（`mode=ro`），`tool_calls` → call 事件（intent 新鲜度 180s、`classifyTool/pickTarget` 复用 hook.go），`role=tool` → result 事件；`backfill` / `follow` 同 v1 |
  | `agent_jsonl` | tail 文件（只消费完整行、轮转检测）；`claude` 格式（text→intent、tool_use→call、tool_result→result）与 `jsonl` 通用映射 |
  | `suricata` | tail eve.jsonl，alert（及 with_flow 时 flow/http）→ `source=ids, kind=detect`；`mine` 命中 → inbound/boundary；`gain:T1190`、`tool_hint` |
  | `ctfd` | 轮询 `/api/v1/scoreboard`，变化才发 `scoreboard` 事件（`meta.mine/pos/score/teams`） |
  | `generic` | 轮询 `{events:[...]}` / 列表，归一化 + sha1 去重 |
  接口：`GET /connectors`（running/since/config 打码/logs 最近 12 行）、`GET /connectors/{id}/logs`、`POST /connectors/{id}`（`{config,enabled}`）、`POST /connectors/{id}/stop`；`POST /reload` 现在同时重载 weapons/geo/config 并按 `enabled` 启停连接器；启动时 `autostart()`。

**启动器（`launcher-cs/`，v1.2 重建，根目录 exe 已更新）**
- `SettingsForm` 重写：去掉「服务内核（Python/Go）」单选与「在 WSL 里启动」；演示文案改为「首次启动重放演示（192.0.2.0/24 剧本）」；保存时 connectors 改动在线自动 `POST /reload`；提示文案不再提 Python。
- `MainForm`：`StartServer` 永远起 `rangesentinel-go.exe --port N --root <root> [--demo]`（缺 exe 直接报错退出）；删除 WSL/Python 分支与 `_kernel/_cbWsl` 可选框；环境检查改为：服务内核（Go 版 exe）、WSL Kali（工具环境）、端口、数据目录、本地智能体、授权范围；「运行自检」改为 HTTP 自检（health/scope/connectors/weapons/geo/地图数据），不再调用 `doctor.py`。

**文档**：README / ONBOARD 改为单一 Go 路径；Python 文件（`server.py` / `connectors.py` / `agent_watch.py` / `watch_jsonl.py` / `adapters/*` / `launcher.py` / `doctor.py`）标注为「对拍基线 / 遗留」，产品不依赖。

**验证（实跑）**
- `tests/test_p4_go_native.py` 8/8：演示到门禁停住→批准→走完链路→`/export` 含已确认发现；`/demo/restart` 重置重放；generic 去重+新事件；ctfd token 打码 + `meta.mine`；claude JSONL call/result 两条；suricata inbound/boundary；`/reload` 按 config 启停。
- 回归：P1 26/26、P2 7/7、P3 4/4、安全回归 Go 19/19 + Python 19/19、对拍一致。
- 实机：`--demo --speed 15` 在根目录起服务，`agent_watch` 连上真实 Hermes state.db 出事件、`suricata` 读 `data/sample_eve.jsonl` 出 `ids_942100/ids_2001219`、`agent_jsonl` 读 `data/sample_claude.jsonl` 出 `Bash/write_file/terminal`。
