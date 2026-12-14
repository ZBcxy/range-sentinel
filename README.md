# Range Sentinel

靶场态势平台 + Agent 执行链路可视化。**单一 Go 服务**（`rangesentinel-go.exe`：事件流 / SSE / 离线 GeoIP / 武器库 / 演示重放 / 内置 connectors）+ **WinForms 启动器**（`RangeSentinel.exe`，唯一设置入口）+ **单文件态势台**（`dashboard.html`）。运行不需要 Python、Docker、Node、数据库；仓库 `master` 只含 Go（`server-go/`）/ C#（`launcher-cs/`）/ HTML（`dashboard.html`）/ Shell，旧的 Python 对拍基线在 `baseline-py` 分支存档。

- 仓库：<https://gitee.com/gushangquan/range-sentinel>（MIT License，见 [`LICENSE`](LICENSE)）
- 五分钟启动 + 三种智能体接法 + 自检：[`ONBOARD.md`](ONBOARD.md)
- 安全自审与残余风险：[`SECURITY.md`](SECURITY.md) ｜ 设计记录与决策：[`DESIGN-v2.md`](DESIGN-v2.md)

**核心原则：`events.jsonl` 是唯一事实源。** SQLite 只是投影缓存，删掉可从 jsonl 完整重建；态势台、大屏、报告读同一份数据 —— 不为展示另造数字。

## 目录里有什么

| 路径 | 说明 |
|---|---|
| `RangeSentinel.exe` | WinForms 启动器（900×680 普通窗口，.NET Framework 4.8，Win10 1903+ / Win11 自带运行时）；**唯一设置入口**；源码在 `launcher-cs/` |
| `rangesentinel-go.exe` | 服务本体（纯 Go 标准库 + `modernc.org/sqlite`，无 CGO）；源码在 `server-go/` |
| `dashboard.html` | 态势台 v2（单文件，无外部依赖） |
| `assets/geo/` | `ip2region_v4.xdb` 离线 GeoIP、`china_full.json` 完整国界、`cities.json` 省市中心点、`SOURCES.md` |
| `weapons.json` · `references/` | 武器库 25 条 · 20 个工具学习文档 |
| `config.json` · `launcher.json` · `weapons.json` | 接入配置 · 启动器本地设置（不入库）· 武器库 |
| `data/<port>/` | 事件日志 `events.jsonl` 与投影缓存（每端口独立） |
| `server-go/*_test.go` | Go 回归测试（`cd server-go && go test ./...`，见「测试」） |
| `sentinel.sh` | Kali 终端接入选配脚本（纯 bash + curl + jq） |

> 开发过程中的截图不属于项目资产，不入库：`assets/` 只保留 `assets/geo/`。
>
> 旧的 Python 对拍基线（`server.py` / `connectors.py` / `agent_watch.py` / `adapters/` / 旧 Python 测试）保留在 `baseline-py` 分支，仅作历史存档与对拍参考，`master` 不使用。

## 运行

### 启动器（推荐）

双击目录里的 `RangeSentinel.exe` —— 900×680 的普通小窗：

- 顶部：状态（`● 运行中 · 事件 N`）
- 左侧：**一键启动 / 停止** + 环境检查清单（服务内核 / WSL Kali / 端口 / 数据目录 / 授权范围 / **本地智能体**）+ 运行日志
- 右侧：**⚙ 设置（唯一入口）** + 快捷入口（打开态势台 / 打开大屏（kiosk） / 导出报告 / 自检 / 数据目录）
- 启动服务后**不会自动打开任何页面**，需要时自己点「打开态势台」或「打开大屏」
- 本地智能体检测只读存在性与最近活动时间（Hermes 会话库 / `claude` / `codex` CLI），**不读内容**

**⚙ 设置（态势台和大屏里没有设置按钮，只读）** 里改这些：

| 区块 | 内容 | 保存后 |
|---|---|---|
| 服务端口 | 写入 `launcher.json`，下次启动启动器生效 | `data/<端口>` |
| 演示重放 | 首次启动重放 `192.0.2.0/24` 剧本 | `launcher.json` |
| 授权范围 | CIDR / IP / 域名，`!` 排除；写入事件流（`POST /scope`） | 服务在跑立即生效 |
| 武器库 | 逐条勾选（= 允许 Agent 自动使用）；`weapons.json` 的 `auto` 字段 | 服务在跑立即下发 |
| 接入 connectors | `agent_watch` / `agent_jsonl` / `ctfd` / `suricata` / `generic` 勾选 | 写 `config.json`，服务在跑 `/reload` |

命令行参数：`--port 8790`、`--autostart`（开窗即启动）、`--shot a.png`（截图后退出）。

### 命令行

```bash
rangesentinel-go.exe --port 8787 --demo            # 启动并重放演示剧本
rangesentinel-go.exe --port 8787                   # 空盘，等接入喂事件
rangesentinel-go.exe --port 8787 --demo --speed 2  # 演示加速（也可 POST /demo/restart）
```

打开 <http://127.0.0.1:8787/> ；停止服务用 `POST /shutdown`（仅回环）。

服务本体重建：`cd server-go && go build -o ../rangesentinel-go.exe .`
启动器重建：`cd launcher-cs && dotnet build -c Release`（产物复制为根目录 `RangeSentinel.exe`）。

## 态势台 v2 布局

- **顶栏**：全局比分 + 攻防维度条、事件来源筛选、时钟 / 模式（实时 / 回放）、连接状态、只读范围指示（`范围内 / 未设范围`）
- **左列**：探测雷达（PPI，按信任层 4 环）+ 比分 / 攻防维度列表
- **中列（最大块）**：**中国地图**（完整国界 + 南海诸岛附图）—— 后端解析出的 IP 按 `meta.geo` 落到省市，动态飞线
- **右列**：Agent 工作日志（流式滚动、搜索 / 过滤、告警高亮、来源可信度）
- **底部泳道**：攻击链 / 攻防阶段 / Agent 任务时间线（与日志、飞线联动）；拖动游标回放，走 `GET /state?until=N`
- **标签页**：`Kali 终端`（只读）· `Agent 对话` · `武器库` · `学习卡`
- **视觉**：所有模块**无边框**、与动态背景融合；普通模式 2D；kiosk 大屏启用 3D 背景（`?lowfx=1` 关动效）

**大屏模式**：点启动器「快捷入口 → 打开大屏（kiosk）」—— 浏览器 app 模式打开（独立 profile，`?kiosk=1`），无地址栏、无标签页；`Alt+F4` 退出；45 秒无操作进屏保，投屏保密加 `&noattract=1`。

### 三个标签页的区别

| 标签页 | 展示什么 | 说明 |
|---|---|---|
| **Kali 终端**（只读，无输入框） | Agent 在 Kali 终端敲的**命令与回显** | 取两类事件：`kind=terminal`（带 `terminal.cmd/output`）与 exec 类工具调用（`meta.tool` 为 bash/shell/terminal/exec/command/process_manage/browser_exec 且带 `evidence`）。最近 60 条；输出脱敏（password/token/cookie/flag/私钥） |
| **Agent 对话** | Agent 面向**人**说的语言（`summary` / 意图摘要） | 例如「先确认 web-01 的 22/80 端口，再决定打哪条链」；不是工具输出 |
| **武器库** | 25 条工具的列表 + 勾选 | 只读；勾选语义 = 允许 Agent 自动使用；在启动器设置里改 |
| **学习卡** | 按 `meta.tool` 聚合本次启动用过的工具 | 次数、命令示例、输出摘录、映射（CWE / ATT&CK）、怎么看出问题；可下载 `learn-cards.md` |

## 离线 GeoIP

- 数据：`assets/geo/ip2region_v4.xdb`（Apache-2.0，11.1 MB）+ `cities.json`（475 条省市/区中心点）+ 可选 `geo.jsonl` fixture（`{"ip":..}` / `{"cidr":..}` / `{"fallback":true,"lon":..,"lat":..,"label":..}`）
- 顺序：fixture → 私网 / 回环 / RFC5737 / 非法（fallback `lon 104.0, lat 35.0`，label「靶场/本地」，带 `reason`）→ ip2region
- 精度：国内到**市**（带 `adcode`，用省市中心点 + 确定性抖动避免重叠）；境外只到**国家**
- Geo 是派生数据：解析结果写进 `meta.geo` / `meta.actor_geo` 并随 `events.jsonl` 落盘，回放不漂移
- **不调用任何在线 GeoIP API**；**不用 Redis**（xdb 本地内存查表，无缓存需求）；**不用 WebSocket**（终端只读，SSE 足够）

`geo` 字段形态：

```json
{"ip":"183.60.82.98","country":"中国","province":"广东省","city":"广州市","adcode":440000,
 "lon":113.2962,"lat":23.1093,"precision":"city","source":"ip2region","approx":true,"role":"target"}
```

## 武器库（`weapons.json`，人机共享）

勾选 = **允许 Agent 自动使用**；未勾选的不下发。低危默认勾选（`auto=true`），medium / high 默认不勾选并带限流（`rate_per_min` / `max_concurrent`）与 `note`。

| 分组 | 条目 |
|---|---|
| 侦察（11） | nmap 端口 / nmap 版本、curl 响应头、whatweb、dig、whois、subfinder、ffuf 目录、gobuster 子域、nuclei 模板、nikto |
| 验证（4） | curl 方法/状态码、curl 响应时间基线、sqlmap（`--level 1 --risk 1`，不 dump）、dalfox XSS |
| 横向/提权（4） | hydra SSH（`-t 2 -f`）、ssh 远程命令、impacket psexec、chisel SOCKS 隧道 |
| 数据访问（3） | curl BOLA 只读探测、sqlite3 `-readonly`、grep 凭证标记 |
| 证据/记录（3） | jq 字段提取、sha256sum 证据哈希、curl 保存最小证据文件 |

共 25 条：low 13 / medium 7 / high 5；`auto=true` 13 条。每条字段：`id` `name` `tool` `cmd_template`（参数化，禁止自由 shell 拼接）`params` `risk` `maps{cwe,attack}` `layer` `auto` `docs`（`references/<tool>.md`）`note` `rate_per_min` `max_concurrent`。

- `references/*.md`：20 个工具学习文档（用途 / 命令模板 / 怎么读输出看出问题 / 常见坑 / 授权边界）
- 接口：`GET /weapons`（`?enabled=1` 只返回勾选）、`POST /weapons/<id>/enabled`（body `{"enabled":true}`，写事件 `weapon_enable` / `weapon_disable`）

## 事件 schema

```json
{
  "event_id": "e-0008", "seq": 8, "ts": "2026-12-14T01:31:12.481+08:00",
  "source": "agent | platform | ids | human",
  "phase": "recon | analysis | validation | chain | report",
  "actor": {"id": "agent-kali", "label": "Kali Agent", "layer": "attacker"},
  "action": "sqli_boolean", "kind": "recon|exploit|lateral|escalate|access|detect|gate|note|terminal|config",
  "confidence": "confirmed | suspected",
  "target": {"id": "web-01", "label": "web-01", "ip": "192.0.2.20",
             "layer": "service", "service": "nginx + PHP 8.1 :8080"},
  "parent_id": "e-0007",
  "summary": "布尔盲注确认……",
  "evidence": {"request": "...", "response": "...", "note": "..."},
  "gain": ["CWE-89"],
  "meta": {"geo": {}, "actor_geo": {}, "tool": "Bash", "status": "running|done", "category": "security|ops"},
  "gate": {"gate_id": "g-1", "risk": "high", "ask": "...", "status": "pending"}
}
```

节点 = `actor` / `target` 去重；边 = `(actor, target, kind)` 聚合，`confidence` 取强（confirmed 覆盖 suspected）。层 `attacker → boundary → service → data → target` 决定列。

## 雷达公式（可复算，不手填）

攻击势态：

| 轴 | 公式 |
|---|---|
| 资产覆盖 | 已发现 service/data/target 节点数 ÷ 已知资产数(6) |
| 已验证漏洞 | 去重后 confirmed 的 exploit（target,action）÷ 3 |
| 权限深度 | 被 confirmed 边触达的最深层（attacker=1,service=2,data=3,target=4）÷ 4 |
| 边界跨越 | confirmed 且跨层的边数 ÷ 3 |
| 数据可达 | 存在 confirmed 且 target_layer=data 的事件 → 100，否则 0 |
| 链路完整度 | confirmed 的 lateral/access/escalate 目标数 ÷ 计划环节数(4) |

防守可观测性（无 `source=ids` 事件即 0，绝不猜）：

| 轴 | 公式 |
|---|---|
| 战术覆盖 | ids 事件 gain 中 T 编号去重 ÷ 5 |
| 检测命中 | 有 ids 子事件的 confirmed 攻击数 ÷ confirmed 攻击数 |
| 告警时效 | 100 − min(100, 检测−攻击 中位延迟秒 × 6) |
| 证据完整 | 带 evidence.request 的攻击事件 ÷ 攻击事件 |
| 告警纯净 | 100 − 误报数 ÷ 告警数 |
| 复核通过 | confirmed ÷ (confirmed+suspected) |

盲区 = confirmed 攻击事件数 − 告警数（页面直接显示）。雷达环半径是**拓扑跳数**（1–4 跳），不是地理距离。

## 接口

| 方法 | 路径 | 用途 |
|---|---|---|
| GET | `/` | 态势台（`?kiosk=1` 大屏、`?lowfx=1` 关动效、`?noattract=1` 关屏保） |
| GET | `/state` | 投影快照（`?until=N` 回放到第 N 条） |
| GET | `/stream` | SSE，每个事件推一次快照 |
| GET | `/events` · POST `/events` | 事件列表 / 追加（单条或数组） |
| POST | `/hook` · `/hook/tool` | 工具调用钩子（任意语言接入） |
| GET / POST | `/scope` | 读范围 / 写范围（body `{"raw":"192.0.2.0/24, app.demo.cn"}`） |
| GET | `/gates/pending` · `/gates/wait?gate_id=&timeout=` | 待批门禁 / 阻塞等待 |
| POST | `/gates/request` · `/gate/<id>/approve` · `/gate/<id>/deny` | 申请 / 批准 / 拒绝门禁 |
| GET | `/export` | Markdown 报告（范围 / 记分 / 告警 / 目标 / 已确认发现 / 疑似 / 链路） |
| GET | `/score` · `/alerts` | 记分 / 预警 |
| GET | `/weapons` · POST `/weapons/<id>/enabled` | 武器库 / 勾选 |
| POST | `/pause` · `/resume` · `/reload` | 暂停接收 / 恢复 / 按 config 启停 connectors |
| GET | `/connectors` · POST `/connectors/<id>` · POST `/connectors/<id>/stop` · GET `/connectors/<id>/logs` | 接入管理 |
| POST | `/demo/restart` · `/shutdown` · `/kiosk/close` | 重置重放 / 停止服务 / 关大屏 |
| GET | `/health` · `/assets/*` | 存活 / 静态资源（白名单扩展名、禁路径穿越） |

## 接入 connectors（Go 原生，进程内 5 个）

配置在 `config.json`，启动器设置里勾选后保存即生效（服务在跑时 `POST /reload`）：

| id | 接什么 | 说明 |
|---|---|---|
| `agent_watch` | Hermes 会话库 `state.db`（SQLite 只读） | 只读 `tool_calls` 与工具输出，**不读推理、不读用户消息** |
| `agent_jsonl` | Claude Code / 任意 JSONL 会话日志 | `format: claude | jsonl` |
| `ctfd` | CTFd / 攻防平台比分榜 | `meta.mine` 标记我方；token 回传打码 `***` |
| `suricata` | Suricata `eve.json` | `source=ids`，`mine` 填我方 IP |
| `generic` | 任意返回事件数组的 HTTP 接口 | `{"events":[...]}` 或数组，增量去重 |

适配器只做「原始数据 → 事件」，不在适配器里改结论。

## 接 Agent（不绑定 Hermes）

```bash
# 1) 不落盘 / 闭源 / 远程的 Agent：HTTP 钩子，一次一条
curl -s -X POST http://127.0.0.1:8787/hook/tool -H 'Content-Type: application/json' -d '{
  "tool":"Bash","id":"c1","args":{"command":"nmap -sT -p 22 192.0.2.20"},
  "result":"22/tcp open ssh","intent":"先确认 22 端口"}'

# 2) 上报一条完整事实（任意语言）
curl -s -X POST http://127.0.0.1:8787/events -H 'Content-Type: application/json' -d '{
  "source":"agent","action":"sqli_boolean","kind":"exploit","phase":"validation",
  "confidence":"confirmed",
  "target":{"id":"web-01","label":"web-01","ip":"192.0.2.20","layer":"service"},
  "summary":"布尔盲注确认","evidence":{"request":"GET /p?id=1 AND 1=1","response":"4821 vs 0"}
}'

# 3) 高危动作先过门禁，阻塞到人做决定（退出码 0=批准 3=拒绝/超时）
curl -s -X POST http://127.0.0.1:8787/gates/request -H 'Content-Type: application/json'   -d '{"gate_id":"g-3","risk":"high","ask":"是否允许登录 api-01 只读枚举"}'
curl -s "http://127.0.0.1:8787/gates/wait?gate_id=g-3&timeout=300"
```

Hermes / Claude Code 这类有会话落盘的 Agent 不用手工写：启动器设置里勾 `agent_watch` / `agent_jsonl` 即可自动镜像。
Kali 终端侧用 `sentinel.sh`（纯 bash + curl + jq）：`rw <命令>` 包装（命令/回显/退出码/耗时入流，Kali 终端页与学习卡可见）、`sev` 记事实、`sgate` 挂门禁、`sstat` / `sreset` 看状态与重放。

## 授权范围

**入口只在启动器设置里**（态势台 / 大屏顶栏只有只读指示 chip）。填写 → 保存 → 写入事件流（`action=scope_set`），`GET /scope` 可读；越界节点标红、事件流打 ⚠。

| 写法 | 含义 |
|---|---|
| `192.0.2.0/24` | CIDR |
| `192.0.2.10` | 单 IP |
| `10.0.0.1-10.0.0.50` | IP 区间 |
| `app.demo.cn` | 域名（含所有子域） |
| `*.demo.cn` | 通配域名 |
| `!10.0.0.7` | 排除（优先级最高） |

未设置时节点 `in_scope=null`，**不假装合规**（页面显示「⚠ 未设授权范围」）。

## 门禁

`/gates/request` → 人工 `approve` / `deny`；`--gate-ttl 180`（默认）秒没人批按拒绝处理并计入 `gate_timeout` 扣分。演示剧本里门禁 `g-1` 批准后走完 `cred_login → bola_order_read → db_read_via_app → report_emit`，拒绝则 `abort_branch` + 出报告，两条分支都留痕。

## 记分 / 告警

`GET /score`：得分 exploit 100 / lateral 150 / escalate 180 / access 200；`report_emit` +150。扣分：越界 ×300、被检测 ×30、门禁超时 ×100。正确率 = confirmed ÷ (confirmed + suspected)。`meta.category=ops` 与平台节点不计分。

`GET /alerts`：critical `oos`（越界）/ `inbound`（IDS 出现非我方探测我们边界）；warning `detected` / `scope_missing` / `gate_stale`；info `low_accuracy`。「发起反击」只生成一条待批 `gate_request`，系统永远不会自己开火。

## 安全

- 默认只绑 `127.0.0.1`；不要暴露公网（平台本身是高价值目标）
- 写入口统一过 `guard_write()`：`Content-Type`、`Origin`、令牌（`SENTINEL_TOKEN` 走环境变量，不写进配置文件）
- `/assets/*` 白名单扩展名、禁路径穿越
- 事件里不放真实口令；`evidence` 只放最小内容；界面与导出统一脱敏（password / token / cookie / `flag{}` / 私钥）
- 回归覆盖：CSRF（`text/plain` + 异源 Origin → 415；JSON + 异源 Origin → 403）、DNS rebinding（`Host: evil` → 403）、1.2 MB 请求体 → 413、token 实例读写鉴权 → 401/200

## 演示剧本说明了什么

目标全部使用 RFC5737 `192.0.2.0/24`（文档保留地址，无真实主机），「凭证 / flag」均为演示标记。22 条事件 → `g-1` 门禁 → 批准后 28 条完整链路。

| 环节 | 事件 | 展示的能力 |
|---|---|---|
| 授权 | `range_brief` (source=platform) | 范围 / 窗口 / 禁测项进入事实流 |
| 侦察 | tcp_scan ×3、waf_fingerprint | 分层拓扑自动长出来 |
| 分析 | dir_enum（疑似）、review_order_api（疑似） | 虚线 + 降透明 = 未验证，不冒充结论 |
| 验证 | sqli_boolean（差分对照）、waf_alert (source=ids) | 攻防两侧同时入图 |
| 取证 | sqli_union_readonly | 每条结论挂 Raw Request，可回链 |
| 门禁 | gate_request → 人工批准 / 拒绝 | 高风险动作挂起 |
| 链路 | cred_login → bola_order_read → db_read → report_emit | 能力图串起来 |
| 盲区 | blindspot_note | 防守侧没告警的环节显式标出 |

## 测试

从零验证仓库自包含：`git clone` 后在 `server-go/` 跑 Go 测试（只需 Go 工具链，不需要 Python / Node）：

```bash
cd server-go && go test ./...
# 覆盖（进程内 httptest + 真实资产，约 6 秒）：
#  - geo_contract_test.go：ip2region 解析 / 城市与省级落点 / fixture（IP、CIDR、fallback、热重载）/ 抖动确定性 /
#    契约默认值（source_trust、target 归一化、未知字段保留）/ store 落盘 geo 与回放不漂移 / actor_geo
#  - http_test.go：
#    P2  武器库列表与勾选落盘、暂停 423、新写入口 CSRF/Origin/Sec-Fetch-Site 闸、/reload、SSE state→delta
#    P3  态势台只读（无 settings/scope 写入口）、/assets 静态资源与路径穿越 404、/state?until 回放、state 里的 geo
#    P4  演示剧本到门禁 g-1（未批不越过）→ 批准走完链路 → /export；/demo/restart；connectors（generic 去重、ctfd 打码、claude jsonl、suricata 入站、reload）
#    安全 无 token 实例（CSRF 415/403、Host 403、1.2MB→413、未知 gate 404）+ 有 token 实例（401/200、/scope、门禁批准）
```
## 已知边界

- 无登录鉴权：只绑 `127.0.0.1`；需要时用 `SENTINEL_TOKEN` 保护写入口
- 每个事件推全量快照（小规模够用）；事件上千后再做增量 diff
- Kali 终端回显的 tmux `pipe-pane` 采集与服务端入库尚未内置：终端页展示的是事件流里已有的 `terminal` / exec 工具调用事件（Hermes 镜像、Claude JSONL、`/hook`、`sentinel.sh rw`）
- 离线 GeoIP 国内到市、境外到国家；内网 / 文档地址落到 fallback「靶场/本地」（104.0, 35.0）
- 地图数据来自阿里云 DataV.GeoAtlas（内部使用；对外公开展示需确认审图号），详见 `assets/geo/SOURCES.md`
- 记分是**练习用**的量化模型，不是赛事官方计分；接真实平台时以平台比分为准（`platform` 事件只做对照）
- WSL2 里访问 Windows 侧 `127.0.0.1` 的端口不通：Kali 里的 Agent 走本机侧 connector 采集（`agent_watch` / `agent_jsonl`），或用 Windows 主机 IP 调 `/hook`
- `baseline-py` 分支：旧 Python 基线（server / connectors / adapters / Python 测试），用于历史对拍；`master` 不再包含 Python
