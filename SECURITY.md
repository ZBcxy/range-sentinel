# 安全审计（自审 · 2026-12-14）

范围：本目录全部代码（`server.py` / `bus.py` / `connectors.py` / `agent_watch.py` /
`watch_jsonl.py` / `emit.py` / `dashboard.html` / `adapters/*`）。
方法：白盒阅读 + 本机实弹验证（不涉及任何第三方系统）。

## 威胁模型

- 服务没有账号体系，**信任边界是「本机」**：同机同用户的进程被默认信任。
- 但浏览器是**不可信的执行环境**：用户访问的任何网页都可能向 `127.0.0.1:8787` 发请求。
- 因此真正要防的是：**跨站写入（CSRF）**、**DNS rebinding 读取**、**token 覆盖不全**、**资源耗尽**。

## 发现与修复

| # | 级别 | 问题 | 验证 | 修复 |
|---|---|---|---|---|
| C1 | 严重 | 任意网页可跨站写入：`Origin: https://evil.example` + `Content-Type: text/plain` 直发 JSON，`/scope`、`/gates/request`、`/gate/*`、`/connectors/*` 全部返回 200；可把范围改成 `0.0.0.0/0`、伪造并**批准**门禁、**拉起子进程** | 实测 4/4 返回 200，scope 变成 `0.0.0.0/0`，gate 变 approved，connector 变成 running | 强制 `Content-Type: application/json`（否则 415）+ `Origin`/`Sec-Fetch-Site` 同源校验（否则 403） |
| C2 | 严重 | `SENTINEL_TOKEN` 只覆盖 `/events` 与 `/hook*`：设了 token 后 `/scope`、门禁、connectors 仍裸奔 | 实测 `/events` 401，但 `/scope`、`/gates/request`、`/gate/g-b/approve` 均 200 | token 校验移到统一入口 `guard_write()`，覆盖**全部 POST**；比较用 `hmac.compare_digest` |
| H1 | 高 | 无 Host 校验 → DNS rebinding 后可同源读取 `/state`（含全部命令与证据） | `-H 'Host: evil.example'` 原返回 200 | Host 白名单（`127.0.0.1/localhost/::1`，可用 `SENTINEL_ALLOW_HOSTS` 扩展），不匹配 403 |
| H2 | 高 | 请求体无上限：3MB 事件被接受；`events.jsonl` 无保留策略 | 3MB POST 返回 200 且入库 | `SENTINEL_MAX_BODY`（默认 1MB）超限 413；实测 1.2MB → 413 |
| M1 | 中 | 资源耗尽：SSE 连接与 `/gates/wait` 无上限（每客户端 300s 线程 + 每事件全量快照） | 代码审查 | 流连接上限 32、等待者上限 16，超限 503 |
| M2 | 中 | 拿到写权限后，connectors 可指定任意 `--path/--url` → 本地文件读取、对内部地址发起请求（SSRF） | 代码审查 | 参数属信任输入，已在 C1/C2 修复后收敛；仍建议只在本机使用 |
| L1 | 低 | `config.json` 的 `chmod 0600` 在 Windows/NTFS 上不生效；connector 子进程继承含 token 的环境变量 | 代码审查 | 文档说明；token 改用环境变量注入，不写进配置文件 |
| L2 | 低 | `/export` 输出的 Markdown 未转义，若被允许 HTML 的渲染器打开可能 XSS | 代码审查 | 响应加 `X-Content-Type-Options: nosniff`；建议用纯 Markdown 查看器 |

## 修复后回归

```
正常 GET /state                 200
CSRF text/plain + evil Origin   415   ← 原 200
JSON + evil Origin              403   ← 原 200
DNS rebinding (Host: evil)      403   ← 原 200
1.2MB 请求体                     413   ← 原 200
token 实例：/scope 无 token      401   ← 原 200
token 实例：/gate/*/approve 无 token 401  ← 原 200
token 实例：正确 token           200
面板/doctor/适配器写入           正常
```

## 残余风险（不打算靠代码消除）

1. **同机同用户**：本机任何进程仍可读 `events.jsonl`、`config.json`；这是本地工具的固有边界。
2. **未设 token 时**，本机任何进程都能写事件——评分板的完整性只在本机可信的前提下成立。
3. **connectors 是「用配置换执行」**：能改配置就能换参数，务必只在本机、只给自己用。
4. 服务**不要绑到局域网/公网**；绑定非回环且没有 token 时程序会拒绝启动。
5. WSL 端口转发、浏览器预览等外围环节不受本审计覆盖。

## 安全使用清单

- 默认只绑 `127.0.0.1`，不要外网暴露；
- 多人/多进程环境设 `SENTINEL_TOKEN`，写入口全部带 `X-Sentinel-Token`；
- 面板若需在设 token 后使用：控制台执行 `localStorage.setItem('rs_token','<值>')`；
- 事件里不要放真实口令；`evidence` 只放验证所需最小内容；
- 定期清 `data/<port>/events.jsonl`，或换端口重新开始。

---

## v2 追加自审（2026-12-14，Go 服务 + 前端重排后）

范围：`server-go/*.go`、`dashboard.html`（v2）、`launcher-cs/SettingsForm.cs`、`/assets/` 路由、`/state?until=`、武器库/暂停/重载接口。

| 项 | 处理 | 验证 |
|---|---|---|
| 新写入口（`/weapons/{id}/enabled`、`/pause`、`/resume`、`/reload`）未经校验 | 全部走 Go `guardWrite()`（Host 白名单 → Content-Type json → Origin / Sec-Fetch-Site 同源 → `hmac.Equal` token）；Python 版同样走 `guard_write()` | `tests/test_p2_go.py` test_05：text/plain→415、evil Origin→403、cross-site→403（三个新入口） |
| 暂停期间 Agent 仍可上报武器动作 | 追加事件带 `weapon` 字段时 `/events` 返回 423；`/state.runtime.paused` 供面板只读展示 | test_p2_go test_04 |
| `/assets/` 路径穿越 / 任意文件读取 | 仅 `assets/` 子树 + 扩展名白名单（`.js/.json/.png/.ico/.svg/.css`）+ `..`/反斜杠/前缀校验；Go 与 Python 两版一致 | test_p3_frontend test_02：`/assets/../config.json`、`/assets/../../server.py` → 404 |
| 前端 XSS（终端回显、Agent 文本、证据、HTML 注入） | 所有插值经 `esc()`；终端 `textContent` 路径 + `stripAnsi()`；无 `innerHTML` 直插用户数据（仅拼装已转义字符串） | 浏览器实跑 `window.__errs=[]`；终端含 `password=` 时显示 `password=***` |
| 凭证/flag 进大屏与导出 | 前端二次脱敏 `redact()`（password/token/Cookie/flag{}/私钥）；终端、对话、抽屉、学习卡导出均套用 | 浏览器用例：`SuperSecret123` 不出现在终端文本 |
| 只读回放接口 `/state?until=N` | 只读、不写盘、不改内存行；N 非法/≤0 退化为全量快照 | test_p3_frontend test_03 |
| 启动器写 `weapons.json` / `config.json` / `launcher.json` | 仅本机启动器进程；授权范围、武器勾选在线时走带 token 的 `POST /scope`、`/weapons/{id}/enabled`；离线写 `pending_scope` 于服务就绪后补写 | 构建通过 + 设置窗口截图；`HttpPost/HttpGet` 已带 `X-Sentinel-Token` |
| 面板/大屏设置与范围写入口移除 | v2 `dashboard.html` 无 `settingsModal/btnSettings/scopeModal/saveScope`，范围仅只读 chip | test_p3_frontend test_01 |

**残余风险（v2 新增）**
1. `paused` 只在 Go 进程内存里，重启后恢复运行态（需人工重新 `/pause` 或由启动器补发）。
2. `weapons.json` 是本地文件，能改文件的本机进程同样能改 `auto`——与「本机同用户可信」边界一致。
3. Go 版未迁 connectors 与演示重放（`/connectors` 返回空列表、`/demo/restart` 501），这两条路径的既有风险仍以 Python 版为准。
4. 终端回显的**服务端入库脱敏**尚未实现（前端已脱敏）；接入 Kali mirror 前必须补上，否则 `events.jsonl` 可能存明文口令。
