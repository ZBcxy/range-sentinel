# 把这个系统交给别人：接入指南

给「拿到这个仓库的人」看的。**不需要 Python、Docker、Node、数据库**：一个 `RangeSentinel.exe`（启动器）+ 一个 `rangesentinel-go.exe`（服务本体）+ 一个 `dashboard.html`（态势台）。仓库 `master` 里没有 Python 代码（旧的 Python 对拍基线在 `baseline-py` 分支存档）。

---

## 1. 五分钟跑起来

**最省事：双击 `RangeSentinel.exe`**（900×680 普通窗口：一键启动 / 环境检查 / 日志 / 快捷入口）

- 左侧：**一键启动 / 停止** + 环境检查清单（服务内核 / WSL Kali / 端口 / 数据目录 / 授权范围 / **本地智能体**）+ 运行日志
- 右侧：**⚙ 设置（唯一入口：端口、演示重放、授权范围、武器库勾选、接入 connectors）** + 快捷入口（启动服务后不自动弹页面，自己点「打开态势台 / 打开大屏」）
- 参数：`--port 8790`、`--autostart`、`--shot a.png`

源码 `launcher-cs/`（C# / WinForms / .NET Framework 4.8，VS 打开 `RangeSentinel.slnx`，或 `dotnet build -c Release`）。

启动器只起本机的 `rangesentinel-go.exe`（绑 `127.0.0.1`）；WSL Kali 只作为 Agent 的执行环境（命令在 Kali 里敲，事件由本机侧 connector 或 `/hook` 入流）。

**命令行方式**：

```bash
rangesentinel-go.exe --port 8787            # 启动服务，浏览器打开 http://127.0.0.1:8787/
rangesentinel-go.exe --port 8787 --demo     # 同时重放演示剧本（192.0.2.0/24）
rangesentinel-go.exe --port 8787 --demo --speed 2
```

**大屏模式**：启动器「快捷入口 → 打开大屏（kiosk）」—— 浏览器 app 模式打开（无地址栏、全屏）：`?kiosk=1`，45 秒无操作进屏保；`&noattract=1` 关闭屏保。

---

## 2. 接智能体：三种接法

> **最省事的方式**：在启动器 `RangeSentinel.exe` 里点「⚙ 设置（唯一入口）」→ 接入区勾上 `agent_watch`（Hermes 会话库）或 `agent_jsonl`（Claude Code / JSONL）→ 保存 → 启动服务。
> 态势台和大屏里**没有设置入口**（只读展示）；下面这些是它在后台做的事，需要手工控制时再用命令行。

### A. 用 Hermes 的人（全自动）

启动器设置里勾选 `agent_watch`，保存即可：服务进程内直连 Hermes 会话库 `state.db`（SQLite 只读），把每一次工具调用 / 返回变成事件。

- 自动找 `state.db`（`HERMES_STATE_DB` → `~/AppData/Local/hermes/state.db` → `~/.hermes/`）；找不到在设置的 `db` 字段指定
- 只读工具调用与输出，**不读推理、不读用户消息**

### B. Claude Code / 其它落盘 JSONL 的 Agent

启动器设置里勾选 `agent_jsonl`，`path` 填会话 jsonl（如 `~/.claude/projects/**/*.jsonl`），`format` 选 `claude`（或 `jsonl` + 字段映射）。

### C. 不落盘 / 闭源 / 远程的 Agent（HTTP 钩子，五行就能接）

```bash
curl -s -X POST http://127.0.0.1:8787/hook/tool -H 'Content-Type: application/json' -d '{
  "tool":"Bash","args":{"command":"nmap -sT -p 22 192.0.2.20"},"result":"22/tcp open","intent":"确认端口"}'

# 上报一条完整事实（任意语言）
curl -s -X POST http://127.0.0.1:8787/events -H 'Content-Type: application/json' -d '{
  "source":"agent","action":"sqli_boolean","kind":"exploit","phase":"validation",
  "confidence":"confirmed",
  "target":{"id":"web-01","label":"web-01","ip":"192.0.2.20","layer":"service"},
  "summary":"布尔盲注确认","evidence":{"request":"GET /p?id=1 AND 1=1","response":"4821 vs 0"}
}'

# 读范围（Agent 动手前先取，避免越界）
curl -s http://127.0.0.1:8787/scope
```

### Kali 终端侧：`sentinel.sh`（纯 bash + curl + jq）

```bash
source ./sentinel.sh
export TARGET=web-01 TIP=192.0.2.20 LAYER=service PHASE=recon KIND=recon
rw nmap -sT -p 22 192.0.2.20      # 包装命令：命令/回显/退出码/耗时入事件流（Kali 终端页与学习卡可见）
sev --action bola_read --kind exploit --confidence confirmed --summary "…"   # 手工事实
sgate g-3 "是否允许登录 api-01 只读枚举"  # 阻塞等人工批准，退出码 0=批准 3=拒绝/超时
sstat ; sreset                     # 服务状态 / 待批门禁 / 重放演示
```

非交互 shell（`bash -lc '…'`、脚本、Agent 调用）**不会**读 `.bashrc` 里的函数，必须显式 `source` 一次。

---

## 3. 接靶场与防守侧

启动器设置里勾选对应 connector（或改 `config.json` 后 `POST /reload`）：

| connector | 接什么 | 关键字段 |
|---|---|---|
| `ctfd` | CTFd / 攻防平台比分榜 | `url` `token` `team` `interval` |
| `suricata` | Suricata / Wazuh 的 `eve.json` | `eve` `mine`（我方 IP） |
| `generic` | 自研靶场：返回 `{"events":[...]}` 或数组的 HTTP 接口 | `url` `source` `interval` |
| `agent_watch` | Hermes 会话库 `state.db` | `db` `backfill` `follow` |
| `agent_jsonl` | Claude Code / JSONL 会话日志 | `path` `format` |

没有真靶场也能自检：`data/sample_claude.jsonl`、`data/sample_eve.jsonl` 是随仓库带的样例文件。

---

## 4. 第一次使用的顺序（很重要）

1. **先填授权范围**：启动器 →「⚙ 设置」→ 授权范围，例如 `192.0.2.0/24, app.demo.cn`（态势台/大屏里只有只读指示）。
   不填 → 目标全都判不了越界，记分 / 告警等于空转。
2. **再开始动作**：Agent 或手工写入事件（connector / `/hook` / `sentinel.sh` 的 `rw` / `sev`）。
3. **看四块**：左列雷达（谁在动）+ 比分/攻防维度、中间中国地图（IP 落点 + 飞线）、右列 Agent 工作日志、底部泳道（可拖动回放）；标签页分「Kali 终端（只读）/ Agent 对话 / 武器库 / 学习卡」。
4. 有告警先看顶栏；critical 闪红说明越界或有人打我们。

---

## 5. 自检

```bash
curl -s http://127.0.0.1:8787/health
curl -s http://127.0.0.1:8787/state | head -c 200
```

启动器左侧的环境检查清单逐项显示 ✓ / ! / ✗（服务内核 / WSL Kali / 端口 / 数据目录 / 授权范围 / 本地智能体）。

---

## 6. 安全边界（别踩）

- 服务只绑 `127.0.0.1`，**不要暴露公网**；平台本身是高价值目标。非回环绑定必须设 `SENTINEL_TOKEN`。
- 上报事件里不要放真实口令 / Token，`evidence` 只放验证所需的最小内容；界面与导出会自动脱敏。
- 门禁必须人来批；「发起反击」只生成待批动作，系统不会自动开火。
- 演示用的 `192.0.2.0/24` 是 RFC5737 文档地址，不要拿它当真实目标。

---

## 7. 常见问题

| 现象 | 原因 / 处理 |
|---|---|
| 浏览器连不上 | 确认服务在跑（`GET /health`）、端口一致；`POST /shutdown` 只接受回环 |
| 看不到 Agent 的工具调用 | 启动器设置里 `agent_watch` / `agent_jsonl` 没勾选，或 Hermes 会话库路径不对（填 `db` 字段） |
| 地图上没有点 | 事件里的目标 IP 是私网 / RFC5737 文档地址 → 落到 fallback「靶场/本地」（104.0, 35.0）；公网 IP 才有省市落点 |
| 没有 ids 数据，雷达看不到别人 | 正常：只有接入流量 / 日志（`source=ids`）才看得见外部主体 |
| 事件重复 | 两个实例共用了同一个数据目录；数据按端口隔离（`data/<port>/`） |
| WSL Kali 里调不通 `127.0.0.1:8787` | WSL2 访问 Windows 回环不通：用 Windows 主机 IP 调 `/hook`，或直接由本机侧 connector 采集 |
| 想把旧 Python 基线跑起来对拍 | 切到 `baseline-py` 分支（含 `server.py` / Python connectors / 旧 Python 测试） |
