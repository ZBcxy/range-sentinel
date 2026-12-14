using System;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;

namespace RangeSentinel
{
    internal sealed class MainForm : Form
    {
        // ---------- 配色 ----------
        private static readonly Color BG = ColorTranslator.FromHtml("#0F141A");
        private static readonly Color CARD = ColorTranslator.FromHtml("#161D26");
        private static readonly Color CARD2 = ColorTranslator.FromHtml("#1D2632");
        private static readonly Color LINE = ColorTranslator.FromHtml("#26313E");
        private static readonly Color FG = ColorTranslator.FromHtml("#DBE6F1");
        private static readonly Color MUTED = ColorTranslator.FromHtml("#7B8EA6");
        private static readonly Color DIM = ColorTranslator.FromHtml("#4D5F73");
        private static readonly Color OKC = ColorTranslator.FromHtml("#3FB950");
        private static readonly Color WARNC = ColorTranslator.FromHtml("#D29922");
        private static readonly Color ERRC = ColorTranslator.FromHtml("#F85149");
        private static readonly Color ACCENT = ColorTranslator.FromHtml("#2F81F7");
        private static readonly Color GREEN = ColorTranslator.FromHtml("#1F6F3F");
        private static readonly Color RED = ColorTranslator.FromHtml("#8B2C2C");

        private const string Ver = "v1.2";
        private readonly string _root;
        private readonly int _port;
        private readonly string _base;
        private readonly string _dataDir;
        private readonly string _shotPath;

        private Process _proc;
        private bool _online;
        private bool _busy;

        private Label _stateLbl, _subLbl, _statusBar;
        private Button _mainBtn;
        private Panel _checkHost, _logCard;
        private TextBox _logBox;
        private TextBox _portBox;
        private CheckBox _cbDemo;
        private Timer _tick;
        private string _goExe, _pendingScope = "";
        private bool _settingsLoadPort;

        private string _wsl;
        private string _wslOther;
        private Font _f9, _f85, _f10, _f11, _f14, _f15, _mono;

        internal MainForm(int port, string shotPath, bool autoStart = false, bool portFromArgs = false)
        {
            _root = AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\');
            // exe 在 launcher-cs\bin\Debug\net48\ → 回到工程根（含 rangesentinel-go.exe）
            for (int i = 0; i < 4 && !File.Exists(Path.Combine(_root, "rangesentinel-go.exe")); i++)
                _root = Path.GetDirectoryName(_root);
            if (!File.Exists(Path.Combine(_root, "rangesentinel-go.exe")))
                _root = Environment.CurrentDirectory;

            _port = port;
            _base = "http://127.0.0.1:" + port;
            _dataDir = Path.Combine(_root, "data");
            _shotPath = shotPath;
            _wsl = DetectWsl();
            _goExe = Path.Combine(_root, "rangesentinel-go.exe");
            _settingsLoadPort = !portFromArgs;
            LoadLauncherSettings();

            Text = "Range Sentinel 启动器 " + Ver;
            ClientSize = new Size(900, 680);
            FormBorderStyle = FormBorderStyle.FixedSingle;   // 禁止拉伸/放大
            MaximizeBox = false;
            MinimizeBox = true;
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = BG;
            ForeColor = FG;
            Font = new Font("Microsoft YaHei UI", 9f);
            DoubleBuffered = true;

            _f85 = new Font("Microsoft YaHei UI", 8.5f);
            _f9 = new Font("Microsoft YaHei UI", 9f);
            _f10 = new Font("Microsoft YaHei UI", 10f);
            _f11 = new Font("Microsoft YaHei UI", 11f, FontStyle.Bold);
            _f14 = new Font("Microsoft YaHei UI", 14f, FontStyle.Bold);
            _f15 = new Font("Microsoft YaHei UI", 15f, FontStyle.Bold);
            _mono = new Font("Consolas", 9f);

            BuildUi();
            try
            {
                if (_loadedPort > 0) _portBox.Text = _loadedPort.ToString();
                _cbDemo.Checked = _loadedDemo;
            }
            catch { }
            try { Icon = LoadAppIcon(); } catch { }
            Log("[launcher] Range Sentinel " + Ver + " · 端口 " + _port + " · " +
                (_wsl != null ? "WSL " + _wsl : "本机模式"));
            Log("[env] 工程目录 " + _root);
            Log("[hint] 启动服务不会自动打开页面；在「快捷入口」手动点 打开态势台 / 打开大屏");

            _tick = new Timer { Interval = 2000 };
            _tick.Tick += (s, e) => RefreshStateAsync();
            _tick.Start();

            // 大屏页面点「关闭」/按 Esc → 写标记，由这里真正关掉那个窗口
            var kioskWatch = new Timer { Interval = 800 };
            kioskWatch.Tick += (s, e) =>
            {
                try
                {
                    var flag = Path.Combine(_dataDir, "kiosk-close-" + _port + ".flag");
                    if (!File.Exists(flag)) return;
                    File.Delete(flag);
                    var h = FindWindowByTitlePart("Range Sentinel");
                    if (h != IntPtr.Zero)
                    {
                        uint pid;
                        GetWindowThreadProcessId(h, out pid);
                        PostMessage(h, WM_CLOSE, IntPtr.Zero, IntPtr.Zero);
                        Log("[launcher] 大屏已关闭");
                        // 兜底：1.5s 后窗口还在，就直接结束该窗口的进程（独立 profile，不影响别的 Edge）
                        Task.Run(() =>
                        {
                            System.Threading.Thread.Sleep(1500);
                            if (FindWindowByTitlePart("Range Sentinel") == IntPtr.Zero) return;
                            try
                            {
                                Process.GetProcessById((int)pid).Kill();
                                Log("[launcher] 已强制结束大屏进程");
                            }
                            catch { }
                        });
                    }
                }
                catch { }
            };
            kioskWatch.Start();
            Shown += (s, e) =>
            {
                RefreshChecksAsync();
                RefreshStateAsync();
                if (autoStart) StartServer();
                if (_shotPath != null && Environment.GetEnvironmentVariable("RS_SHOT_SETTINGS") == "1")
                {
                    try
                    {
                        using (var dlg = new SettingsForm(_root, _base, _port, _cbDemo.Checked, ""))
                        {
                            dlg.StartPosition = FormStartPosition.Manual;
                            dlg.Location = new Point(0, 0);
                            dlg.Show(this);
                            dlg.Refresh();
                            Application.DoEvents();
                            using (var bmp = new Bitmap(dlg.Width, dlg.Height))
                            {
                                dlg.DrawToBitmap(bmp, new Rectangle(0, 0, dlg.Width, dlg.Height));
                                bmp.Save(_shotPath, ImageFormat.Png);
                            }
                            dlg.Close();
                        }
                        Console.WriteLine("captured settings " + _shotPath);
                    }
                    catch (Exception ex) { Console.WriteLine("settings shot failed: " + ex.Message); }
                    Close();
                    return;
                }
                if (_shotPath != null)
                {
                    var t = new Timer { Interval = autoStart ? 5000 : 4200 };
                    t.Tick += (s2, e2) =>
                    {
                        t.Stop();
                        try
                        {
                            // 用窗口自身渲染，避免截到桌面残影/被其他窗口遮挡
                            using (var bmp = new Bitmap(Width, Height))
                            {
                                DrawToBitmap(bmp, new Rectangle(0, 0, Width, Height));
                                Directory.CreateDirectory(Path.GetDirectoryName(_shotPath));
                                bmp.Save(_shotPath, ImageFormat.Png);
                            }
                            Console.WriteLine("captured " + _shotPath);
                        }
                        catch (Exception ex) { Console.WriteLine("shot failed: " + ex.Message); }
                        Close();
                    };
                    t.Start();
                }
            };
            FormClosing += (s, e) => { try { if (_proc != null && !_proc.HasExited) _proc.Kill(); } catch { } };
        }

        // ---------------- UI ----------------
        private void BuildUi()
        {
            // 顶栏
            var head = new Panel { Dock = DockStyle.Top, Height = 62, BackColor = BG };
            Controls.Add(head);

            var logo = new Panel { Location = new Point(20, 14), Size = new Size(34, 34), BackColor = BG };
            logo.Paint += (s, e) =>
            {
                var g = e.Graphics;
                g.SmoothingMode = SmoothingMode.AntiAlias;
                using (var p1 = new Pen(ACCENT, 2f)) g.DrawEllipse(p1, 3, 3, 28, 28);
                using (var p2 = new Pen(ColorTranslator.FromHtml("#7FE8F5"), 2f))
                {
                    g.DrawEllipse(p2, 12, 12, 10, 10);
                    g.DrawLine(p2, 17, 4, 17, 11);
                }
            };
            head.Controls.Add(logo);

            head.Controls.Add(new Label
            {
                Text = "Range Sentinel", Location = new Point(66, 9), AutoSize = true,
                Font = _f14, ForeColor = FG, BackColor = BG
            });
            head.Controls.Add(new Label
            {
                Text = "靶场 / 实战 态势台   " + Ver, Location = new Point(67, 33), AutoSize = true,
                Font = _f9, ForeColor = MUTED, BackColor = BG
            });

            _stateLbl = new Label
            {
                Text = "○ 服务未启动", AutoSize = false, Size = new Size(300, 24),
                Location = new Point(576, 20), TextAlign = ContentAlignment.MiddleRight,
                Font = _f10, ForeColor = MUTED, BackColor = BG, Anchor = AnchorStyles.Top | AnchorStyles.Right
            };
            head.Controls.Add(_stateLbl);

            var hr = new Panel { Dock = DockStyle.Top, Height = 1, BackColor = LINE };
            head.Controls.Add(hr);

            // 状态栏
            var bar = new Panel { Dock = DockStyle.Bottom, Height = 24, BackColor = ColorTranslator.FromHtml("#0B1015") };
            _statusBar = new Label
            {
                Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft,
                Padding = new Padding(12, 0, 0, 0), Font = _f85, ForeColor = DIM,
                BackColor = ColorTranslator.FromHtml("#0B1015")
            };
            bar.Controls.Add(_statusBar);
            Controls.Add(bar);

            // 左列
            var left = new Panel { Location = new Point(18, 76), Size = new Size(470, 566), BackColor = BG };
            Controls.Add(left);

            _mainBtn = new Button
            {
                Location = new Point(0, 0), Size = new Size(150, 42), FlatStyle = FlatStyle.Flat,
                Text = "▶  启动服务", Font = _f11, BackColor = GREEN, ForeColor = Color.White,
                Cursor = Cursors.Hand, UseVisualStyleBackColor = false
            };
            _mainBtn.FlatAppearance.BorderSize = 0;
            _mainBtn.FlatAppearance.MouseOverBackColor = ColorTranslator.FromHtml("#2A8A50");
            _mainBtn.Click += (s, e) => ToggleServer();
            left.Controls.Add(_mainBtn);

            _subLbl = new Label
            {
                Location = new Point(162, 4), Size = new Size(308, 38), Font = _f9, ForeColor = DIM,
                Text = "点一下就在本机起服务；打靶工具另开终端。"
            };
            left.Controls.Add(_subLbl);

            // 环境检查卡
            var checkCard = NewCard(new Point(0, 56), new Size(470, 236));
            left.Controls.Add(checkCard);
            checkCard.Controls.Add(new Label
            {
                Text = "环境检查", Location = new Point(14, 10), AutoSize = true, Font = _f10,
                ForeColor = FG
            });
            var recheck = NewBtn("重新检测", new Point(374, 7), new Size(84, 26), true);
            recheck.Click += (s, e) => RefreshChecksAsync();
            checkCard.Controls.Add(recheck);

            _checkHost = new Panel { Location = new Point(14, 40), Size = new Size(444, 186), BackColor = CARD };
            checkCard.Controls.Add(_checkHost);

            // 日志卡
            _logCard = NewCard(new Point(0, 304), new Size(470, 262));
            left.Controls.Add(_logCard);
            _logCard.Controls.Add(new Label
            {
                Text = "运行日志", Location = new Point(14, 9), AutoSize = true, Font = _f10, ForeColor = FG
            });
            var openDir = NewBtn("打开目录", new Point(374, 6), new Size(84, 26), true);
            openDir.Click += (s, e) => OpenDataDir();
            _logCard.Controls.Add(openDir);

            _logBox = new TextBox
            {
                Location = new Point(12, 36), Size = new Size(446, 214), Multiline = true, ReadOnly = true,
                ScrollBars = ScrollBars.None, BorderStyle = BorderStyle.None,
                BackColor = ColorTranslator.FromHtml("#0B1015"),
                ForeColor = ColorTranslator.FromHtml("#9FB3C8"), Font = _mono, WordWrap = true
            };
            _logCard.Controls.Add(_logBox);

            // 右列
            var right = new Panel { Location = new Point(504, 76), Size = new Size(378, 566), BackColor = BG };
            Controls.Add(right);

            var optCard = NewCard(new Point(0, 0), new Size(378, 112));
            right.Controls.Add(optCard);
            optCard.Controls.Add(new Label { Text = "选项", Location = new Point(14, 9), AutoSize = true, Font = _f10, ForeColor = FG });
            optCard.Controls.Add(new Label { Text = "端口", Location = new Point(14, 42), AutoSize = true, Font = _f9, ForeColor = MUTED });
            _portBox = new TextBox
            {
                Location = new Point(56, 39), Size = new Size(64, 24), Text = _port.ToString(),
                BackColor = ColorTranslator.FromHtml("#0B1015"), ForeColor = FG, BorderStyle = BorderStyle.FixedSingle,
                Font = new Font("Consolas", 10f), TextAlign = HorizontalAlignment.Center
            };
            optCard.Controls.Add(_portBox);
            optCard.Controls.Add(new Label { Text = "data/<端口>", Location = new Point(130, 42), AutoSize = true, Font = _f85, ForeColor = DIM });

            _cbDemo = NewCheck("首次启动重放演示", 72, true);
            optCard.Controls.Add(_cbDemo);

            var quickCard = NewCard(new Point(0, 124), new Size(378, 268));
            right.Controls.Add(quickCard);
            quickCard.Controls.Add(new Label { Text = "快捷入口", Location = new Point(14, 9), AutoSize = true, Font = _f10, ForeColor = FG });
            string[] names = { "打开态势台", "打开大屏（kiosk）", "导出报告 Markdown", "运行自检 doctor", "打开数据目录", "⚙  设置（唯一入口）" };
            EventHandler[] acts =
            {
                (s, e) => OpenUrl(_base + "/"),
                (s, e) => OpenKiosk(),
                (s, e) => OpenUrl(_base + "/export"),
                (s, e) => RunDoctor(),
                (s, e) => OpenDataDir(),
                (s, e) => OpenSettings()
            };
            for (int i = 0; i < names.Length; i++)
            {
                var b = NewBtn(names[i], new Point(12, 38 + i * 36), new Size(354, 30), false);
                b.Click += acts[i];
                quickCard.Controls.Add(b);
            }

            right.Controls.Add(new Label
            {
                Text = "要对外必须先设 SENTINEL_TOKEN；设置请走「⚙ 设置」",
                Location = new Point(2, 400), Size = new Size(376, 18), Font = _f85,
                ForeColor = DIM, TextAlign = ContentAlignment.MiddleLeft
            });
        }

        private static Icon LoadAppIcon()
        {
            // 优先用 exe 里嵌入的图标（app.ico），保证标题栏/任务栏/资源管理器一致
            try
            {
                var ico = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
                if (ico != null) return ico;
            }
            catch { }
            try { return MakeIcon(); } catch { }
            return null;
        }

        private static Icon MakeIcon()
        {
            using (var bmp = new Bitmap(32, 32))
            {
                using (var g = Graphics.FromImage(bmp))
                {
                    g.SmoothingMode = SmoothingMode.AntiAlias;
                    g.Clear(BG);
                    using (var p1 = new Pen(ACCENT, 2.4f)) g.DrawEllipse(p1, 3, 3, 26, 26);
                    using (var p2 = new Pen(ColorTranslator.FromHtml("#7FE8F5"), 2.2f))
                    {
                        g.DrawEllipse(p2, 11, 11, 10, 10);
                        g.DrawLine(p2, 16, 3, 16, 11);
                    }
                }
                return Icon.FromHandle(bmp.GetHicon());
            }
        }

        private Panel NewCard(Point loc, Size size)
        {
            var p = new Panel { Location = loc, Size = size, BackColor = CARD };
            p.Paint += (s, e) =>
            {
                using (var pen = new Pen(LINE))
                    e.Graphics.DrawRectangle(pen, 0, 0, p.Width - 1, p.Height - 1);
            };
            return p;
        }

        private Button NewBtn(string text, Point loc, Size size, bool small)
        {
            var b = new Button
            {
                Text = text, Location = loc, Size = size, FlatStyle = FlatStyle.Flat,
                BackColor = CARD2, ForeColor = FG, Font = small ? _f9 : _f9, Cursor = Cursors.Hand,
                UseVisualStyleBackColor = false
            };
            b.FlatAppearance.BorderSize = 0;
            b.FlatAppearance.MouseOverBackColor = ColorTranslator.FromHtml("#26313E");
            return b;
        }

        private CheckBox NewCheck(string text, int y, bool value)
        {
            return new CheckBox
            {
                Text = text, Location = new Point(12, y), Size = new Size(230, 22), Checked = value,
                Font = _f9, ForeColor = FG, BackColor = CARD, FlatStyle = FlatStyle.Flat
            };
        }

        // ---------------- 环境检查 ----------------
        private enum Lv { Good, Info, Warn, Bad }

        private sealed class CheckItem
        {
            public string Name;
            public Lv Level;
            public string Detail;
        }

        private void RefreshChecksAsync()
        {
            if (_busy) return;
            _busy = true;
            Task.Run(() =>
            {
                var items = CollectChecks();
                try { BeginInvoke((Action)(() => { RenderChecks(items); _busy = false; })); }
                catch { _busy = false; }
            });
        }

        private System.Collections.Generic.List<CheckItem> CollectChecks()
        {
            var list = new System.Collections.Generic.List<CheckItem>();

            // 服务内核：统一 Go 单 exe（rangesentinel-go.exe）
            bool hasGoExe = File.Exists(_goExe);
            list.Add(new CheckItem
            {
                Name = "服务内核",
                Level = hasGoExe ? Lv.Good : Lv.Bad,
                Detail = hasGoExe ? "Go 版 · rangesentinel-go.exe（演示/接入/武器库/回放 全内置）"
                                  : "找不到 rangesentinel-go.exe（启动器要放在工程目录里）"
            });

            // WSL：读发行版列表；没有 kali 但装了别的发行版要说清楚
            list.Add(new CheckItem
            {
                Name = "WSL Kali",
                Level = _wsl != null ? Lv.Good : Lv.Info,
                Detail = _wsl ?? (_wslOther != null
                    ? "未装 Kali（发现 " + _wslOther + "）"
                    : "未安装 WSL（可选，本机 Python 也能跑）")
            });

            bool open = PortOpen(_port);
            bool ours = HttpGet(_base + "/health", 900) != null;
            list.Add(new CheckItem
            {
                Name = "端口 " + _port,
                Level = ours ? Lv.Good : (open ? Lv.Bad : Lv.Good),
                Detail = ours ? "已有实例在跑（会复用）" : (open ? "被其他程序占用" : "可用")
            });

            try
            {
                var dir = Path.Combine(_dataDir, _port.ToString());
                Directory.CreateDirectory(dir);
                File.WriteAllText(Path.Combine(dir, ".w"), "1");
                File.Delete(Path.Combine(dir, ".w"));
                list.Add(new CheckItem { Name = "数据目录", Level = Lv.Good, Detail = "data/" + _port + "（可写）" });
            }
            catch (Exception ex)
            {
                list.Add(new CheckItem { Name = "数据目录", Level = Lv.Bad, Detail = ex.Message });
            }

            // 本地智能体：Hermes 会话库 / Claude Code / Codex CLI（只查存在与时间，不读内容）
            list.Add(DetectLocalAgent());

            // 授权范围：区分「服务没起」和「起了但没填」
            string state = HttpGet(_base + "/state", 1200);
            if (state == null)
            {
                list.Add(new CheckItem { Name = "授权范围", Level = Lv.Info, Detail = "—（服务未启动，启动后读取）" });
            }
            else
            {
                var m = Regex.Match(state, "\"raw\"\\s*:\\s*\"([^\"]*)\"");
                string raw = m.Success ? m.Groups[1].Value : null;
                list.Add(new CheckItem
                {
                    Name = "授权范围",
                    Level = string.IsNullOrEmpty(raw) ? Lv.Warn : Lv.Good,
                    Detail = string.IsNullOrEmpty(raw) ? "未设置（开工前必须填）" : raw
                });
            }

            return list;
        }

        private void LoadLauncherSettings()
        {
            try
            {
                var p = Path.Combine(_root, "launcher.json");
                if (!File.Exists(p)) return;
                var d = new JavaScriptSerializer().DeserializeObject(File.ReadAllText(p, Encoding.UTF8)) as System.Collections.Generic.Dictionary<string, object>;
                if (d == null) return;
                object v;
                if (d.TryGetValue("pending_scope", out v) && v != null) _pendingScope = v.ToString();
                bool demo = true;
                if (d.TryGetValue("demo", out v) && v is bool) demo = (bool)v;
                _loadedDemo = demo;
                int port;
                if (_settingsLoadPort && d.TryGetValue("port", out v) && v != null && int.TryParse(v.ToString(), out port) && port > 0 && port < 65536)
                    _loadedPort = port;
            }
            catch { }
        }
        private bool _loadedDemo = true;
        private int _loadedPort = 0;

        private CheckItem DetectLocalAgent()
        {
            // Hermes 会话库（存在 + 最近活动时间，不读内容）
            var cands = new System.Collections.Generic.List<string>();
            var env = Environment.GetEnvironmentVariable("HERMES_STATE_DB");
            if (!string.IsNullOrEmpty(env)) cands.Add(env);
            var la = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (!string.IsNullOrEmpty(la)) cands.Add(Path.Combine(la, "hermes", "state.db"));
            cands.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".hermes", "state.db"));
            foreach (var c in cands)
            {
                try
                {
                    if (!File.Exists(c)) continue;
                    var age = DateTime.Now - File.GetLastWriteTime(c);
                    string when = age.TotalMinutes < 60 ? Math.Max(0, (int)age.TotalMinutes) + " 分钟前" : (int)age.TotalHours + " 小时前";
                    return new CheckItem { Name = "本地智能体", Level = Lv.Good, Detail = "Hermes 会话库（最近活动 " + when + "）" };
                }
                catch { }
            }
            // Claude Code / Codex CLI（PATH 里找可执行文件）
            bool hasClaude = FindInPath("claude.exe") != null || FindInPath("claude.cmd") != null;
            bool hasCodex = FindInPath("codex.exe") != null || FindInPath("codex.cmd") != null;
            if (hasClaude || hasCodex)
                return new CheckItem { Name = "本地智能体", Level = Lv.Good,
                    Detail = (hasClaude ? "Claude Code" : "") + (hasClaude && hasCodex ? " / " : "") + (hasCodex ? "Codex CLI" : "") + "（JSONL 接入）" };
            return new CheckItem { Name = "本地智能体", Level = Lv.Info,
                Detail = "未检测到（可选：Hermes / Claude Code / Codex，或用 /hook 接入）" };
        }

        private static string FindInPath(string exe)
        {
            try
            {
                var path = Environment.GetEnvironmentVariable("PATH") ?? "";
                foreach (var dir in path.Split(';'))
                {
                    var d = dir.Trim().Trim('"');
                    if (d.Length == 0) continue;
                    try
                    {
                        var f = Path.Combine(d, exe);
                        if (File.Exists(f)) return f;
                    }
                    catch { }
                }
            }
            catch { }
            return null;
        }

        private void OpenSettings()
        {
            string scopeRaw = "";
            try
            {
                var st = HttpGet(_base + "/state", 1200);
                if (st != null)
                {
                    var m = Regex.Match(st, "\"raw\"\\s*:\\s*\"([^\"]*)\"");
                    if (m.Success) scopeRaw = m.Groups[1].Value;
                }
            }
            catch { }
            if (string.IsNullOrEmpty(scopeRaw) && !string.IsNullOrEmpty(_pendingScope)) scopeRaw = _pendingScope;
            using (var dlg = new SettingsForm(_root, _base, _port, _cbDemo.Checked, scopeRaw))
            {
                var r = dlg.ShowDialog(this);
                if (!string.IsNullOrEmpty(dlg.ResultMessage)) Log("[launcher] 设置：" + dlg.ResultMessage);
                if (r == DialogResult.OK)
                {
                    LoadLauncherSettings();     // 重新读 launcher.json（port / demo / pending_scope）
                    RefreshChecksAsync();
                }
            }
        }

        private void RenderChecks(System.Collections.Generic.List<CheckItem> items)
        {
            _checkHost.SuspendLayout();
            foreach (Control c in _checkHost.Controls) c.Dispose();
            _checkHost.Controls.Clear();
            int y = 0;
            foreach (var it in items)
            {
                Color c;
                string mark;
                switch (it.Level)
                {
                    case Lv.Good: mark = "✓"; c = OKC; break;
                    case Lv.Warn: mark = "!"; c = WARNC; break;
                    case Lv.Bad: mark = "✗"; c = ERRC; break;
                    default: mark = "·"; c = DIM; break;
                }

                _checkHost.Controls.Add(new Label
                {
                    Text = mark, Location = new Point(0, y), Size = new Size(18, 20),
                    ForeColor = c, Font = new Font("Microsoft YaHei UI", 9f, FontStyle.Bold), BackColor = CARD
                });
                _checkHost.Controls.Add(new Label
                {
                    Text = it.Name, Location = new Point(22, y), Size = new Size(84, 20),
                    ForeColor = FG, Font = _f9, BackColor = CARD
                });
                _checkHost.Controls.Add(new Label
                {
                    Text = it.Detail, Location = new Point(110, y), Size = new Size(330, 20),
                    ForeColor = DIM, Font = _f9, BackColor = CARD, AutoEllipsis = true
                });
                y += 22;
            }
            _checkHost.ResumeLayout();
        }

        // ---------------- 服务控制 ----------------
        private void ToggleServer()
        {
            if (_online) StopServer(); else StartServer();
        }

        private void StartServer()
        {
            if (HttpGet(_base + "/health", 900) != null)
            {
                Log("[launcher] 服务已在运行；请在「快捷入口」手动打开态势台 / 大屏");
                return;
            }

            int port;
            if (!int.TryParse(_portBox.Text.Trim(), out port) || port < 1 || port > 65535) port = _port;

            var args = "--port " + port + " --root \"" + _root + "\"";
            string evFile = Path.Combine(_dataDir, port.ToString(), "events.jsonl");
            if (_cbDemo.Checked && !File.Exists(evFile)) args += " --demo";

            var psi = new ProcessStartInfo
            {
                UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardOutput = true, RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8,
                WorkingDirectory = _root
            };

            if (!File.Exists(_goExe))
            {
                Log("[launcher] 缺少 rangesentinel-go.exe，无法启动（启动器要放在工程目录里）");
                return;
            }
            psi.FileName = _goExe;
            psi.Arguments = args;
            Log("[launcher] 启动 Go 版服务：" + psi.FileName + " " + psi.Arguments);

            try
            {
                _proc = new Process { StartInfo = psi, EnableRaisingEvents = true };
                _proc.OutputDataReceived += (s, e) => { if (e.Data != null) Log(e.Data); };
                _proc.ErrorDataReceived += (s, e) => { if (e.Data != null) Log(e.Data); };
                _proc.Exited += (s, e) => { try { BeginInvoke((Action)(() => Log("[launcher] 服务进程已退出"))); } catch { } };
                _proc.Start();
                _proc.BeginOutputReadLine();
                _proc.BeginErrorReadLine();
            }
            catch (Exception ex)
            {
                Log("[launcher] 启动失败：" + ex.Message);
                return;
            }

            Task.Run<string>(() =>
            {
                for (int i = 0; i < 50; i++)
                {
                    System.Threading.Thread.Sleep(400);
                    if (HttpGet(_base + "/health", 800) != null)
                        return _base;
                }
                return null;
            }).ContinueWith(t =>
            {
                try
                {
                    BeginInvoke((Action)(() =>
                    {
                        if (t.Result == null) { Log("[launcher] 启动超时，看日志"); return; }
                        Log("[launcher] 就绪：" + t.Result);
                        RefreshChecksAsync();
                        RefreshStateAsync();
                        Log("[launcher] 服务已启动；在「快捷入口」手动打开态势台 / 大屏");
                        PushPendingScope();
                    }));
                }
                catch { }
            });
        }

        private void PushPendingScope()
        {
            if (string.IsNullOrEmpty(_pendingScope)) return;
            try
            {
                var body = new JavaScriptSerializer().Serialize(new System.Collections.Generic.Dictionary<string, object>
                { { "raw", _pendingScope }, { "note", "启动器设置（启动后写入）" } });
                var resp = HttpPost(_base + "/scope", body, 2000);
                if (resp == null) { Log("[launcher] 待写入的授权范围下发失败（检查 SENTINEL_TOKEN）"); return; }
                Log("[launcher] 授权范围已写入事件流：" + _pendingScope);
                _pendingScope = "";
                var p = Path.Combine(_root, "launcher.json");
                if (File.Exists(p))
                {
                    var d = new JavaScriptSerializer().DeserializeObject(File.ReadAllText(p, Encoding.UTF8)) as System.Collections.Generic.Dictionary<string, object>;
                    if (d != null && d.Remove("pending_scope"))
                        File.WriteAllText(p, new JavaScriptSerializer().Serialize(d), new UTF8Encoding(false));
                }
            }
            catch (Exception ex) { Log("[launcher] 授权范围下发异常：" + ex.Message); }
        }

        private void StopServer()
        {
            try
            {
                if (_proc != null && !_proc.HasExited)
                {
                    _proc.Kill();
                    Log("[launcher] 已停止服务（本启动器拉起的进程）");
                    return;
                }
            }
            catch { }

            if (HttpGet(_base + "/health", 800) == null)
            {
                Log("[launcher] 当前没有运行中的服务");
                return;
            }

            // 服务是在别处起的（WSL 终端 / 别的窗口）：走 /shutdown 让它自己退
            Log("[launcher] 服务不是本启动器拉起的，发送 /shutdown …");
            var resp = HttpPost(_base + "/shutdown", "{}", 1500);
            if (resp == null)
            {
                Log("[launcher] /shutdown 失败：服务版本较旧，或设了 SENTINEL_TOKEN（启动器继承同一个环境变量即可）");
                return;
            }
            Task.Run(() =>
            {
                for (int i = 0; i < 24; i++)
                {
                    System.Threading.Thread.Sleep(250);
                    if (HttpGet(_base + "/health", 600) == null)
                    {
                        try
                        {
                            BeginInvoke((Action)(() =>
                            {
                                Log("[launcher] 服务已停止");
                                RefreshStateAsync();
                                RefreshChecksAsync();
                            }));
                        }
                        catch { }
                        return;
                    }
                }
                try { BeginInvoke((Action)(() => Log("[launcher] 停止超时：服务可能已被设为不可远程退出"))); }
                catch { }
            });
        }

        private void RefreshStateAsync()
        {
            Task.Run(() =>
            {
                var health = HttpGet(_base + "/health", 1000);
                bool online = health != null;
                int events = 0;
                if (health != null)
                {
                    var m = Regex.Match(health, "\"events\"\\s*:\\s*(\\d+)");
                    if (m.Success) int.TryParse(m.Groups[1].Value, out events);
                }
                try
                {
                    BeginInvoke((Action)(() =>
                    {
                        bool changed = online != _online;
                        _online = online;
                        if (online)
                        {
                            _stateLbl.Text = "● 运行中 · 事件 " + events;
                            _stateLbl.ForeColor = OKC;
                            _mainBtn.Text = "■  停止服务";
                            _mainBtn.BackColor = RED;
                            _mainBtn.FlatAppearance.MouseOverBackColor = ColorTranslator.FromHtml("#A33A3A");
                            _subLbl.Text = "服务已在运行；大屏在浏览器里，Esc 退出大屏。";
                        }
                        else
                        {
                            _stateLbl.Text = "○ 服务未启动";
                            _stateLbl.ForeColor = MUTED;
                            _mainBtn.Text = "▶  启动服务";
                            _mainBtn.BackColor = GREEN;
                            _mainBtn.FlatAppearance.MouseOverBackColor = ColorTranslator.FromHtml("#2A8A50");
                            _subLbl.Text = "点一下就在本机起服务；打靶工具另开终端。";
                        }
                        _statusBar.Text = "Go 服务端  ·  " + (_wsl ?? "本机") + "  ·  端口 " + _port +
                                          "  ·  data/" + _port + "  ·  " + DateTime.Now.ToString("HH:mm:ss");
                        if (changed) RefreshChecksAsync();
                    }));
                }
                catch { }
            });
        }

        // ---------------- 辅助 ----------------
        private void Log(string line)
        {
            if (string.IsNullOrEmpty(line)) return;
            string text = DateTime.Now.ToString("HH:mm:ss") + "  " + line + "\r\n";
            try
            {
                Directory.CreateDirectory(_dataDir);
                File.AppendAllText(Path.Combine(_dataDir, "launcher-" + _port + ".log"), text, Encoding.UTF8);
            }
            catch { }
            try
            {
                if (_logBox.InvokeRequired) _logBox.BeginInvoke((Action)(() => AppendLog(text)));
                else AppendLog(text);
            }
            catch { }
        }

        private void AppendLog(string text)
        {
            if (_logBox.TextLength > 24000) _logBox.Text = _logBox.Text.Substring(_logBox.TextLength - 16000);
            _logBox.AppendText(text);
            _logBox.SelectionStart = _logBox.TextLength;
            _logBox.ScrollToCaret();
        }

        private void OpenUrl(string url)
        {
            if (url.StartsWith(_base) && HttpGet(_base + "/health", 800) == null)
            {
                Log("[launcher] 服务没起，先点「启动服务」");
                return;
            }
            try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); Log("[launcher] 打开 " + url); }
            catch (Exception ex) { Log("[launcher] 打开失败：" + ex.Message); }
        }

        /// <summary>大屏：用浏览器的 app 模式打开，没有地址栏/标签页，就是一块屏。</summary>
        private void OpenKiosk()
        {
            if (HttpGet(_base + "/health", 800) == null)
            {
                Log("[launcher] 服务没起，先点「启动服务」");
                return;
            }
            string url = _base + "/?kiosk=1";
            string browser = FindBrowser();
            if (browser == null)
            {
                Log("[launcher] 没找到 Edge/Chrome，用默认浏览器打开；按 F11 进全屏");
                OpenUrl(url);
                return;
            }
            try
            {
                // app 模式 + 独立 profile（预置首启标记）：
                //  - 无地址栏/标签页，--start-fullscreen 在独立进程里才会生效
                //  - 退出可控：页面里 window.close() 能关掉 app 窗口（kiosk 模式关不掉）
                string profile = Path.Combine(_dataDir, "browser-kiosk");
                SeedProfile(profile);
                var psi = new ProcessStartInfo(browser)
                {
                    UseShellExecute = false,
                    Arguments = "--app=\"" + url + "\" --start-fullscreen " +
                                "--user-data-dir=\"" + profile + "\" " +
                                "--no-first-run --no-default-browser-check --disable-sync " +
                                "--disable-features=TranslateUI,msEdgeFirstRunExperience"
                };
                Process.Start(psi);
                Log("[launcher] 大屏已打开；页面右上「关闭」或 Esc 退出，Alt+F4 关窗口");
                // --start-fullscreen 在部分机器上被忽略：直接把这个窗口做成无边框全屏
                ForceFullscreenLater();
            }
            catch (Exception ex)
            {
                Log("[launcher] app 模式失败（" + ex.Message + "），改用默认浏览器");
                OpenUrl(url);
            }
        }

        // ---------- 把大屏窗口做成无边框全屏 ----------
        private const int GWL_STYLE = -16;
        private const int WS_CAPTION = 0x00C00000;
        private const int WS_THICKFRAME = 0x00040000;
        private const uint SWP_FRAMECHANGED = 0x0020;
        private const uint SWP_SHOWWINDOW = 0x0040;

        [System.Runtime.InteropServices.DllImport("user32.dll")]
        private static extern int GetWindowLong(IntPtr h, int idx);
        [System.Runtime.InteropServices.DllImport("user32.dll")]
        private static extern int SetWindowLong(IntPtr h, int idx, int val);
        [System.Runtime.InteropServices.DllImport("user32.dll")]
        private static extern bool SetWindowPos(IntPtr h, IntPtr after, int x, int y, int cx, int cy, uint flags);
        [System.Runtime.InteropServices.DllImport("user32.dll")]
        private static extern bool ShowWindow(IntPtr h, int cmd);
        [System.Runtime.InteropServices.DllImport("user32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        private static extern int GetWindowText(IntPtr h, StringBuilder sb, int max);
        private delegate bool EnumProc(IntPtr h, IntPtr l);
        [System.Runtime.InteropServices.DllImport("user32.dll")]
        private static extern bool EnumWindows(EnumProc cb, IntPtr l);

        [System.Runtime.InteropServices.DllImport("user32.dll")]
        private static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);

        [System.Runtime.InteropServices.DllImport("user32.dll")]
        private static extern bool PostMessage(IntPtr h, uint msg, IntPtr w, IntPtr l);
        private const uint WM_CLOSE = 0x0010;

        private static IntPtr FindWindowByTitlePart(string part)
        {
            IntPtr found = IntPtr.Zero;
            uint self = (uint)Process.GetCurrentProcess().Id;
            EnumWindows((h, l) =>
            {
                uint pid;
                GetWindowThreadProcessId(h, out pid);
                if (pid == self) return true;              // 跳过启动器自己
                var sb = new StringBuilder(320);
                GetWindowText(h, sb, sb.Capacity);
                if (sb.Length == 0) return true;
                var t = sb.ToString();
                // 大屏窗口标题形如 “Range Sentinel · 靶场态势”；排除启动器自己
                if (t.Contains(part) && !t.Contains("启动器")) { found = h; return false; }
                return true;
            }, IntPtr.Zero);
            return found;
        }

        private void ForceFullscreenLater()
        {
            var scr = Screen.PrimaryScreen.Bounds;
            Task.Run(() =>
            {
                for (int i = 0; i < 32; i++)
                {
                    System.Threading.Thread.Sleep(250);
                    var h = FindWindowByTitlePart("Range Sentinel");
                    if (h == IntPtr.Zero) continue;
                    try
                    {
                        int style = GetWindowLong(h, GWL_STYLE);
                        SetWindowLong(h, GWL_STYLE, style & ~(WS_CAPTION | WS_THICKFRAME));
                        ShowWindow(h, 3);   // maximize
                        SetWindowPos(h, IntPtr.Zero, scr.X, scr.Y, scr.Width, scr.Height,
                                     SWP_FRAMECHANGED | SWP_SHOWWINDOW);
                        Log("[launcher] 大屏窗口已铺满主屏（无边框）");
                    }
                    catch { }
                    return;
                }
            });
        }

        /// <summary>预置独立 profile：跳过首启欢迎与隐私/同步弹窗（否则大屏会先弹一个对话框）。</summary>
        private static void SeedProfile(string dir)
        {
            try
            {
                var def = Path.Combine(dir, "Default");
                Directory.CreateDirectory(def);
                var firstRun = Path.Combine(dir, "First Run");
                if (!File.Exists(firstRun)) File.WriteAllText(firstRun, "");
                var prefs = Path.Combine(def, "Preferences");
                if (!File.Exists(prefs))
                    File.WriteAllText(prefs,
                        "{\"browser\":{\"has_seen_welcome_page\":true,\"check_default_browser\":false}," +
                        "\"profile\":{\"exit_type\":\"Normal\",\"exited_cleanly\":true}," +
                        "\"sync\":{\"requested\":false,\"has_setup_completed\":true}," +
                        "\"edge\":{\"first_run_completed\":true,\"first_run_flow_completed\":true}," +
                        "\"signin\":{\"allowed\":false}}", Encoding.UTF8);
                var state = Path.Combine(dir, "Local State");
                if (!File.Exists(state))
                    File.WriteAllText(state,
                        "{\"user_experience_metrics\":{\"reporting_enabled\":false}}", Encoding.UTF8);
            }
            catch { }
        }

        internal static string FindBrowser()
        {
            var candidates = new[]
            {
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                             @"Microsoft\Edge\Application\msedge.exe"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                             @"Microsoft\Edge\Application\msedge.exe"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                             @"Google\Chrome\Application\chrome.exe"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                             @"Google\Chrome\Application\chrome.exe")
            };
            foreach (var p in candidates)
                if (File.Exists(p)) return p;
            return null;
        }

        private void OpenDataDir()
        {
            try
            {
                var dir = Path.Combine(_dataDir, _port.ToString());
                Directory.CreateDirectory(dir);
                Process.Start("explorer.exe", "\"" + dir + "\"");
            }
            catch (Exception ex) { Log("[launcher] 打开目录失败：" + ex.Message); }
        }

        private void RunDoctor()
        {
            Log("[launcher] 自检开始…");
            Task.Run(() =>
            {
                try
                {
                    Action<bool, string, string> say = (ok, name, detail) => Log((ok ? "✓ " : "✗ ") + name + "  " + detail);
                    var health = HttpGet(_base + "/health", 1200);
                    say(health != null, "服务 /health", health != null ? health.Trim() : "服务未启动，先点「启动服务」");
                    if (health == null) return;
                    var state = HttpGet(_base + "/state", 2000) ?? "";
                    var m = Regex.Match(state, "\"raw\"\\s*:\\s*\"([^\"]*)\"");
                    bool hasScope = m.Success && m.Groups[1].Value.Length > 0;
                    say(hasScope, "授权范围", hasScope ? m.Groups[1].Value : "未设置（开工前必须填）");
                    var conns = HttpGet(_base + "/connectors", 1500);
                    say(conns != null, "接入 /connectors", conns != null ? (Regex.Matches(conns, "\"running\":true").Count + " 个在跑") : "不可用");
                    var weapons = HttpGet(_base + "/weapons?enabled=1", 1500);
                    say(weapons != null, "武器库", weapons != null ? (Regex.Matches(weapons, "\"id\"").Count + " 条已勾选") : "不可用");
                    say(File.Exists(Path.Combine(_root, "assets", "geo", "ip2region_v4.xdb")), "GeoIP 离线库", "assets/geo/ip2region_v4.xdb");
                    say(File.Exists(Path.Combine(_root, "assets", "geo", "china_geo.js")), "中国地图数据", "assets/geo/china_geo.js");
                }
                catch (Exception ex) { Log("[launcher] 自检失败：" + ex.Message); }
            });
        }

        internal static string HttpGet(string url, int timeoutMs)
        {
            try
            {
                var req = (HttpWebRequest)WebRequest.Create(url);
                req.Timeout = timeoutMs;
                req.ReadWriteTimeout = timeoutMs;
                req.Proxy = null;
                req.KeepAlive = false;
                var tk = Environment.GetEnvironmentVariable("SENTINEL_TOKEN");
                if (!string.IsNullOrEmpty(tk)) req.Headers["X-Sentinel-Token"] = tk;
                using (var resp = (HttpWebResponse)req.GetResponse())
                using (var sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                    return sr.ReadToEnd();
            }
            catch { return null; }
        }

        internal static string HttpPost(string url, string body, int timeoutMs)
        {
            try
            {
                var req = (HttpWebRequest)WebRequest.Create(url);
                req.Method = "POST";
                req.ContentType = "application/json";
                req.Timeout = timeoutMs;
                req.ReadWriteTimeout = timeoutMs;
                req.Proxy = null;
                req.KeepAlive = false;
                var tk = Environment.GetEnvironmentVariable("SENTINEL_TOKEN");
                if (!string.IsNullOrEmpty(tk)) req.Headers["X-Sentinel-Token"] = tk;
                var data = Encoding.UTF8.GetBytes(body ?? "{}");
                req.ContentLength = data.Length;
                using (var s = req.GetRequestStream()) s.Write(data, 0, data.Length);
                using (var resp = (HttpWebResponse)req.GetResponse())
                using (var sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                    return sr.ReadToEnd();
            }
            catch { return null; }
        }

        private static bool PortOpen(int port)
        {
            try
            {
                using (var c = new TcpClient())
                {
                    var ar = c.BeginConnect("127.0.0.1", port, null, null);
                    if (!ar.AsyncWaitHandle.WaitOne(300)) return false;
                    c.EndConnect(ar);
                    return true;
                }
            }
            catch { return false; }
        }

        private string DetectWsl()
        {
            try
            {
                var psi = new ProcessStartInfo("wsl.exe", "-l -q")
                {
                    UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true,
                    StandardOutputEncoding = Encoding.Unicode
                };
                using (var p = Process.Start(psi))
                {
                    string outp = p.StandardOutput.ReadToEnd();
                    p.WaitForExit(4000);
                    var names = new System.Collections.Generic.List<string>();
                    foreach (var line in outp.Split('\n'))
                    {
                        var s = line.Replace("\0", "").Replace("\uFEFF", "").Trim();
                        if (s.Length > 0) names.Add(s);
                    }
                    foreach (var s in names)
                        if (s.IndexOf("kali", StringComparison.OrdinalIgnoreCase) >= 0) return s;
                    if (names.Count > 0) _wslOther = names[0];
                }
            }
            catch { }
            return null;
        }

        private static string ToWslPath(string winPath)
        {
            if (string.IsNullOrEmpty(winPath) || winPath.Length < 2) return winPath;
            return "/mnt/" + char.ToLowerInvariant(winPath[0]) + winPath.Substring(2).Replace('\\', '/');
        }
    }
}
