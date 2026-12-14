using System;
using System.Collections;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Text;
using System.Web.Script.Serialization;
using System.Windows.Forms;

namespace RangeSentinel
{
    /// <summary>启动器设置（唯一设置入口）。服务统一为 Go 版（rangesentinel-go.exe），不再有 Python/Go 之分。</summary>
    internal sealed class SettingsForm : Form
    {
        private static readonly Color SBG = ColorTranslator.FromHtml("#0F141A");
        private static readonly Color SCARD = ColorTranslator.FromHtml("#161D26");
        private static readonly Color SLINE = ColorTranslator.FromHtml("#26313E");
        private static readonly Color SFG = ColorTranslator.FromHtml("#DBE6F1");
        private static readonly Color SMUTED = ColorTranslator.FromHtml("#7B8EA6");
        private static readonly Color SDIM = ColorTranslator.FromHtml("#4D5F73");

        private static readonly JavaScriptSerializer JS = new JavaScriptSerializer();

        private readonly string _root, _base;
        private readonly TextBox _port = new TextBox();
        private readonly TextBox _scope = new TextBox();
        private readonly CheckBox _cbDemo = new CheckBox();
        private readonly CheckedListBox _weapons = new CheckedListBox();
        private readonly CheckedListBox _conns = new CheckedListBox();
        private readonly List<Dictionary<string, object>> _wlist = new List<Dictionary<string, object>>();
        private readonly List<bool> _wOrig = new List<bool>();
        private readonly List<string> _wIds = new List<string>();
        private readonly List<string> _connIds = new List<string>();
        private readonly List<bool> _connOrig = new List<bool>();
        private Dictionary<string, object> _connCfg = new Dictionary<string, object>();
        private readonly string _scopeOrig;
        public string ResultMessage = "";

        public SettingsForm(string root, string baseUrl, int port, bool demo, string scopeRaw)
        {
            _root = root; _base = baseUrl; _scopeOrig = scopeRaw ?? "";
            Text = "Range Sentinel 设置";
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false; MinimizeBox = false;
            StartPosition = FormStartPosition.CenterParent;
            BackColor = SBG; ForeColor = SFG;
            Font = new Font("Microsoft YaHei UI", 9f);

            int y = 12;
            AddLabel("设置（唯一入口：态势台和大屏里没有设置按钮）", 16, y, 520, SFG, 10f, true); y += 30;

            AddLabel("服务端口", 16, y + 4, 70, SMUTED);
            _port.Text = port.ToString(); _port.BackColor = ColorTranslator.FromHtml("#0B1015"); _port.ForeColor = SFG;
            _port.BorderStyle = BorderStyle.FixedSingle; _port.Font = new Font("Consolas", 10f);
            _port.SetBounds(90, y, 70, 24); Controls.Add(_port);
            AddLabel("data/<端口> · 端口改动在下次启动启动器后生效", 170, y + 4, 360, SDIM); y += 32;

            _cbDemo.Text = "首次启动重放演示（192.0.2.0/24 剧本）"; _cbDemo.ForeColor = SFG; _cbDemo.AutoSize = true;
            _cbDemo.Checked = demo; _cbDemo.SetBounds(16, y, 400, 22); Controls.Add(_cbDemo); y += 32;

            AddLabel("授权范围（CIDR / IP / 域名，! 排除；写入事件流）", 16, y, 360, SMUTED); y += 22;
            _scope.Multiline = true; _scope.ScrollBars = ScrollBars.Vertical; _scope.WordWrap = true;
            _scope.BackColor = ColorTranslator.FromHtml("#0B1015"); _scope.ForeColor = SFG;
            _scope.BorderStyle = BorderStyle.FixedSingle; _scope.Font = new Font("Consolas", 9f);
            _scope.Text = _scopeOrig; _scope.SetBounds(16, y, 524, 48); Controls.Add(_scope); y += 56;

            AddLabel("武器库（勾选 = 允许 Agent 自动使用；未勾选不下发）", 16, y, 380, SMUTED); y += 22;
            _weapons.BackColor = ColorTranslator.FromHtml("#0B1015"); _weapons.ForeColor = SFG;
            _weapons.BorderStyle = BorderStyle.FixedSingle; _weapons.CheckOnClick = true;
            _weapons.SetBounds(16, y, 524, 108); Controls.Add(_weapons); y += 116;
            LoadWeapons();

            AddLabel("接入（Agent 镜像 / JSONL / CTFd / Suricata / 通用）", 16, y, 420, SMUTED); y += 22;
            _conns.BackColor = ColorTranslator.FromHtml("#0B1015"); _conns.ForeColor = SFG;
            _conns.BorderStyle = BorderStyle.FixedSingle; _conns.CheckOnClick = true;
            _conns.SetBounds(16, y, 524, 96); Controls.Add(_conns); y += 104;
            LoadConnectors();

            AddLabel("保存后写入 launcher.json / weapons.json / config.json；服务在跑时立即生效。",
                16, y + 2, 524, SDIM, 8.5f); y += 40;

            var save = new Button
            {
                Text = "保存", Size = new Size(96, 30), Location = new Point(444, y),
                FlatStyle = FlatStyle.Flat, BackColor = ColorTranslator.FromHtml("#1F6F3F"), ForeColor = Color.White,
                Cursor = Cursors.Hand, UseVisualStyleBackColor = false
            };
            save.FlatAppearance.BorderSize = 0; save.Click += (s, e) => OnSave();
            Controls.Add(save);
            var cancel = new Button
            {
                Text = "取消", Size = new Size(96, 30), Location = new Point(340, y),
                FlatStyle = FlatStyle.Flat, BackColor = SCARD, ForeColor = SFG, Cursor = Cursors.Hand, UseVisualStyleBackColor = false
            };
            cancel.FlatAppearance.BorderSize = 0; cancel.FlatAppearance.BorderColor = SLINE;
            cancel.Click += (s, e) => { DialogResult = DialogResult.Cancel; Close(); };
            Controls.Add(cancel);
            ClientSize = new Size(560, y + 44);
        }

        private void AddLabel(string text, int x, int y, int w, Color c, float size = 9f, bool bold = false)
        {
            Controls.Add(new Label
            {
                Text = text, Location = new Point(x, y), Size = new Size(w, 20), ForeColor = c,
                BackColor = SBG, Font = new Font("Microsoft YaHei UI", size, bold ? FontStyle.Bold : FontStyle.Regular)
            });
        }

        private static string Str(Dictionary<string, object> d, string k)
        {
            object v;
            return d.TryGetValue(k, out v) && v != null ? v.ToString() : "";
        }

        private void LoadWeapons()
        {
            var wp = Path.Combine(_root, "weapons.json");
            if (!File.Exists(wp)) return;
            try
            {
                var obj = JS.DeserializeObject(File.ReadAllText(wp, Encoding.UTF8)) as Dictionary<string, object>;
                if (obj == null || !obj.ContainsKey("weapons")) return;
                var arr = obj["weapons"] as IEnumerable;
                if (arr == null) return;
                foreach (var it in arr)
                {
                    var d = it as Dictionary<string, object>;
                    if (d == null) continue;
                    _wlist.Add(d);
                    bool auto = d.ContainsKey("auto") && d["auto"] is bool && (bool)d["auto"];
                    _wOrig.Add(auto);
                    _wIds.Add(Str(d, "id"));
                    _weapons.Items.Add(string.Format("[{0}] {1}  ({2} · {3})",
                        Str(d, "risk"), Str(d, "name"), Str(d, "id"), Str(d, "tool")), auto);
                }
            }
            catch { }
        }

        private void LoadConnectors()
        {
            var cp = Path.Combine(_root, "config.json");
            if (!File.Exists(cp)) return;
            try
            {
                var rootObj = JS.DeserializeObject(File.ReadAllText(cp, Encoding.UTF8)) as Dictionary<string, object>;
                if (rootObj == null) return;
                object cm;
                if (!rootObj.TryGetValue("connectors", out cm)) return;
                var m = cm as Dictionary<string, object>;
                if (m == null) return;
                _connCfg = m;
                foreach (var kv in m)
                {
                    var d = kv.Value as Dictionary<string, object>;
                    bool en = d != null && d.ContainsKey("enabled") && d["enabled"] is bool && (bool)d["enabled"];
                    _connIds.Add(kv.Key); _connOrig.Add(en);
                    string extra = "";
                    if (d != null)
                    {
                        object v;
                        if (d.TryGetValue("path", out v) && v != null && v.ToString().Length > 0) extra = " · " + v;
                        else if (d.TryGetValue("url", out v) && v != null && v.ToString().Length > 0) extra = " · " + v;
                        else if (d.TryGetValue("eve", out v) && v != null && v.ToString().Length > 0) extra = " · " + v;
                    }
                    _conns.Items.Add(kv.Key + extra, en);
                }
            }
            catch { }
        }

        private void OnSave()
        {
            int port;
            if (!int.TryParse(_port.Text.Trim(), out port) || port < 1 || port > 65535)
            {
                MessageBox.Show(this, "端口不合法（1-65535）", "设置", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            var notes = new List<string>();
            bool online = MainForm.HttpGet(_base + "/health", 800) != null;

            // 1) launcher.json
            string scopeNew = _scope.Text.Trim();
            bool scopeChanged = scopeNew != (_scopeOrig ?? "");
            var cfg = new Dictionary<string, object> { { "port", port }, { "demo", _cbDemo.Checked } };
            if (scopeChanged && scopeNew.Length > 0) cfg["pending_scope"] = scopeNew;
            try
            {
                File.WriteAllText(Path.Combine(_root, "launcher.json"), JS.Serialize(cfg), new UTF8Encoding(false));
                notes.Add("launcher.json 已保存");
            }
            catch (Exception ex) { notes.Add("launcher.json 写入失败：" + ex.Message); }

            // 2) weapons.json + 在线下发
            bool wChanged = false;
            for (int i = 0; i < _wlist.Count; i++)
            {
                bool chk = _weapons.GetItemChecked(i);
                if (chk == _wOrig[i]) continue;
                _wlist[i]["auto"] = chk;
                wChanged = true;
                if (online)
                {
                    string id = _wIds[i];
                    var resp = MainForm.HttpPost(_base + "/weapons/" + Uri.EscapeDataString(id) + "/enabled",
                        "{\"enabled\":" + (chk ? "true" : "false") + "}", 2500);
                    notes.Add("武器 " + id + ": " + (resp != null ? "已下发" : "下发失败"));
                }
            }
            if (wChanged)
            {
                try
                {
                    File.WriteAllText(Path.Combine(_root, "weapons.json"),
                        JS.Serialize(new Dictionary<string, object> { { "weapons", _wlist } }), new UTF8Encoding(false));
                    notes.Add("weapons.json 已保存");
                }
                catch (Exception ex) { notes.Add("weapons.json 写入失败：" + ex.Message); }
            }

            // 3) connectors（config.json）→ 在线时 /reload 立即生效
            bool cChanged = false;
            for (int i = 0; i < _connIds.Count; i++)
            {
                bool chk = _conns.GetItemChecked(i);
                if (chk == _connOrig[i]) continue;
                var d = _connCfg[_connIds[i]] as Dictionary<string, object>;
                if (d != null) { d["enabled"] = chk; cChanged = true; }
            }
            if (cChanged)
            {
                try
                {
                    File.WriteAllText(Path.Combine(_root, "config.json"),
                        JS.Serialize(new Dictionary<string, object> { { "connectors", _connCfg } }), new UTF8Encoding(false));
                    if (online)
                    {
                        var rr = MainForm.HttpPost(_base + "/reload", "{}", 2500);
                        notes.Add(rr != null ? "接入已保存并立即生效" : "接入已保存（/reload 失败）");
                    }
                    else notes.Add("接入已保存（服务启动后生效）");
                }
                catch (Exception ex) { notes.Add("config.json 写入失败：" + ex.Message); }
            }

            // 4) 授权范围
            if (scopeChanged && scopeNew.Length > 0)
            {
                if (online)
                {
                    var resp = MainForm.HttpPost(_base + "/scope",
                        JS.Serialize(new Dictionary<string, object> { { "raw", scopeNew }, { "note", "启动器设置" } }), 2500);
                    notes.Add(resp != null ? "授权范围已写入事件流" : "授权范围写入失败（检查 SENTINEL_TOKEN）");
                }
                else notes.Add("服务未启动：授权范围会在下次启动后写入");
            }
            ResultMessage = string.Join("；", notes.ToArray());
            DialogResult = DialogResult.OK;
            Close();
        }
    }
}
