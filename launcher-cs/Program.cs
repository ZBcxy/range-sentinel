using System;
using System.Windows.Forms;

namespace RangeSentinel
{
    internal static class Program
    {
        [STAThread]
        private static void Main(string[] args)
        {
            try { Win32.SetProcessDPIAware(); } catch { }
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            string shot = null;
            int port = 8787;
            bool autoStart = false;
            string probe = null;
            string stopProbe = null;
            bool portFromArgs = false;
            for (int i = 0; i < args.Length; i++)
            {
                if (args[i] == "--shot" && i + 1 < args.Length) shot = args[i + 1];
                if (args[i] == "--port" && i + 1 < args.Length) { int.TryParse(args[++i], out port); portFromArgs = true; }
                if (args[i] == "--autostart") autoStart = true;
                if (args[i] == "--kiosk-probe" && i + 1 < args.Length) probe = args[i + 1];
                if (args[i] == "--stop-probe" && i + 1 < args.Length) stopProbe = args[i + 1];
            }

            if (stopProbe != null)
            {
                string b = "http://127.0.0.1:" + port;
                var r = MainForm.HttpPost(b + "/shutdown", "{}", 1500);
                bool gone = false;
                for (int i = 0; i < 24; i++)
                {
                    System.Threading.Thread.Sleep(250);
                    if (MainForm.HttpGet(b + "/health", 600) == null) { gone = true; break; }
                }
                System.IO.File.WriteAllText(stopProbe,
                    "post=" + (r ?? "null") + "\ngone=" + gone);
                return;
            }

            if (probe != null)
            {
                var b = MainForm.FindBrowser();
                string line = b == null
                    ? "browser: (none) → 回退到默认浏览器 + F11"
                    : "browser: " + b + "\r\nargs: --app=\"http://127.0.0.1:" + port +
                      "/?kiosk=1\" --start-fullscreen --new-window";
                System.IO.File.WriteAllText(probe, line);
                return;
            }

            Application.Run(new MainForm(port, shot, autoStart, portFromArgs));
        }
    }

    internal static class Win32
    {
        [System.Runtime.InteropServices.DllImport("user32.dll")]
        internal static extern bool SetProcessDPIAware();
    }
}
