using System;
using System.Diagnostics;
using System.Windows.Forms;

namespace ZapAudit
{
    public static class Program
    {
        [STAThread]
        public static int Main(string[] args)
        {
            if (args != null && args.Length > 0)
            {
                return CliMain.Main(args);
            }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            try
            {
                Application.Run(new MainForm());
                return 0;
            }
            catch (Exception ex)
            {
                Trace.Write("Fatal: " + ex);
                MessageBox.Show(
                    "ZapAudit не смог запуститься.\n\n" + ex.Message +
                    "\n\nЖурнал: " + Trace.LogPath,
                    "ZapAudit", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return 1;
            }
        }
    }
}
