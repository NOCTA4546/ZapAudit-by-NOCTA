using System;
using System.IO;
using System.Text;

namespace ZapAudit
{
    public static class Trace
    {
        private static readonly object Sync = new object();

        public static string Directory
        {
            get
            {
                return Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "ZapAudit");
            }
        }

        public static string LogPath
        {
            get { return Path.Combine(Directory, "app.log"); }
        }

        public static void Write(string message)
        {
            try
            {
                lock (Sync)
                {
                    if (!System.IO.Directory.Exists(Directory))
                    {
                        System.IO.Directory.CreateDirectory(Directory);
                    }

                    if (File.Exists(LogPath) && new FileInfo(LogPath).Length > 1024 * 1024)
                    {
                        File.Delete(LogPath);
                    }

                    File.AppendAllText(LogPath,
                        DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss.fff") + "  " + message + Environment.NewLine,
                        new UTF8Encoding(true));
                }
            }
            catch
            {
                // Tracing must never break the audit.
            }
        }
    }
}
