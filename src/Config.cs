using System;
using System.Collections.Generic;
using System.IO;

namespace ZapAudit
{
    public sealed class AppConfig
    {
        public string ZapDirectory { get; set; }
        public string JavaPath { get; set; }
        public int ZapPort { get; set; }
        public int ActiveTimeoutMinutes { get; set; }
        public bool InternetEnrichment { get; set; }
        public string LastUrl { get; set; }
        public bool NucleiEnabled { get; set; }
        public string NucleiPath { get; set; }
        public int NucleiTimeoutMinutes { get; set; }
        public string K6Path { get; set; }
        public int LoadRate { get; set; }
        public int LoadDurationSeconds { get; set; }
        public bool FfufEnabled { get; set; }
        public string FfufPath { get; set; }
        public string FfufWordlist { get; set; }
        public bool SqlmapEnabled { get; set; }
        public string SqlmapPython { get; set; }
        public string SqlmapScript { get; set; }
        public int SqlmapTimeoutMinutes { get; set; }
        public bool PayloadProbesEnabled { get; set; }
        public string PayloadsPath { get; set; }
        public int ProbePayloadLimit { get; set; }
        public int ProbeTimeoutSeconds { get; set; }
        public bool PcapEnabled { get; set; }
        public string TsharkPath { get; set; }
        public string CaptureInterface { get; set; }
        public bool PassiveXss { get; set; }
        public string ThemeName { get; set; }
        public string LastBatchFile { get; set; }

        public AppConfig()
        {
            ZapDirectory = "";
            JavaPath = "java.exe";
            ZapPort = 8090;
            ActiveTimeoutMinutes = 12;
            InternetEnrichment = true;
            LastUrl = "";
            NucleiEnabled = true;
            NucleiPath = "";
            NucleiTimeoutMinutes = 12;
            K6Path = "";
            LoadRate = 20;
            LoadDurationSeconds = 30;
            FfufEnabled = false;
            FfufPath = "";
            FfufWordlist = "";
            SqlmapEnabled = false;
            SqlmapPython = "";
            SqlmapScript = "";
            SqlmapTimeoutMinutes = 10;
            PayloadProbesEnabled = false;
            PayloadsPath = "";
            ProbePayloadLimit = 2;
            ProbeTimeoutSeconds = 6;
            PcapEnabled = false;
            TsharkPath = "";
            CaptureInterface = "";
            PassiveXss = true;
            ThemeName = "dark";
            LastBatchFile = "";
        }
    }

    public static class Config
    {
        public static string Directory
        {
            get { return Trace.Directory; }
        }

        public static string PathName
        {
            get { return Path.Combine(Directory, "config.json"); }
        }

        public static AppConfig Load()
        {
            AppConfig config = new AppConfig();

            try
            {
                if (File.Exists(PathName))
                {
                    Dictionary<string, object> obj = Json.Object(Json.Parse(File.ReadAllText(PathName)));
                    if (obj != null)
                    {
                        if (obj.ContainsKey("ZapDirectory")) config.ZapDirectory = Json.Str(obj, "ZapDirectory");
                        if (obj.ContainsKey("JavaPath")) config.JavaPath = Json.Str(obj, "JavaPath");
                        if (obj.ContainsKey("ZapPort")) config.ZapPort = Json.Int(obj, "ZapPort");
                        if (obj.ContainsKey("ActiveTimeoutMinutes")) config.ActiveTimeoutMinutes = Json.Int(obj, "ActiveTimeoutMinutes");
                        if (obj.ContainsKey("InternetEnrichment")) config.InternetEnrichment = Json.Bool(obj, "InternetEnrichment");
                        if (obj.ContainsKey("LastUrl")) config.LastUrl = Json.Str(obj, "LastUrl");
                        if (obj.ContainsKey("NucleiEnabled")) config.NucleiEnabled = Json.Bool(obj, "NucleiEnabled");
                        if (obj.ContainsKey("NucleiPath")) config.NucleiPath = Json.Str(obj, "NucleiPath");
                        if (obj.ContainsKey("NucleiTimeoutMinutes")) config.NucleiTimeoutMinutes = Json.Int(obj, "NucleiTimeoutMinutes");
                        if (obj.ContainsKey("K6Path")) config.K6Path = Json.Str(obj, "K6Path");
                        if (obj.ContainsKey("LoadRate")) config.LoadRate = Json.Int(obj, "LoadRate");
                        if (obj.ContainsKey("LoadDurationSeconds")) config.LoadDurationSeconds = Json.Int(obj, "LoadDurationSeconds");
                        if (obj.ContainsKey("FfufEnabled")) config.FfufEnabled = Json.Bool(obj, "FfufEnabled");
                        if (obj.ContainsKey("FfufPath")) config.FfufPath = Json.Str(obj, "FfufPath");
                        if (obj.ContainsKey("FfufWordlist")) config.FfufWordlist = Json.Str(obj, "FfufWordlist");
                        if (obj.ContainsKey("SqlmapEnabled")) config.SqlmapEnabled = Json.Bool(obj, "SqlmapEnabled");
                        if (obj.ContainsKey("SqlmapPython")) config.SqlmapPython = Json.Str(obj, "SqlmapPython");
                        if (obj.ContainsKey("SqlmapScript")) config.SqlmapScript = Json.Str(obj, "SqlmapScript");
                        if (obj.ContainsKey("SqlmapTimeoutMinutes")) config.SqlmapTimeoutMinutes = Json.Int(obj, "SqlmapTimeoutMinutes");
                        if (obj.ContainsKey("PayloadProbesEnabled")) config.PayloadProbesEnabled = Json.Bool(obj, "PayloadProbesEnabled");
                        if (obj.ContainsKey("PayloadsPath")) config.PayloadsPath = Json.Str(obj, "PayloadsPath");
                        if (obj.ContainsKey("ProbePayloadLimit")) config.ProbePayloadLimit = Json.Int(obj, "ProbePayloadLimit");
                        if (obj.ContainsKey("ProbeTimeoutSeconds")) config.ProbeTimeoutSeconds = Json.Int(obj, "ProbeTimeoutSeconds");
                        if (obj.ContainsKey("PcapEnabled")) config.PcapEnabled = Json.Bool(obj, "PcapEnabled");
                        if (obj.ContainsKey("TsharkPath")) config.TsharkPath = Json.Str(obj, "TsharkPath");
                        if (obj.ContainsKey("CaptureInterface")) config.CaptureInterface = Json.Str(obj, "CaptureInterface");
                        if (obj.ContainsKey("PassiveXss")) config.PassiveXss = Json.Bool(obj, "PassiveXss");
                        if (obj.ContainsKey("ThemeName")) config.ThemeName = Json.Str(obj, "ThemeName");
                        if (obj.ContainsKey("LastBatchFile")) config.LastBatchFile = Json.Str(obj, "LastBatchFile");
                    }
                }
            }
            catch (Exception ex)
            {
                Trace.Write("Config load failed: " + ex.Message);
            }

            if (string.IsNullOrEmpty(config.ZapDirectory) || !ZapLocator.IsValidDirectory(config.ZapDirectory))
            {
                config.ZapDirectory = ZapLocator.FindDirectory("");
            }
            if (string.IsNullOrEmpty(config.JavaPath))
            {
                config.JavaPath = "java.exe";
            }
            if (config.ZapPort < 1024 || config.ZapPort > 65000)
            {
                config.ZapPort = 8090;
            }
            if (config.ActiveTimeoutMinutes < 3 || config.ActiveTimeoutMinutes > 60)
            {
                config.ActiveTimeoutMinutes = 12;
            }
            if (config.NucleiTimeoutMinutes < 2 || config.NucleiTimeoutMinutes > 60)
            {
                config.NucleiTimeoutMinutes = 12;
            }
            if (config.LoadRate < 1 || config.LoadRate > 200)
            {
                config.LoadRate = 20;
            }
            if (config.LoadDurationSeconds < 10 || config.LoadDurationSeconds > 300)
            {
                config.LoadDurationSeconds = 30;
            }
            if (config.SqlmapTimeoutMinutes < 2 || config.SqlmapTimeoutMinutes > 30)
            {
                config.SqlmapTimeoutMinutes = 10;
            }
            if (config.ProbePayloadLimit < 1 || config.ProbePayloadLimit > 5)
            {
                config.ProbePayloadLimit = 2;
            }
            if (config.ProbeTimeoutSeconds < 3 || config.ProbeTimeoutSeconds > 30)
            {
                config.ProbeTimeoutSeconds = 6;
            }
            if (!string.Equals(config.ThemeName, "light", StringComparison.OrdinalIgnoreCase))
            {
                config.ThemeName = "dark";
            }

            return config;
        }

        public static void Save(AppConfig config)
        {
            try
            {
                if (!System.IO.Directory.Exists(Directory))
                {
                    System.IO.Directory.CreateDirectory(Directory);
                }
                File.WriteAllText(PathName, Json.Write(config), new System.Text.UTF8Encoding(true));
            }
            catch (Exception ex)
            {
                Trace.Write("Config save failed: " + ex.Message);
            }
        }
    }

    public static class ZapLocator
    {
        public static string[] CommonDirectories()
        {
            List<string> dirs = new List<string>();
            dirs.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "ZAP", "Zed Attack Proxy"));
            dirs.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "ZAP", "Zed Attack Proxy"));
            dirs.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ZAP", "Zed Attack Proxy"));
            dirs.Add(@"C:\ZAP");
            dirs.Add(@"C:\tools\ZAP");
            return dirs.ToArray();
        }

        public static string FindDirectory(string preferred)
        {
            if (!string.IsNullOrEmpty(preferred) && IsValidDirectory(preferred))
            {
                return preferred;
            }

            foreach (string dir in CommonDirectories())
            {
                if (IsValidDirectory(dir))
                {
                    return dir;
                }
            }
            return "";
        }

        public static bool IsValidDirectory(string dir)
        {
            try
            {
                return !string.IsNullOrEmpty(dir) && Directory.Exists(dir) && FindJar(dir) != "";
            }
            catch
            {
                return false;
            }
        }

        public static string FindJar(string dir)
        {
            if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir))
            {
                return "";
            }

            string[] files = Directory.GetFiles(dir, "zap-*.jar");
            string best = "";
            Version bestVersion = new Version(0, 0);

            foreach (string file in files)
            {
                string name = Path.GetFileName(file).ToLowerInvariant();
                if (name.Contains("source") || name.Contains("javadoc"))
                {
                    continue;
                }

                try
                {
                    if (new FileInfo(file).Length < 500 * 1024)
                    {
                        continue;
                    }
                }
                catch
                {
                    continue;
                }

                string versionText = Path.GetFileNameWithoutExtension(file).Substring(4);
                Version version;
                if (!Version.TryParse(versionText, out version))
                {
                    version = new Version(0, 0);
                }

                if (best == "" || version > bestVersion)
                {
                    best = file;
                    bestVersion = version;
                }
            }

            return best;
        }

        public static string FindJava(string preferred)
        {
            if (!string.IsNullOrEmpty(preferred) && File.Exists(preferred))
            {
                return preferred;
            }

            string home = Environment.GetEnvironmentVariable("JAVA_HOME");
            if (!string.IsNullOrEmpty(home))
            {
                string candidate = Path.Combine(home, "bin", "java.exe");
                if (File.Exists(candidate))
                {
                    return candidate;
                }
            }

            string oracle = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonProgramFiles),
                "Oracle", "Java", "javapath", "java.exe");
            if (File.Exists(oracle))
            {
                return oracle;
            }

            string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string javaRoot = Path.Combine(programFiles, "Java");
            if (Directory.Exists(javaRoot))
            {
                string[] dirs = Directory.GetDirectories(javaRoot);
                Array.Sort(dirs);
                Array.Reverse(dirs);
                foreach (string dir in dirs)
                {
                    string candidate = Path.Combine(dir, "bin", "java.exe");
                    if (File.Exists(candidate))
                    {
                        return candidate;
                    }
                }
            }

            return "java.exe";
        }
    }
}
