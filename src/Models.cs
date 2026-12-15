using System;
using System.Collections.Generic;
using System.Globalization;

namespace ZapAudit
{
    public enum Risk
    {
        Info = 0,
        Low = 1,
        Medium = 2,
        High = 3
    }

    public sealed class HeaderItem
    {
        public string Name;
        public string Value;
    }

    public sealed class CookieInfo
    {
        public string Name;
        public bool Secure;
        public bool HttpOnly;
        public string SameSite;
        public string Domain;
        public string Path;
    }

    public sealed class IpDetails
    {
        public string Address;
        public string Reverse;
        public string Country;
        public string City;
        public string Org;
        public string Asn;
        public string Provider;
        public bool IsCdn;
        public string Note;
    }

    public sealed class TargetInfo
    {
        public string InputUrl;
        public string Host;
        public string Scheme;
        public string FinalUrl;
        public int StatusCode;
        public string Server;
        public string PoweredBy;
        public string PageTitle;
        public long? ContentLength;
        public int ResponseMs;
        public string TlsSubject;
        public string TlsIssuer;
        public DateTime? TlsExpires;
        public string TlsProtocol;
        public bool HttpsRedirect;
        public bool IsHttps;
        public string Error;
        public bool CdnDetected;
        public string CdnNote;
        public List<string> Technologies = new List<string>();
        public List<IpDetails> Addresses = new List<IpDetails>();
        public List<HeaderItem> Headers = new List<HeaderItem>();
        public List<CookieInfo> Cookies = new List<CookieInfo>();
        public List<Finding> PreflightFindings = new List<Finding>();
    }

    public sealed class Finding
    {
        public string Id;
        public string Key;
        public string Title;
        public Risk Risk;
        public string Confidence;
        public string Url;
        public string Method;
        public string Param;
        public string Attack;
        public string Evidence;
        public string Description;
        public string Solution;
        public string Reference;
        public string CweId;
        public string WascId;
        public string PluginId;
        public string Source;
        public string Verify;
        public string Impact;
        public string Fix;
        public List<string> Links = new List<string>();
        public List<string> Urls = new List<string>();
        public int Occurrences = 1;

        public string RiskText
        {
            get
            {
                switch (Risk)
                {
                    case Risk.High: return "Высокий";
                    case Risk.Medium: return "Средний";
                    case Risk.Low: return "Низкий";
                    default: return "Информация";
                }
            }
        }

        public string RiskShort
        {
            get
            {
                switch (Risk)
                {
                    case Risk.High: return "HIGH";
                    case Risk.Medium: return "MED";
                    case Risk.Low: return "LOW";
                    default: return "INFO";
                }
            }
        }
    }

    public sealed class ScanOptions
    {
        public string Url;
        public bool Active;
        public bool IncludeSubdomains;
        public bool InternetEnrichment = true;
        public int TimeoutMinutes = 12;
        public int MaxChildren = 60;
        public string ZapDirectory;
        public string JavaPath = "java.exe";
        public int ZapPort = 8090;
        public bool NucleiEnabled = true;
        public string NucleiPath = "";
        public int NucleiTimeoutMinutes = 12;
        public bool FfufEnabled;
        public string FfufPath = "";
        public string FfufWordlist = "";
        public bool SqlmapEnabled;
        public string SqlmapPython = "";
        public string SqlmapScript = "";
        public int SqlmapTimeoutMinutes = 10;
        public bool PayloadProbesEnabled;
        public string PayloadsPath = "";
        public int ProbePayloadLimit = 2;
        public int ProbeTimeoutSeconds = 6;
        public bool PcapEnabled;
        public string TsharkPath = "";
        public string CaptureInterface = "";
        public string PcapPath = "";
        public bool PassiveXss = true;

        /// <summary>Копия настроек для пакетного режима: у каждого сайта свой ScanOptions.</summary>
        public ScanOptions Copy()
        {
            return (ScanOptions)MemberwiseClone();
        }
    }

    public sealed class BatchEntry
    {
        public string Input;
        public string Url;
        public string Source;
        public string Error;

        public bool IsValid
        {
            get { return string.IsNullOrEmpty(Error) && !string.IsNullOrEmpty(Url); }
        }
    }

    public sealed class BatchItem
    {
        public string Input;
        public string Url;
        public string Source;
        public int Order;
        public ScanResult Result;
        public string Status = "pending";
        public string Error;
        public DateTime Started;
        public DateTime Finished;

        public bool Failed
        {
            get { return Status == "error" || Status == "cancelled"; }
        }

        public bool Done
        {
            get { return Status == "ok" || Status == "error" || Status == "cancelled"; }
        }

        public int FindingsCount
        {
            get { return Result == null ? 0 : Result.Findings.Count; }
        }

        public int Count(Risk risk)
        {
            return Result == null ? 0 : Result.Count(risk);
        }

        /// <summary>Самый высокий риск среди находок сайта.</summary>
        public Risk MaxRisk
        {
            get
            {
                Risk max = Risk.Info;
                if (Result != null)
                {
                    foreach (Finding finding in Result.Findings)
                    {
                        if (finding.Risk > max)
                        {
                            max = finding.Risk;
                        }
                    }
                }
                return max;
            }
        }

        public string RiskShort
        {
            get
            {
                switch (MaxRisk)
                {
                    case Risk.High: return "HIGH";
                    case Risk.Medium: return "MED";
                    case Risk.Low: return "LOW";
                    default: return "INFO";
                }
            }
        }
    }

    public sealed class BatchResult
    {
        public string Source;
        public string Format;
        public DateTime Started;
        public DateTime Finished;
        public bool ActiveScan;
        public string Error;
        public List<BatchItem> Items = new List<BatchItem>();

        public int TotalFindings
        {
            get
            {
                int total = 0;
                foreach (BatchItem item in Items)
                {
                    total += item.FindingsCount;
                }
                return total;
            }
        }

        public int CountSites(Risk risk)
        {
            int count = 0;
            foreach (BatchItem item in Items)
            {
                if (item.Status == "ok" && item.MaxRisk == risk)
                {
                    count++;
                }
            }
            return count;
        }

        public int CountErrors()
        {
            int count = 0;
            foreach (BatchItem item in Items)
            {
                if (item.Failed)
                {
                    count++;
                }
            }
            return count;
        }

        public int CountAtLeast(Risk risk)
        {
            int count = 0;
            foreach (BatchItem item in Items)
            {
                if (item.Result != null && item.Result.CountAtLeast(risk) > 0)
                {
                    count++;
                }
            }
            return count;
        }

        /// <summary>Сначала сайты с высоким риском, затем средние, низкие и инфо.</summary>
        public List<BatchItem> SortedItems()
        {
            List<BatchItem> list = new List<BatchItem>(Items);
            list.Sort(delegate(BatchItem a, BatchItem b)
            {
                int risk = ((int)b.MaxRisk).CompareTo((int)a.MaxRisk);
                if (risk != 0)
                {
                    return risk;
                }
                int findings = b.FindingsCount.CompareTo(a.FindingsCount);
                if (findings != 0)
                {
                    return findings;
                }
                int order = a.Order.CompareTo(b.Order);
                if (order != 0)
                {
                    return order;
                }
                return string.Compare(a.Url, b.Url, StringComparison.OrdinalIgnoreCase);
            });
            return list;
        }
    }

    public sealed class LoadTestOptions
    {
        public string Url;
        public int Rate = 20;
        public int DurationSeconds = 30;
        public int MaxVus = 100;
        public string K6Path = "";
    }

    public sealed class LoadTestResult
    {
        public string Url;
        public string K6Version;
        public DateTime Started;
        public DateTime Finished;
        public int Rate;
        public int DurationSeconds;
        public long Requests;
        public double RequestsPerSecond;
        public double FailedRate;
        public double AvgMs;
        public double P95Ms;
        public double P99Ms;
        public double MaxMs;
        public int VusMax;
        public int ExitCode;
        public string Error;
        public string Note;
        public string SummaryFile;
        public long DataSent;
        public long DataReceived;

        public bool HasError
        {
            get { return !string.IsNullOrEmpty(Error); }
        }
    }

    public sealed class LoadTestProgress
    {
        public string Stage;
        public int Percent;
        public string Message;
        public bool HasMetrics;
        public long Requests;
        public double Rps;
        public double FailedRate;
        public double P95Ms;
        public int Vus;
        public long DataSent;
        public long DataReceived;

        public LoadTestProgress(string stage, int percent, string message)
        {
            Stage = stage;
            Percent = percent;
            Message = message;
        }
    }

    /// <summary>Версия приложения и схемы JSON-отчёта (одно место для GUI, CLI и отчётов).</summary>
    public static class AppInfo
    {
        public const string Version = "1.6";
        public const int ReportSchema = 2;
    }

    /// <summary>
    /// Состояние отдельного модуля скана. Нужен, чтобы CI отличал «проверено, находок нет»
    /// от «модуль не отработал» (флаг --strict).
    /// </summary>
    public static class ModuleStatus
    {
        public const string Ok = "ok";
        public const string Disabled = "disabled";
        public const string Skipped = "skipped";
        public const string Missing = "missing";
        public const string Timeout = "timeout";
        public const string Failed = "failed";

        public static bool IsProblem(string status)
        {
            return status == Missing || status == Timeout || status == Failed;
        }

        public static string Text(string status)
        {
            switch (status)
            {
                case Ok: return "выполнен";
                case Disabled: return "отключён";
                case Skipped: return "пропущен";
                case Missing: return "не найден";
                case Timeout: return "прерван по таймауту";
                case Failed: return "ошибка";
                default: return status;
            }
        }
    }

    public sealed class ModuleState
    {
        public string Name;
        public string Status;
        public string Note;
    }

    public sealed class ScanResult
    {
        public string InputUrl;
        public bool IncludeSubdomains;
        public List<ModuleState> Modules = new List<ModuleState>();
        public TargetInfo Target;
        public List<Finding> Findings = new List<Finding>();
        public DateTime Started;
        public DateTime Finished;
        public string ZapVersion;
        public bool ActiveScan;
        public int PagesFound;
        public string NucleiVersion;
        public int NucleiTemplateCount;
        public string NucleiNote;
        public string FfufVersion;
        public int FfufPaths;
        public string FfufNote;
        public string SqlmapVersion;
        public int SqlmapUrls;
        public string SqlmapNote;
        public string PayloadsVersion;
        public int PayloadsEntries;
        public int PayloadsCategories;
        public string PayloadsNote;
        public int ProbeRequests;
        public int ProbeUrls;
        public string ProbeNote;
        public string PcapPath;
        public int PcapPackets;
        public string PcapNote;
        public string PcapVersion;
        public int XssUrls;
        public string XssNote;
        public List<string> DiscoveredUrls = new List<string>();
        public string Error;
        public List<string> Log = new List<string>();

        public int Count(Risk risk)
        {
            int count = 0;
            foreach (Finding finding in Findings)
            {
                if (finding.Risk == risk)
                {
                    count++;
                }
            }
            return count;
        }

        public void SetModule(string name, string status, string note)
        {
            foreach (ModuleState state in Modules)
            {
                if (string.Equals(state.Name, name, StringComparison.OrdinalIgnoreCase))
                {
                    state.Status = status;
                    state.Note = note == null ? "" : note;
                    return;
                }
            }
            ModuleState added = new ModuleState();
            added.Name = name;
            added.Status = status;
            added.Note = note == null ? "" : note;
            Modules.Add(added);
        }

        public string ModuleStatusOf(string name)
        {
            foreach (ModuleState state in Modules)
            {
                if (string.Equals(state.Name, name, StringComparison.OrdinalIgnoreCase))
                {
                    return state.Status;
                }
            }
            return "";
        }

        /// <summary>Модули, которые были включены, но не отработали полностью.</summary>
        public List<ModuleState> ProblemModules()
        {
            List<ModuleState> list = new List<ModuleState>();
            foreach (ModuleState state in Modules)
            {
                if (ModuleStatus.IsProblem(state.Status))
                {
                    list.Add(state);
                }
            }
            return list;
        }

        public int CountAtLeast(Risk risk)
        {
            int count = 0;
            foreach (Finding finding in Findings)
            {
                if (finding.Risk >= risk)
                {
                    count++;
                }
            }
            return count;
        }
    }

    public sealed class AuditProgress
    {
        public string Stage;
        public int Percent;
        public string Message;

        public AuditProgress(string stage, int percent, string message)
        {
            Stage = stage;
            Percent = percent;
            Message = message;
        }
    }

    public sealed class CveCandidate
    {
        public string Id;
        public string Summary;
        public string Severity;
        public double Score;
        public DateTime Published;
        public string Url;
        public string Product;
    }

    public static class Fmt
    {
        public static string Duration(TimeSpan span)
        {
            if (span.TotalHours >= 1)
            {
                return ((int)span.TotalHours) + " ч " + span.Minutes + " мин";
            }
            if (span.TotalMinutes >= 1)
            {
                return ((int)span.TotalMinutes) + " мин " + span.Seconds + " с";
            }
            return Math.Max(1, (int)span.TotalSeconds) + " с";
        }

        /// <summary>
        /// Компактная длительность для узких колонок таблицы: «45с», «3м 12с»,
        /// «1ч 05м». Полный вариант остаётся в подсказке и отчётах.
        /// </summary>
        public static string DurationShort(TimeSpan span)
        {
            if (span.TotalHours >= 1)
            {
                return ((int)span.TotalHours) + "ч " + span.Minutes.ToString("00") + "м";
            }
            if (span.TotalMinutes >= 1)
            {
                return ((int)span.TotalMinutes) + "м " + span.Seconds + "с";
            }
            return Math.Max(1, (int)span.TotalSeconds) + "с";
        }

        public static string Number(long value)
        {
            return value.ToString("N0", CultureInfo.CurrentCulture);
        }

        /// <summary>Объём трафика в удобных единицах (для метрик k6).</summary>
        public static string Bytes(long value)
        {
            if (value < 1024)
            {
                return value + " Б";
            }
            if (value < 1024L * 1024)
            {
                return (value / 1024.0).ToString("0.0", CultureInfo.CurrentCulture) + " КБ";
            }
            if (value < 1024L * 1024 * 1024)
            {
                return (value / (1024.0 * 1024)).ToString("0.0", CultureInfo.CurrentCulture) + " МБ";
            }
            return (value / (1024.0 * 1024 * 1024)).ToString("0.00", CultureInfo.CurrentCulture) + " ГБ";
        }

        public static string Date(DateTime value)
        {
            return value.ToString("dd.MM.yyyy HH:mm", CultureInfo.CurrentCulture);
        }

        public static string Clip(string value, int max)
        {
            if (strEmpty(value))
            {
                return "";
            }
            value = value.Replace("\r", " ").Replace("\n", " ").Trim();
            if (value.Length <= max)
            {
                return value;
            }
            return value.Substring(0, Math.Max(0, max - 1)) + "…";
        }

        public static bool strEmpty(string value)
        {
            return string.IsNullOrEmpty(value) || value.Trim().Length == 0;
        }

        public static string Html(string value)
        {
            if (value == null)
            {
                return "";
            }
            return value.Replace("&", "&amp;")
                        .Replace("<", "&lt;")
                        .Replace(">", "&gt;")
                        .Replace("\"", "&quot;");
        }

        public static string Plain(string html)
        {
            if (strEmpty(html))
            {
                return "";
            }

            string text = html;
            text = System.Text.RegularExpressions.Regex.Replace(text, "<br\\s*/?>", "\n", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            text = System.Text.RegularExpressions.Regex.Replace(text, "</p>", "\n\n", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            text = System.Text.RegularExpressions.Regex.Replace(text, "<[^>]+>", "", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            text = text.Replace("&nbsp;", " ")
                       .Replace("&amp;", "&")
                       .Replace("&lt;", "<")
                       .Replace("&gt;", ">")
                       .Replace("&quot;", "\"")
                       .Replace("&#39;", "'");
            text = System.Text.RegularExpressions.Regex.Replace(text, "[ \t]+", " ");
            text = System.Text.RegularExpressions.Regex.Replace(text, "\\n{3,}", "\n\n");
            return text.Trim();
        }
    }
}
