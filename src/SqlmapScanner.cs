using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace ZapAudit
{
    /// <summary>
    /// Поиск portable-связки sqlmap: python.exe и sqlmap.py рядом с программой.
    /// </summary>
    public static class SqlmapLocator
    {
        public static string FindPython(string preferred)
        {
            if (!string.IsNullOrEmpty(preferred))
            {
                string trimmed = preferred.Trim().Trim('"');
                try
                {
                    if (Directory.Exists(trimmed))
                    {
                        string inside = Path.Combine(trimmed, "python.exe");
                        if (File.Exists(inside))
                        {
                            return inside;
                        }
                    }
                    if (File.Exists(trimmed))
                    {
                        return trimmed;
                    }
                }
                catch { }
            }

            string baseDir = AppDomain.CurrentDomain.BaseDirectory;
            string[] local = new string[]
            {
                Path.Combine(baseDir, "tools", "python", "python.exe"),
                Path.Combine(baseDir, "tools", "python.exe"),
                Path.Combine(baseDir, "python", "python.exe")
            };
            foreach (string candidate in local)
            {
                try
                {
                    if (File.Exists(candidate))
                    {
                        return candidate;
                    }
                }
                catch { }
            }

            string path = Environment.GetEnvironmentVariable("PATH");
            if (!string.IsNullOrEmpty(path))
            {
                foreach (string part in path.Split(';'))
                {
                    if (part.Trim().Length == 0)
                    {
                        continue;
                    }
                    try
                    {
                        string candidate = Path.Combine(part.Trim(), "python.exe");
                        if (File.Exists(candidate))
                        {
                            return candidate;
                        }
                    }
                    catch { }
                }
            }

            return "";
        }

        public static string FindScript(string preferred)
        {
            if (!string.IsNullOrEmpty(preferred))
            {
                string trimmed = preferred.Trim().Trim('"');
                try
                {
                    if (Directory.Exists(trimmed))
                    {
                        string inside = Path.Combine(trimmed, "sqlmap.py");
                        if (File.Exists(inside))
                        {
                            return inside;
                        }
                    }
                    if (File.Exists(trimmed))
                    {
                        return trimmed;
                    }
                }
                catch { }
            }

            string baseDir = AppDomain.CurrentDomain.BaseDirectory;
            string[] local = new string[]
            {
                Path.Combine(baseDir, "tools", "sqlmap", "sqlmap.py"),
                Path.Combine(baseDir, "sqlmap", "sqlmap.py"),
                Path.Combine(baseDir, "sqlmap.py")
            };
            foreach (string candidate in local)
            {
                try
                {
                    if (File.Exists(candidate))
                    {
                        return candidate;
                    }
                }
                catch { }
            }

            return "";
        }

        public static bool IsAvailable(string python, string script)
        {
            return !string.IsNullOrEmpty(python) && File.Exists(python) &&
                   !string.IsNullOrEmpty(script) && File.Exists(script);
        }
    }

    /// <summary>
    /// Обнаружение SQL-инъекций через sqlmap в неразрушающем режиме:
    /// только boolean-based и error-based проверки, без дампа данных,
    /// чтения файлов и выполнения команд.
    /// </summary>
    public static class SqlmapScanner
    {
        public static readonly string SafeTechnique = "BE";
        public static readonly int MaxUrls = 6;

        public static List<Finding> Scan(string python, string script, string url, int timeoutMinutes,
            IProgress<AuditProgress> progress, CancellationToken token, Action<string> log,
            out string error)
        {
            List<Finding> findings = new List<Finding>();
            error = "";

            string outputDir = Path.Combine(Path.GetTempPath(),
                "zapaudit-sqlmap-" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(outputDir);

                StringBuilder args = new StringBuilder();
                args.Append(ProcessRunner.Quote(script));
                args.Append(" --url ").Append(ProcessRunner.Quote(url));
                args.Append(" --batch --level=1 --risk=1");
                args.Append(" --technique=").Append(SafeTechnique);
                args.Append(" --timeout=10 --retries=1 --threads=2");
                args.Append(" --disable-coloring --flush-session");
                args.Append(" --output-dir ").Append(ProcessRunner.Quote(outputDir));

                Report(progress, 98, "sqlmap: проверка параметров без дампа данных…");
                AddLog(log, "sqlmap: проверка " + url + " (level=1, risk=1, technique=" +
                    SafeTechnique + ", только обнаружение)");

                ProcessRunResult run = ProcessRunner.Run(python, args.ToString(),
                    Math.Max(1, timeoutMinutes) * 60000, token);
                if (run.Cancelled)
                {
                    throw new OperationCanceledException(token);
                }
                if (run.TimedOut)
                {
                    error = "sqlmap остановлен по таймауту (" + timeoutMinutes + " мин). " +
                            "Проверка параметров могла не завершиться.";
                    AddLog(log, error);
                }

                string text = run.StdOut + "\n" + run.StdErr;
                Finding finding = ParseOutput(text, url);
                if (finding != null)
                {
                    findings.Add(finding);
                    AddLog(log, "sqlmap: подтверждена инъекция в параметре " + finding.Param);
                }
                else if (string.IsNullOrEmpty(error) && run.ExitCode != 0)
                {
                    string critical = FindCritical(text);
                    if (critical == "")
                    {
                        critical = ProcessRunner.FirstMeaningful(run.StdErr);
                    }
                    if (critical == "")
                    {
                        critical = ProcessRunner.FirstMeaningful(run.StdOut);
                    }
                    if (critical != "")
                    {
                        error = "sqlmap завершился с кодом " + run.ExitCode + ": " + critical;
                        AddLog(log, error);
                    }
                }
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                error = "Ошибка sqlmap: " + ex.Message;
                AddLog(log, error);
            }
            finally
            {
                try
                {
                    if (Directory.Exists(outputDir))
                    {
                        Directory.Delete(outputDir, true);
                    }
                }
                catch { }
            }

            return findings;
        }

        public static string Check(string python, string script, CancellationToken token)
        {
            string outputDir = Path.Combine(Path.GetTempPath(),
                "zapaudit-sqlmap-check-" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(outputDir);
                ProcessRunResult run = ProcessRunner.Run(python,
                    ProcessRunner.Quote(script) + " --version --disable-coloring --output-dir " + ProcessRunner.Quote(outputDir),
                    60000, token);
                if (run.Cancelled)
                {
                    throw new OperationCanceledException(token);
                }
                string text = run.StdOut + "\n" + run.StdErr;
                Match match = Regex.Match(text, @"([0-9]+\.[0-9]+(?:[0-9.]*)?)#");
                if (match.Success)
                {
                    return match.Groups[1].Value;
                }
                if (text.IndexOf("sqlmap", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    return "готов";
                }
                throw new InvalidOperationException(
                    "sqlmap.py не ответил на --version: " +
                    Fmt.Clip(ProcessRunner.FirstMeaningful(text), 160));
            }
            finally
            {
                try
                {
                    if (Directory.Exists(outputDir))
                    {
                        Directory.Delete(outputDir, true);
                    }
                }
                catch { }
            }
        }

        /// <summary>
        /// Разбирает вывод sqlmap. Возвращает null, если инъекция не подтверждена.
        /// Публичный для самотеста.
        /// </summary>
        public static Finding ParseOutput(string text, string url)
        {
            if (string.IsNullOrEmpty(text))
            {
                return null;
            }

            Match parameter = Regex.Match(text,
                @"Parameter:\s*#?\d*\s*([^\s(]+)\s*\(([^)]+)\)", RegexOptions.IgnoreCase);
            bool confirmed = text.IndexOf("identified the following injection point",
                StringComparison.OrdinalIgnoreCase) >= 0;
            if (!parameter.Success || !confirmed)
            {
                return null;
            }

            string param = parameter.Groups[1].Value.Trim();
            string method = parameter.Groups[2].Value.Trim().ToUpperInvariant();

            List<string> types = new List<string>();
            foreach (Match match in Regex.Matches(text, @"^\s*Type:\s*(.+)$",
                RegexOptions.Multiline | RegexOptions.IgnoreCase))
            {
                string type = match.Groups[1].Value.Trim();
                if (!string.IsNullOrEmpty(type) && !types.Contains(type))
                {
                    types.Add(type);
                }
            }

            List<string> payloads = new List<string>();
            foreach (Match match in Regex.Matches(text, @"^\s*Payload:\s*(.+)$",
                RegexOptions.Multiline | RegexOptions.IgnoreCase))
            {
                string payload = Fmt.Clip(match.Groups[1].Value.Trim(), 220);
                if (!string.IsNullOrEmpty(payload) && !payloads.Contains(payload))
                {
                    payloads.Add(payload);
                }
            }

            Match dbmsMatch = Regex.Match(text, @"back-end DBMS:\s*(.+)", RegexOptions.IgnoreCase);
            string dbms = dbmsMatch.Success ? dbmsMatch.Groups[1].Value.Trim() : "";

            Finding finding = new Finding();
            finding.Key = "sqli";
            finding.Id = "sqlmap-" + ((url + "|" + param).GetHashCode() & 0x7fffffff).ToString();
            finding.Title = "SQL-инъекция в параметре " + param;
            finding.Risk = Risk.High;
            finding.Confidence = "Высокая";
            finding.Url = url;
            finding.Method = method;
            finding.Param = param;
            finding.Attack = BuildAttack(types);
            finding.Source = "sqlmap";
            finding.PluginId = "sqlmap";
            finding.CweId = "89";
            finding.Description = "Параметр «" + param + "» подставляется в SQL-запрос без параметризации. " +
                "sqlmap подтвердил инъекцию в неразрушающем режиме: только boolean-based и error-based " +
                "проверки, без чтения данных.";
            finding.Evidence = BuildEvidence(types, payloads, dbms);
            finding.Verify = "Повторите запрос с параметром " + param + " на своём стенде: значение " +
                "изменяет логику ответа, а кавычка вызывает ошибку СУБД. Используйте только " +
                "подтверждённый стенд и не выгружайте данные.";
            finding.Impact = "Чтение и изменение данных БД, обход авторизации, при достаточных правах — " +
                "доступ к файлам и выполнение команд на сервере.";
            finding.Fix = "Перейдите на параметризованные запросы или ORM. Не склеивайте SQL из ввода. " +
                "Ограничьте права учётной записи БД, включите WAF и журналирование ошибок без вывода SQL.";
            finding.Links.Add("https://cwe.mitre.org/data/definitions/89.html");
            finding.Links.Add("https://owasp.org/www-community/attacks/SQL_Injection");
            finding.Urls.Add(url);

            Guide guide = KnowledgeBase.GuideFor(finding);
            if (string.IsNullOrEmpty(finding.Verify))
            {
                finding.Verify = guide.Verify;
            }
            if (string.IsNullOrEmpty(finding.Impact))
            {
                finding.Impact = guide.Impact;
            }
            if (string.IsNullOrEmpty(finding.Fix))
            {
                finding.Fix = guide.Fix;
            }
            finding.Solution = finding.Fix;
            return finding;
        }

        private static string BuildAttack(List<string> types)
        {
            if (types.Count == 0)
            {
                return "SQL-инъекция";
            }
            return "Типы: " + string.Join(", ", types.ToArray());
        }

        private static string BuildEvidence(List<string> types, List<string> payloads, string dbms)
        {
            StringBuilder sb = new StringBuilder();
            if (types.Count > 0)
            {
                sb.Append("Типы: ").Append(string.Join(", ", types.ToArray()));
            }
            if (payloads.Count > 0)
            {
                if (sb.Length > 0) sb.Append(" · ");
                sb.Append("Payload: ").Append(payloads[0]);
            }
            if (!string.IsNullOrEmpty(dbms))
            {
                if (sb.Length > 0) sb.Append(" · ");
                sb.Append("СУБД: ").Append(dbms);
            }
            if (sb.Length == 0)
            {
                sb.Append("sqlmap подтвердил инъекцию.");
            }
            return sb.ToString();
        }

        private static string FindCritical(string text)
        {
            if (string.IsNullOrEmpty(text))
            {
                return "";
            }
            foreach (string line in text.Split('\n'))
            {
                if (line.IndexOf("[CRITICAL]", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    return Fmt.Clip(line.Trim(), 200);
                }
            }
            return "";
        }

        private static void Report(IProgress<AuditProgress> progress, int percent, string message)
        {
            if (progress != null)
            {
                progress.Report(new AuditProgress("sqlmap", Math.Max(0, Math.Min(100, percent)), message));
            }
        }

        private static void AddLog(Action<string> log, string message)
        {
            if (log != null)
            {
                try
                {
                    log(DateTime.Now.ToString("HH:mm:ss") + "  " + message);
                }
                catch { }
            }
        }
    }
}
