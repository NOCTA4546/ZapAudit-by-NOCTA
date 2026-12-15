using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace ZapAudit
{
    /// <summary>
    /// Поиск portable-сборки Nuclei: явный путь, папка tools рядом с программой, PATH.
    /// </summary>
    public static class NucleiLocator
    {
        public static string FindExecutable(string preferred)
        {
            if (!string.IsNullOrEmpty(preferred))
            {
                string trimmed = preferred.Trim().Trim('"');
                try
                {
                    if (Directory.Exists(trimmed))
                    {
                        string inside = Path.Combine(trimmed, "nuclei.exe");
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
                catch
                {
                    // Некорректный путь просто игнорируем.
                }
            }

            string baseDir = AppDomain.CurrentDomain.BaseDirectory;
            string[] local = new string[]
            {
                Path.Combine(baseDir, "tools", "nuclei.exe"),
                Path.Combine(baseDir, "nuclei.exe"),
                Path.Combine(baseDir, "nuclei", "nuclei.exe")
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
                        string candidate = Path.Combine(part.Trim(), "nuclei.exe");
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

        public static string FindTemplates(string exePath)
        {
            List<string> candidates = new List<string>();
            if (!string.IsNullOrEmpty(exePath))
            {
                try
                {
                    candidates.Add(Path.Combine(Path.GetDirectoryName(exePath), "nuclei-templates"));
                }
                catch { }
            }
            candidates.Add(Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "nuclei-templates"));

            foreach (string dir in candidates)
            {
                try
                {
                    if (Directory.Exists(dir) &&
                        Directory.GetFiles(dir, "*.yaml", SearchOption.AllDirectories).Length > 0)
                    {
                        return dir;
                    }
                }
                catch { }
            }
            return "";
        }

        public static int CountTemplates(string directory)
        {
            if (string.IsNullOrEmpty(directory) || !Directory.Exists(directory))
            {
                return 0;
            }
            try
            {
                return Directory.GetFiles(directory, "*.yaml", SearchOption.AllDirectories).Length;
            }
            catch
            {
                return 0;
            }
        }
    }

    /// <summary>
    /// Дополнительный сканер Nuclei. Работает отдельным процессом, читает JSONL,
    /// приводит находки к общей модели Finding.
    /// </summary>
    public static class NucleiScanner
    {
        private sealed class State
        {
            public volatile bool Running;
        }

        private sealed class ExecResult
        {
            public int ExitCode;
            public string StdOut = "";
            public string StdErr = "";
            public bool TimedOut;
            public bool Cancelled;
        }

        /// <summary>
        /// Проверяет наличие шаблонов, при необходимости скачивает их, запускает скан.
        /// Возвращает пустой список при ошибке; причина остаётся в error.
        /// </summary>
        public static List<Finding> Scan(string exe, string url, int timeoutMinutes,
            IProgress<AuditProgress> progress, CancellationToken token, Action<string> log,
            out string version, out int templateCount, out string error)
        {
            List<Finding> findings = new List<Finding>();
            version = "";
            templateCount = 0;
            error = "";

            token.ThrowIfCancellationRequested();

            string templates = NucleiLocator.FindTemplates(exe);
            if (templates == "")
            {
                Report(progress, 93, "Nuclei: первый запуск, загрузка шаблонов…");
                ExecResult update = Execute(exe, "-update-templates -silent -nc", 600000, token);
                if (update.Cancelled)
                {
                    throw new OperationCanceledException(token);
                }
                templates = NucleiLocator.FindTemplates(exe);
                if (templates == "")
                {
                    error = "Шаблоны Nuclei не установлены. Нажмите «Проверить Nuclei» в настройках " +
                            "или выполните nuclei.exe -update-templates.";
                    AddLog(log, "Nuclei: " + error);
                    return findings;
                }
            }

            templateCount = NucleiLocator.CountTemplates(templates);
            version = ReadVersion(exe, token);
            token.ThrowIfCancellationRequested();

            string outputFile = Path.Combine(Path.GetTempPath(),
                "zapaudit-nuclei-" + Guid.NewGuid().ToString("N") + ".jsonl");

            StringBuilder args = new StringBuilder();
            args.Append("-u ").Append(ProcessRunner.Quote(url));
            args.Append(" -jsonl -silent -nc -duc -ni");
            args.Append(" -timeout 8 -retries 1 -rl 150 -c 25");
            args.Append(" -etags tech,dos,fuzz");
            args.Append(" -t ").Append(ProcessRunner.Quote(templates));
            args.Append(" -o ").Append(ProcessRunner.Quote(outputFile));

            Report(progress, 95, "Nuclei: проверка шаблонами (может занять несколько минут)…");
            AddLog(log, "Nuclei: запуск, шаблонов " + templateCount);
            if (!string.IsNullOrEmpty(version))
            {
                AddLog(log, "Nuclei: версия " + version);
            }

            State state = new State();
            state.Running = true;
            Thread heartbeat = new Thread(delegate()
            {
                DateTime started = DateTime.Now;
                while (state.Running)
                {
                    Thread.Sleep(2000);
                    if (!state.Running)
                    {
                        break;
                    }
                    int seconds = (int)(DateTime.Now - started).TotalSeconds;
                    Report(progress, Math.Min(99, 95 + seconds / 20),
                        "Nuclei: проверка идёт, " + seconds + " с…");
                }
            });
            heartbeat.IsBackground = true;

            ExecResult scan;
            try
            {
                heartbeat.Start();
                scan = Execute(exe, args.ToString(), Math.Max(1, timeoutMinutes) * 60000, token);
            }
            finally
            {
                state.Running = false;
                try { heartbeat.Join(1000); } catch { }
            }

            if (scan.Cancelled)
            {
                TryDelete(outputFile);
                throw new OperationCanceledException(token);
            }

            if (scan.TimedOut)
            {
                error = "Nuclei остановлен по таймауту (" + timeoutMinutes + " мин). " +
                        "Часть результатов могла не попасть в отчёт.";
                AddLog(log, error);
            }

            try
            {
                if (File.Exists(outputFile))
                {
                    string[] lines = File.ReadAllLines(outputFile, Encoding.UTF8);
                    int failed = 0;
                    foreach (string line in lines)
                    {
                        if (string.IsNullOrEmpty(line) || line.Trim().Length == 0)
                        {
                            continue;
                        }
                        Finding finding = FromJson(line);
                        if (finding == null)
                        {
                            failed++;
                            continue;
                        }
                        findings.Add(finding);
                    }
                    if (failed > 0)
                    {
                        AddLog(log, "Nuclei: строк, которые не удалось разобрать: " + failed);
                    }
                }
            }
            catch (Exception ex)
            {
                error = "Не удалось прочитать результаты Nuclei: " + ex.Message;
                AddLog(log, error);
            }
            finally
            {
                TryDelete(outputFile);
            }

            if (findings.Count == 0 && string.IsNullOrEmpty(error) && scan.ExitCode != 0)
            {
                string detail = FirstMeaningful(scan.StdErr);
                if (detail == "")
                {
                    detail = FirstMeaningful(scan.StdOut);
                }
                if (detail != "")
                {
                    error = "Nuclei завершился с кодом " + scan.ExitCode + ": " + detail;
                    AddLog(log, error);
                }
            }

            AddLog(log, "Nuclei: находок " + findings.Count);
            return findings;
        }

        /// <summary>
        /// Проверка установки для страницы настроек. Возвращает версию или пустую строку.
        /// </summary>
        public static string Check(string exe, CancellationToken token, Action<string> log)
        {
            string version = ReadVersion(exe, token);
            if (string.IsNullOrEmpty(version))
            {
                throw new InvalidOperationException(
                    "nuclei.exe не ответил на -version. Проверьте, что это официальная сборка Nuclei и она запускается.");
            }
            string templates = NucleiLocator.FindTemplates(exe);
            if (templates == "")
            {
                AddLog(log, "Nuclei: шаблоны не найдены, загружаю…");
                ExecResult update = Execute(exe, "-update-templates -silent -nc", 600000, token);
                if (update.Cancelled)
                {
                    throw new OperationCanceledException(token);
                }
                templates = NucleiLocator.FindTemplates(exe);
            }

            if (templates == "")
            {
                throw new InvalidOperationException(
                    "Шаблоны Nuclei не найдены. Проверьте интернет или выполните nuclei.exe -update-templates вручную.");
            }

            return version;
        }

        private static string ReadVersion(string exe, CancellationToken token)
        {
            ExecResult result = Execute(exe, "-version -nc", 30000, token);
            if (result.Cancelled)
            {
                throw new OperationCanceledException(token);
            }
            string text = result.StdOut + "\n" + result.StdErr;
            Match match = Regex.Match(text, @"Engine Version:\s*v?([0-9][0-9A-Za-z\.\-]+)");
            if (match.Success)
            {
                return match.Groups[1].Value.Trim();
            }
            match = Regex.Match(text, @"v([0-9]+\.[0-9]+\.[0-9]+)");
            return match.Success ? match.Groups[1].Value : "";
        }

        /// <summary>
        /// Разбирает одну JSONL-строку Nuclei. Возвращает null, если строка не подходит.
        /// </summary>
        public static Finding FromJson(string line)
        {
            Dictionary<string, object> obj;
            try
            {
                obj = Json.Object(Json.Parse(line));
            }
            catch
            {
                return null;
            }
            if (obj == null)
            {
                return null;
            }

            Dictionary<string, object> info = Json.Object(obj.ContainsKey("info") ? obj["info"] : null);
            if (info == null)
            {
                return null;
            }

            string templateId = Json.Str(obj, "template-id");
            string matcher = Json.Str(obj, "matcher-name");
            string name = Json.Str(info, "name");
            string severity = Json.Str(info, "severity");
            string matchedAt = Json.Str(obj, "matched-at");
            if (string.IsNullOrEmpty(matchedAt))
            {
                matchedAt = Json.Str(obj, "url");
            }
            if (string.IsNullOrEmpty(matchedAt))
            {
                matchedAt = Json.Str(obj, "host");
            }
            if (string.IsNullOrEmpty(templateId) && string.IsNullOrEmpty(name))
            {
                return null;
            }

            Finding finding = new Finding();
            finding.PluginId = "nuclei:" + templateId + (matcher == "" ? "" : ":" + matcher);
            finding.Title = TitleFor(templateId, matcher, name);
            finding.Risk = ParseSeverity(severity);
            finding.Confidence = "Средняя";
            finding.Url = matchedAt;
            finding.Method = MethodFrom(Json.Str(obj, "curl-command"));
            finding.Source = "Nuclei";
            finding.Key = KeyFor(templateId, matcher);
            finding.Id = "nuclei-" + KeyFor(templateId, matcher) + "-" +
                ((templateId + "|" + matcher + "|" + matchedAt).GetHashCode() & 0x7fffffff).ToString();
            if (!string.IsNullOrEmpty(matchedAt))
            {
                finding.Urls.Add(matchedAt);
            }

            Dictionary<string, object> classification = Json.Object(
                info.ContainsKey("classification") ? info["classification"] : null);
            string cwe = FirstValue(Json.Object(classification) != null && classification.ContainsKey("cwe-id")
                ? classification["cwe-id"] : null);
            finding.CweId = NormalizeCwe(cwe);
            string cve = FirstValue(Json.Object(classification) != null && classification.ContainsKey("cve-id")
                ? classification["cve-id"] : null);
            string cvss = Json.Object(classification) != null
                ? Json.Str(classification, "cvss-score") : "";

            if (IsHeaderTemplate(templateId))
            {
                finding.Description = HeaderDescription(matcher);
                finding.Solution = HeaderFix(matcher);
            }
            else
            {
                finding.Description = Fmt.Plain(Json.Str(info, "description"));
                if (string.IsNullOrEmpty(finding.Description))
                {
                    finding.Description = "Шаблон Nuclei «" + name + "» обнаружил совпадение с условиями проверки.";
                }
                finding.Solution = Fmt.Plain(Json.Str(info, "remediation"));
                if (!string.IsNullOrEmpty(cve))
                {
                    finding.Description = "CVE: " + cve +
                        (string.IsNullOrEmpty(cvss) ? "" : " · CVSS " + cvss) + ". " + finding.Description;
                }
            }

            finding.Evidence = BuildEvidence(matcher, obj, templateId);
            AddLinks(finding, info, obj, templateId);

            Guide guide = KnowledgeBase.GuideFor(finding);
            finding.Verify = guide.Verify;
            finding.Impact = guide.Impact;
            finding.Fix = guide.Fix;
            if (string.IsNullOrEmpty(finding.Fix))
            {
                finding.Fix = finding.Solution;
            }
            if (string.IsNullOrEmpty(finding.Solution))
            {
                finding.Solution = finding.Fix;
            }

            return finding;
        }

        private static Risk ParseSeverity(string severity)
        {
            if (string.IsNullOrEmpty(severity))
            {
                return Risk.Info;
            }
            switch (severity.Trim().ToLowerInvariant())
            {
                case "critical":
                case "high":
                    return Risk.High;
                case "medium":
                    return Risk.Medium;
                case "low":
                    return Risk.Low;
                default:
                    return Risk.Info;
            }
        }

        private static bool IsHeaderTemplate(string templateId)
        {
            return string.Equals(templateId, "http-missing-security-headers",
                StringComparison.OrdinalIgnoreCase);
        }

        private static string TitleFor(string templateId, string matcher, string name)
        {
            if (IsHeaderTemplate(templateId))
            {
                switch (matcher.Trim().ToLowerInvariant())
                {
                    case "x-content-type-options": return "Не отключён MIME-sniffing";
                    case "strict-transport-security": return "Не включён HSTS";
                    case "content-security-policy": return "Не настроен Content-Security-Policy";
                    case "x-frame-options": return "Нет защиты от встраивания в iframe";
                    case "permissions-policy": return "Не ограничены разрешения браузера";
                    case "referrer-policy": return "Не задан заголовок Referrer-Policy";
                    case "cross-origin-opener-policy": return "Не настроен Cross-Origin-Opener-Policy";
                    case "cross-origin-embedder-policy": return "Не настроен Cross-Origin-Embedder-Policy";
                    case "cross-origin-resource-policy": return "Не настроен Cross-Origin-Resource-Policy";
                }
                if (!string.IsNullOrEmpty(matcher))
                {
                    return "Не задан заголовок " + matcher;
                }
            }

            string translated = KnowledgeBase.TranslateTitle(name);
            if (!string.IsNullOrEmpty(translated))
            {
                return translated;
            }
            return string.IsNullOrEmpty(templateId) ? "Находка Nuclei" : templateId;
        }

        private static string KeyFor(string templateId, string matcher)
        {
            string lower = matcher == null ? "" : matcher.Trim().ToLowerInvariant();
            if (IsHeaderTemplate(templateId))
            {
                switch (lower)
                {
                    case "x-frame-options": return "xfo";
                    case "x-content-type-options": return "xcto";
                    case "strict-transport-security": return "hsts";
                    case "content-security-policy": return "csp";
                    case "permissions-policy": return "permissions";
                    case "referrer-policy": return "referrer";
                }
            }
            return "nuclei-" + (templateId == null ? "" : templateId.Trim().ToLowerInvariant()) +
                   (lower == "" ? "" : "-" + lower);
        }

        private static string HeaderDescription(string matcher)
        {
            switch ((matcher == null ? "" : matcher.Trim().ToLowerInvariant()))
            {
                case "x-content-type-options":
                    return "В ответе нет заголовка X-Content-Type-Options: nosniff. Браузер может угадывать MIME-тип " +
                           "и интерпретировать загруженный файл как HTML или JavaScript.";
                case "strict-transport-security":
                    return "В ответе нет Strict-Transport-Security. Браузер не запоминает, что сайт должен " +
                           "открываться только по HTTPS, поэтому возможен downgrade на HTTP.";
                case "content-security-policy":
                    return "Не задан Content-Security-Policy. У браузера нет ограничений на источники скриптов, " +
                           "стилей и фреймов, поэтому XSS и внедрение сторонних ресурсов опаснее.";
                case "x-frame-options":
                    return "Нет X-Frame-Options (и, возможно, CSP frame-ancestors). Сайт можно встроить в iframe " +
                           "и использовать для кликджекинга.";
                case "permissions-policy":
                    return "Не задан Permissions-Policy. Страница и встроенные фреймы могут запрашивать доступ " +
                           "к камере, микрофону и геолокации без явного ограничения.";
                case "referrer-policy":
                    return "Не задан Referrer-Policy. Адреса страниц с параметрами могут утекать на сторонние " +
                           "сайты через заголовок Referer.";
                case "cross-origin-opener-policy":
                    return "Не задан Cross-Origin-Opener-Policy. Открытые окна могут получить доступ к контексту " +
                           "страницы через window.opener.";
                case "cross-origin-embedder-policy":
                    return "Не задан Cross-Origin-Embedder-Policy. Страница не изолирована от сторонних ресурсов, " +
                           "что ослабляет защиту от Spectre-подобных атак.";
                case "cross-origin-resource-policy":
                    return "Не задан Cross-Origin-Resource-Policy. Другие сайты могут встраивать ресурсы " +
                           "этого сервиса напрямую.";
            }
            return "В ответе отсутствует рекомендуемый заголовок безопасности " + matcher + ".";
        }

        private static string HeaderFix(string matcher)
        {
            switch ((matcher == null ? "" : matcher.Trim().ToLowerInvariant()))
            {
                case "x-content-type-options":
                    return "Добавьте X-Content-Type-Options: nosniff ко всем ответам.";
                case "strict-transport-security":
                    return "После проверки HTTPS добавьте Strict-Transport-Security: max-age=31536000; includeSubDomains.";
                case "content-security-policy":
                    return "Включите CSP в режиме Report-Only, затем ограничьте script-src, object-src и frame-ancestors.";
                case "x-frame-options":
                    return "Добавьте X-Frame-Options: DENY или SAMEORIGIN и CSP frame-ancestors 'self'.";
                case "permissions-policy":
                    return "Задайте Permissions-Policy: camera=(), microphone=(), geolocation=().";
                case "referrer-policy":
                    return "Добавьте Referrer-Policy: strict-origin-when-cross-origin.";
                case "cross-origin-opener-policy":
                    return "Добавьте Cross-Origin-Opener-Policy: same-origin.";
                case "cross-origin-embedder-policy":
                    return "Добавьте Cross-Origin-Embedder-Policy: require-corp, если сайт не использует сторонние встраивания.";
                case "cross-origin-resource-policy":
                    return "Добавьте Cross-Origin-Resource-Policy: same-origin или same-site.";
            }
            return "Добавьте заголовок " + matcher + " с рекомендованным значением.";
        }

        private static string BuildEvidence(string matcher, Dictionary<string, object> obj, string templateId)
        {
            StringBuilder sb = new StringBuilder();
            if (!string.IsNullOrEmpty(matcher))
            {
                sb.Append("Совпал matcher: ").Append(matcher);
            }

            object[] extracted = Json.Array(obj.ContainsKey("extracted-results")
                ? obj["extracted-results"] : null);
            if (extracted != null && extracted.Length > 0)
            {
                if (sb.Length > 0) sb.Append(" · ");
                sb.Append("Извлечено: ");
                int limit = Math.Min(3, extracted.Length);
                for (int i = 0; i < limit; i++)
                {
                    if (i > 0) sb.Append(", ");
                    sb.Append(Convert.ToString(extracted[i]));
                }
            }

            if (sb.Length == 0)
            {
                sb.Append("Шаблон ").Append(templateId).Append(" подтвердил условие проверки.");
            }
            return sb.ToString();
        }

        private static void AddLinks(Finding finding, Dictionary<string, object> info,
            Dictionary<string, object> obj, string templateId)
        {
            AddReferences(finding, info.ContainsKey("reference") ? info["reference"] : null);

            string templateUrl = Json.Str(obj, "template-url");
            if (templateUrl.StartsWith("http", StringComparison.OrdinalIgnoreCase) &&
                !finding.Links.Contains(templateUrl))
            {
                finding.Links.Add(templateUrl);
            }

            if (!string.IsNullOrEmpty(finding.CweId) && finding.CweId != "0")
            {
                string link = "https://cwe.mitre.org/data/definitions/" + finding.CweId + ".html";
                if (!finding.Links.Contains(link))
                {
                    finding.Links.Add(link);
                }
            }

            if (string.IsNullOrEmpty(templateId))
            {
                return;
            }
        }

        private static void AddReferences(Finding finding, object value)
        {
            if (value == null)
            {
                return;
            }
            object[] array = value as object[];
            if (array != null)
            {
                foreach (object item in array)
                {
                    AddReferences(finding, item);
                }
                return;
            }

            string text = Convert.ToString(value);
            if (string.IsNullOrEmpty(text) || text == "null")
            {
                return;
            }
            foreach (Match match in Regex.Matches(text, "https?://[^\\s<>\"']+"))
            {
                string link = match.Value.TrimEnd('.', ',', ';', ')');
                if (!finding.Links.Contains(link))
                {
                    finding.Links.Add(link);
                }
            }
        }

        private static string FirstValue(object value)
        {
            if (value == null)
            {
                return "";
            }
            object[] array = value as object[];
            if (array != null)
            {
                foreach (object item in array)
                {
                    string text = Convert.ToString(item);
                    if (!string.IsNullOrEmpty(text) && text != "null")
                    {
                        return text;
                    }
                }
                return "";
            }
            string single = Convert.ToString(value);
            return single == "null" ? "" : single;
        }

        private static string NormalizeCwe(string value)
        {
            if (string.IsNullOrEmpty(value))
            {
                return "";
            }
            string text = value.Trim();
            if (text.StartsWith("cwe-", StringComparison.OrdinalIgnoreCase))
            {
                text = text.Substring(4);
            }
            int dash = text.IndexOf('-');
            if (dash > 0)
            {
                text = text.Substring(0, dash);
            }
            return text;
        }

        private static string MethodFrom(string curl)
        {
            if (string.IsNullOrEmpty(curl))
            {
                return "GET";
            }
            Match match = Regex.Match(curl, @"-X\s+([A-Za-z]+)");
            return match.Success ? match.Groups[1].Value.ToUpperInvariant() : "GET";
        }

        private static ExecResult Execute(string exe, string arguments, int timeoutMs, CancellationToken token)
        {
            ExecResult result = new ExecResult();
            StringBuilder stdOut = new StringBuilder();
            StringBuilder stdErr = new StringBuilder();

            ProcessStartInfo startInfo = new ProcessStartInfo();
            startInfo.FileName = exe;
            startInfo.Arguments = arguments;
            startInfo.UseShellExecute = false;
            startInfo.CreateNoWindow = true;
            startInfo.RedirectStandardOutput = true;
            startInfo.RedirectStandardError = true;
            startInfo.StandardOutputEncoding = Encoding.UTF8;
            startInfo.StandardErrorEncoding = Encoding.UTF8;
            try
            {
                startInfo.WorkingDirectory = Path.GetDirectoryName(exe);
            }
            catch { }

            using (Process process = new Process())
            {
                process.StartInfo = startInfo;
                process.OutputDataReceived += delegate(object sender, DataReceivedEventArgs e)
                {
                    if (e.Data != null)
                    {
                        lock (stdOut)
                        {
                            stdOut.AppendLine(e.Data);
                        }
                    }
                };
                process.ErrorDataReceived += delegate(object sender, DataReceivedEventArgs e)
                {
                    if (e.Data != null)
                    {
                        lock (stdErr)
                        {
                            stdErr.AppendLine(e.Data);
                        }
                    }
                };

                try
                {
                    process.Start();
                }
                catch (Exception ex)
                {
                    result.ExitCode = -1;
                    result.StdErr = ex.Message;
                    return result;
                }
                ChildProcessJob.Attach(process);

                process.BeginOutputReadLine();
                process.BeginErrorReadLine();

                DateTime deadline = DateTime.Now.AddMilliseconds(Math.Max(1000, timeoutMs));
                while (!process.HasExited)
                {
                    if (token.IsCancellationRequested)
                    {
                        result.Cancelled = true;
                        Kill(process);
                        break;
                    }
                    if (DateTime.Now > deadline)
                    {
                        result.TimedOut = true;
                        Kill(process);
                        break;
                    }
                    Thread.Sleep(200);
                }

                try
                {
                    process.WaitForExit();
                }
                catch { }

                if (process.HasExited)
                {
                    try
                    {
                        result.ExitCode = process.ExitCode;
                    }
                    catch { }
                }
            }

            lock (stdOut)
            {
                result.StdOut = stdOut.ToString();
            }
            lock (stdErr)
            {
                result.StdErr = stdErr.ToString();
            }
            return result;
        }

        private static void Kill(Process process)
        {
            try
            {
                if (!process.HasExited)
                {
                    process.Kill();
                }
            }
            catch { }
        }

        private static string FirstMeaningful(string text)
        {
            if (string.IsNullOrEmpty(text))
            {
                return "";
            }
            foreach (string line in text.Split('\n'))
            {
                string trimmed = line.Trim();
                if (trimmed.Length == 0)
                {
                    continue;
                }
                return Fmt.Clip(trimmed, 160);
            }
            return "";
        }

        private static void TryDelete(string path)
        {
            try
            {
                if (File.Exists(path))
                {
                    File.Delete(path);
                }
            }
            catch { }
        }

        private static void Report(IProgress<AuditProgress> progress, int percent, string message)
        {
            if (progress != null)
            {
                progress.Report(new AuditProgress("Nuclei", Math.Max(0, Math.Min(100, percent)), message));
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
