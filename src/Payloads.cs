using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace ZapAudit
{
    /// <summary>
    /// Одна запись библиотеки PayloadsAllTheThings: категория, файл, строка и
    /// сам payload. Библиотека только читается и никогда не изменяется.
    /// </summary>
    public sealed class PayloadEntry
    {
        public string Category;
        public string Name;
        public string Payload;
        public string Source;
        public int Line;
    }

    public sealed class PayloadLibraryStats
    {
        public string Root;
        public int Files;
        public int Categories;
        public int Entries;
        public string Error;
        public DateTime LoadedAt;
    }

    /// <summary>
    /// Индекс репозитория swisskyrepo/PayloadsAllTheThings. Все категории и
    /// текстовые файлы индексируются для поиска и отчёта; активные пробы
    /// используют только безопасные подмножества.
    /// </summary>
    public sealed class PayloadLibrary
    {
        public string Root;
        public List<PayloadEntry> Entries = new List<PayloadEntry>();
        public List<string> Categories = new List<string>();
        public PayloadLibraryStats Stats = new PayloadLibraryStats();

        public static PayloadLibrary Load(string preferred, int maxEntries)
        {
            PayloadLibrary library = new PayloadLibrary();
            library.Stats.LoadedAt = DateTime.Now;

            string root = PayloadLibraryLocator.FindRoot(preferred);
            library.Root = root;
            library.Stats.Root = root;
            if (root == "")
            {
                library.Stats.Error = "библиотека PayloadsAllTheThings не найдена. " +
                    "Положите репозиторий в tools\\payloads или укажите папку.";
                return library;
            }

            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            int total = 0;
            int files = 0;

            try
            {
                string[] dirs = Directory.GetDirectories(root);
                Array.Sort(dirs, StringComparer.CurrentCultureIgnoreCase);

                foreach (string dir in dirs)
                {
                    string category = Path.GetFileName(dir);
                    if (category.StartsWith(".", StringComparison.Ordinal) ||
                        string.Equals(category, "node_modules", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    int before = library.Entries.Count;
                    string[] found = Directory.GetFiles(dir, "*.*", SearchOption.AllDirectories);
                    Array.Sort(found, StringComparer.CurrentCultureIgnoreCase);

                    foreach (string file in found)
                    {
                        string ext = Path.GetExtension(file).ToLowerInvariant();
                        if (ext != ".md" && ext != ".txt")
                        {
                            continue;
                        }

                        try
                        {
                            files++;
                            ParseFile(file, root, category, library.Entries, seen, ref total, maxEntries);
                        }
                        catch
                        {
                            // Один повреждённый файл не должен ломать всю библиотеку.
                        }
                    }

                    if (library.Entries.Count > before)
                    {
                        library.Categories.Add(category);
                    }
                }
            }
            catch (Exception ex)
            {
                library.Stats.Error = "не удалось прочитать библиотеку: " + ex.Message;
            }

            library.Stats.Files = files;
            library.Stats.Categories = library.Categories.Count;
            library.Stats.Entries = library.Entries.Count;
            if (library.Entries.Count == 0 && string.IsNullOrEmpty(library.Stats.Error))
            {
                library.Stats.Error = "в папке библиотеки не найдено текстовых payload-файлов.";
            }
            return library;
        }

        public List<PayloadEntry> Search(string term, string category, int limit)
        {
            List<PayloadEntry> result = new List<PayloadEntry>();
            string needle = string.IsNullOrEmpty(term) ? "" : term.Trim().ToLowerInvariant();
            int capped = limit <= 0 ? 500 : limit;

            foreach (PayloadEntry entry in Entries)
            {
                if (!string.IsNullOrEmpty(category) &&
                    !string.Equals(entry.Category, category, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
                if (needle != "")
                {
                    bool match = entry.Payload.ToLowerInvariant().Contains(needle) ||
                                 entry.Name.ToLowerInvariant().Contains(needle) ||
                                 entry.Category.ToLowerInvariant().Contains(needle) ||
                                 entry.Source.ToLowerInvariant().Contains(needle);
                    if (!match)
                    {
                        continue;
                    }
                }
                result.Add(entry);
                if (result.Count >= capped)
                {
                    break;
                }
            }
            return result;
        }

        private static void ParseFile(string file, string root, string category,
            List<PayloadEntry> entries, HashSet<string> seen, ref int total, int maxEntries)
        {
            string text;
            try
            {
                text = File.ReadAllText(file, Encoding.UTF8);
            }
            catch
            {
                return;
            }
            if (string.IsNullOrEmpty(text))
            {
                return;
            }

            string relative = file;
            try
            {
                if (file.StartsWith(root, StringComparison.OrdinalIgnoreCase))
                {
                    relative = file.Substring(root.Length).TrimStart('\\', '/');
                }
            }
            catch { }
            relative = relative.Replace('\\', '/');

            string fileBase = Path.GetFileNameWithoutExtension(file);
            string heading = "";
            bool fence = false;
            int lineNo = 0;
            int perFile = 0;
            string[] lines = text.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n');

            foreach (string raw in lines)
            {
                lineNo++;
                if (total >= maxEntries || perFile >= 1200)
                {
                    break;
                }

                string line = raw.Trim();
                if (line.StartsWith("```", StringComparison.Ordinal))
                {
                    fence = !fence;
                    continue;
                }

                if (fence)
                {
                    Add(entries, seen, category, heading.Length == 0 ? fileBase : heading,
                        CleanPayload(line, true), relative, lineNo, ref total, ref perFile);
                    continue;
                }

                if (line.StartsWith("#", StringComparison.Ordinal))
                {
                    heading = line.TrimStart('#').Trim();
                    continue;
                }

                if (line.StartsWith("|", StringComparison.Ordinal))
                {
                    AddTable(entries, seen, category, heading.Length == 0 ? fileBase : heading,
                        line, relative, lineNo, ref total, ref perFile);
                    continue;
                }

                string cleaned = CleanPayload(line, false);
                if (cleaned != "")
                {
                    if (Path.GetExtension(file).ToLowerInvariant() == ".txt" || LooksLikePayload(cleaned))
                    {
                        Add(entries, seen, category, heading.Length == 0 ? fileBase : heading,
                            cleaned, relative, lineNo, ref total, ref perFile);
                    }
                }

                foreach (Match match in Regex.Matches(line, "`([^`\\r\\n]{2,300})`"))
                {
                    if (total >= maxEntries || perFile >= 1200)
                    {
                        break;
                    }
                    Add(entries, seen, category, heading.Length == 0 ? fileBase : heading,
                        CleanPayload(match.Groups[1].Value, true), relative, lineNo, ref total, ref perFile);
                }
            }
        }

        private static void AddTable(List<PayloadEntry> entries, HashSet<string> seen, string category,
            string name, string line, string source, int lineNo, ref int total, ref int perFile)
        {
            if (Regex.IsMatch(line, @"^\|[\s:\-|]+\|?$"))
            {
                return;
            }

            string[] cells = line.Trim().Trim('|').Split('|');
            foreach (string cell in cells)
            {
                string value = CleanPayload(cell, true);
                if (value == "" || IsHeaderCell(value))
                {
                    continue;
                }
                string[] parts = value.Split(new string[] { "<br>", "<br/>", "<br />" },
                    StringSplitOptions.RemoveEmptyEntries);
                foreach (string part in parts)
                {
                    Add(entries, seen, category, name, CleanPayload(part, true),
                        source, lineNo, ref total, ref perFile);
                }
            }
        }

        private static void Add(List<PayloadEntry> entries, HashSet<string> seen, string category,
            string name, string payload, string source, int line, ref int total, ref int perFile)
        {
            if (string.IsNullOrEmpty(payload) || payload.Length < 2 || payload.Length > 1500)
            {
                return;
            }
            string key = category + "\n" + payload;
            if (seen.Contains(key))
            {
                return;
            }
            seen.Add(key);

            PayloadEntry entry = new PayloadEntry();
            entry.Category = category;
            entry.Name = Fmt.Clip(name, 120);
            entry.Payload = payload;
            entry.Source = source;
            entry.Line = line;
            entries.Add(entry);
            total++;
            perFile++;
        }

        private static string CleanPayload(string value, bool strict)
        {
            if (value == null)
            {
                return "";
            }
            string s = value.Trim();
            if (s == "" || s.StartsWith("<!--", StringComparison.Ordinal) ||
                s.StartsWith("```", StringComparison.Ordinal))
            {
                return "";
            }

            if (!strict)
            {
                if (s.StartsWith(">", StringComparison.Ordinal))
                {
                    s = s.Substring(1).Trim();
                }
                if (s.StartsWith("- ", StringComparison.Ordinal) ||
                    s.StartsWith("* ", StringComparison.Ordinal) ||
                    s.StartsWith("+ ", StringComparison.Ordinal))
                {
                    s = s.Substring(2).Trim();
                }
                else
                {
                    Match numbered = Regex.Match(s, @"^\d+[\.\)]\s+(.*)$");
                    if (numbered.Success)
                    {
                        s = numbered.Groups[1].Value.Trim();
                    }
                }
            }

            s = s.Trim().Trim('`').Trim();
            s = s.Replace("**", "").Replace("__", "");
            if (s.StartsWith("|", StringComparison.Ordinal))
            {
                return "";
            }
            if (s.Length < 2 || s.Length > 1500)
            {
                return "";
            }
            if (IsHeaderCell(s))
            {
                return "";
            }
            return s;
        }

        private static bool IsHeaderCell(string value)
        {
            string lower = value.ToLowerInvariant();
            return lower == "payload" || lower == "payloads" || lower == "description" ||
                   lower == "example" || lower == "examples" || lower == "name" ||
                   lower == "type" || lower == "value" || lower == "url" ||
                   lower == "parameter" || lower == "code" || lower == "notes" ||
                   lower == "note" || lower == "result" || lower == "response" ||
                   lower == "---" || lower == "----";
        }

        private static bool LooksLikePayload(string value)
        {
            if (value.Length > 300)
            {
                return true;
            }
            char[] marks = new char[]
            {
                '<', '>', '{', '}', '[', ']', '(', ')', '\'', '"', '`', ';', '=', '&',
                '|', '\\', '/', ':', '$', '#', '%', '*'
            };
            foreach (char mark in marks)
            {
                if (value.IndexOf(mark) >= 0)
                {
                    return true;
                }
            }
            string lower = value.ToLowerInvariant();
            return lower.Contains("select ") || lower.Contains("union ") ||
                   lower.Contains("http://") || lower.Contains("https://") ||
                   lower.Contains("alert(") || lower.Contains("../") ||
                   lower.Contains("onerror") || lower.Contains("onload");
        }
    }

    public static class PayloadLibraryLocator
    {
        public static string FindRoot(string preferred)
        {
            if (!string.IsNullOrEmpty(preferred))
            {
                string candidate = NormalizeRoot(preferred.Trim().Trim('"'));
                if (candidate != "")
                {
                    return candidate;
                }
            }

            string baseDir = AppDomain.CurrentDomain.BaseDirectory;
            string[] candidates = new string[]
            {
                Path.Combine(baseDir, "tools", "payloads", "PayloadsAllTheThings-master"),
                Path.Combine(baseDir, "tools", "payloads", "PayloadsAllTheThings"),
                Path.Combine(baseDir, "tools", "payloads"),
                Path.Combine(baseDir, "payloads", "PayloadsAllTheThings-master"),
                Path.Combine(baseDir, "payloads"),
                Path.Combine(baseDir, "PayloadsAllTheThings-master"),
                Path.Combine(baseDir, "PayloadsAllTheThings")
            };
            foreach (string candidate in candidates)
            {
                string found = NormalizeRoot(candidate);
                if (found != "")
                {
                    return found;
                }
            }
            return "";
        }

        public static string NormalizeRoot(string path)
        {
            try
            {
                if (string.IsNullOrEmpty(path) || !Directory.Exists(path))
                {
                    return "";
                }
                if (IsLibraryRoot(path))
                {
                    return path;
                }
                string[] children = Directory.GetDirectories(path);
                foreach (string child in children)
                {
                    if (IsLibraryRoot(child))
                    {
                        return child;
                    }
                }
            }
            catch { }
            return "";
        }

        public static bool IsLibraryRoot(string path)
        {
            try
            {
                if (string.IsNullOrEmpty(path) || !Directory.Exists(path))
                {
                    return false;
                }
                if (!Directory.Exists(Path.Combine(path, "XSS Injection")) &&
                    !Directory.Exists(Path.Combine(path, "SQL Injection")))
                {
                    return false;
                }
                string[] dirs = Directory.GetDirectories(path);
                return dirs.Length >= 10;
            }
            catch
            {
                return false;
            }
        }
    }

    public sealed class ProbeOptions
    {
        public bool Xss = true;
        public bool Ssti = true;
        public bool Redirect = true;
        public bool Crlf = true;
        public bool Traversal = true;
        public bool Sqli = true;
        public int MaxPayloads = 2;
        public int TimeoutSeconds = 6;
        public int MaxRequests = 120;
        public int MaxUrls = 8;
    }

    public sealed class ProbeRunResult
    {
        public List<Finding> Findings = new List<Finding>();
        public int Requests;
        public int Urls;
        public int Errors;
        public string Note;
        public string Error;
    }

    /// <summary>
    /// Безопасные активные пробы. Не выполняет команды ОС, не выгружает данные, не читает
    /// секреты и не отправляет запросы на чужие хосты: только отражение, арифметика
    /// шаблонизатора, заголовки и признаки ошибок/файлов. Для SSTI, SQL и CRLF используются
    /// только встроенные безобидные payload'ы; из библиотеки берутся лишь XSS, redirect и
    /// traversal, прошедшие фильтр безопасности. Каждый признак сверяется с базовым ответом,
    /// чтобы текст, который и так есть на странице, не превращался в находку.
    /// </summary>
    public static class PayloadProbeEngine
    {
        private const string Marker = "ZapAudit-Probe";
        private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(250);

        /// <summary>
        /// Арифметическое выражение для SSTI. Множители случайные на каждый запуск: результат
        /// не может совпасть со статическим текстом страницы, а ошибка в «магической»
        /// константе исключена (раньше ожидалось неверное 62711761 вместо 62710561).
        /// </summary>
        public sealed class SstiCheck
        {
            public string Expression;
            public string Product;
        }

        public static SstiCheck NewSstiCheck(Random random)
        {
            return SstiFor(random.Next(1013, 9973), random.Next(1013, 9973));
        }

        public static SstiCheck SstiFor(int a, int b)
        {
            SstiCheck check = new SstiCheck();
            check.Expression = a.ToString(CultureInfo.InvariantCulture) + "*" +
                               b.ToString(CultureInfo.InvariantCulture);
            check.Product = ((long)a * b).ToString(CultureInfo.InvariantCulture);
            return check;
        }

        public static ProbeRunResult Run(string rootUrl, List<string> discovered,
            PayloadLibrary library, ProbeOptions options, CancellationToken token, Action<string> log)
        {
            ProbeRunResult result = new ProbeRunResult();
            if (options == null)
            {
                options = new ProbeOptions();
            }
            if (string.IsNullOrEmpty(rootUrl))
            {
                result.Error = "не указан адрес для проб.";
                return result;
            }

            Uri root;
            try
            {
                root = new Uri(rootUrl);
            }
            catch (Exception ex)
            {
                result.Error = "некорректный адрес: " + ex.Message;
                return result;
            }
            if (root.Scheme != Uri.UriSchemeHttp && root.Scheme != Uri.UriSchemeHttps)
            {
                result.Error = "пробы поддерживают только http и https.";
                return result;
            }

            List<string> urls = BuildCandidates(root, discovered, options.MaxUrls, token, log);
            result.Urls = urls.Count;
            if (urls.Count == 0)
            {
                result.Note = "нет URL с параметрами. Запустите паук/ffuf или укажите адрес с ?параметром.";
                AddLog(log, "Payloads: " + result.Note);
                return result;
            }

            bool libraryLoaded = library != null && library.Entries != null && library.Entries.Count > 0;
            if (!libraryLoaded)
            {
                AddLog(log, "Payloads: библиотека не загружена, используются только встроенные payload'ы");
            }

            SstiCheck ssti = NewSstiCheck(new Random());
            List<string> xss = options.Xss ? SelectXss(library, options.MaxPayloads) : new List<string>();
            List<string> sstiPayloads = options.Ssti ? SelectSsti(ssti, options.MaxPayloads) : new List<string>();
            List<string> redirects = options.Redirect ? SelectRedirect(library, options.MaxPayloads) : new List<string>();
            List<string> crlf = options.Crlf ? SelectCrlf(options.MaxPayloads) : new List<string>();
            List<string> traversal = options.Traversal ? SelectTraversal(library, options.MaxPayloads) : new List<string>();
            List<string> sqli = options.Sqli ? SelectSqli(options.MaxPayloads) : new List<string>();

            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            int consecutiveErrors = 0;

            foreach (string url in urls)
            {
                token.ThrowIfCancellationRequested();
                List<string> parameters = ParametersOf(url);
                if (parameters.Count == 0 || result.Requests >= options.MaxRequests)
                {
                    continue;
                }

                string baseline = FetchBaseline(url, options, result);
                int perUrl = 0;
                foreach (string param in parameters)
                {
                    if (perUrl >= 2)
                    {
                        break;
                    }
                    perUrl++;

                    RunCategory(result, seen, url, param, xss, "xss", options, token,
                        ref consecutiveErrors, log, baseline, ssti);
                    RunCategory(result, seen, url, param, sstiPayloads, "ssti", options, token,
                        ref consecutiveErrors, log, baseline, ssti);
                    RunCategory(result, seen, url, param, redirects, "redirect", options, token,
                        ref consecutiveErrors, log, baseline, ssti);
                    RunCategory(result, seen, url, param, crlf, "crlf", options, token,
                        ref consecutiveErrors, log, baseline, ssti);
                    RunCategory(result, seen, url, param, traversal, "traversal", options, token,
                        ref consecutiveErrors, log, baseline, ssti);
                    RunCategory(result, seen, url, param, sqli, "sqli", options, token,
                        ref consecutiveErrors, log, baseline, ssti);

                    if (result.Requests >= options.MaxRequests)
                    {
                        break;
                    }
                }
                if (result.Requests >= options.MaxRequests)
                {
                    break;
                }
            }

            result.Note = "URL: " + result.Urls + ", запросов: " + result.Requests +
                ", находок: " + result.Findings.Count;
            if (!libraryLoaded)
            {
                result.Note += ", только встроенные payload'ы";
            }
            if (result.Requests >= options.MaxRequests)
            {
                result.Note += " (достигнут лимит запросов)";
            }
            if (result.Errors > 0)
            {
                result.Note += ", ошибок: " + result.Errors;
            }
            AddLog(log, "Payloads: " + result.Note);
            return result;
        }

        /// <summary>
        /// Ответ на исходный адрес без изменений. Признак, который уже есть в нём
        /// (текст про SQL syntax в справке, число на странице), находкой не считается.
        /// </summary>
        private static string FetchBaseline(string url, ProbeOptions options, ProbeRunResult result)
        {
            int status;
            string location;
            string headers;
            string body;
            string error;
            result.Requests++;
            if (HttpProbe.Send(url, Math.Max(2, options.TimeoutSeconds) * 1000,
                out status, out location, out headers, out body, out error))
            {
                return body == null ? "" : body;
            }
            return "";
        }

        private static void RunCategory(ProbeRunResult result, HashSet<string> seen, string url,
            string param, List<string> payloads, string kind, ProbeOptions options, CancellationToken token,
            ref int consecutiveErrors, Action<string> log, string baseline, SstiCheck ssti)
        {
            foreach (string payload in payloads)
            {
                if (result.Requests >= options.MaxRequests)
                {
                    return;
                }
                token.ThrowIfCancellationRequested();

                string probeUrl;
                try
                {
                    probeUrl = ReplaceParameter(url, param, payload);
                }
                catch
                {
                    continue;
                }

                int status;
                string location;
                string headers;
                string body;
                string error;
                result.Requests++;
                bool ok = HttpProbe.Send(probeUrl, Math.Max(2, options.TimeoutSeconds) * 1000,
                    out status, out location, out headers, out body, out error);
                if (!ok)
                {
                    result.Errors++;
                    consecutiveErrors++;
                    if (consecutiveErrors >= 8)
                    {
                        AddLog(log, "Payloads: слишком много сетевых ошибок, пробы остановлены.");
                        result.Requests = options.MaxRequests;
                        return;
                    }
                    Thread.Sleep(120);
                    continue;
                }
                consecutiveErrors = 0;

                Finding finding = Analyze(kind, url, param, payload, status, location, headers, body,
                    baseline, ssti == null ? "" : ssti.Product);
                if (finding != null)
                {
                    string dedupe = finding.Key + "|" + url + "|" + param;
                    if (!seen.Contains(dedupe))
                    {
                        seen.Add(dedupe);
                        result.Findings.Add(finding);
                        AddLog(log, "Payloads: [" + finding.RiskText + "] " + finding.Title +
                            " · " + param);
                    }
                }

                try
                {
                    Thread.Sleep(80);
                }
                catch { }
            }
        }

        /// <summary>
        /// Разбор ответа на пробу. baselineBody — ответ на исходный адрес: признак, который
        /// есть и в нём, не считается находкой. sstiProduct — ожидаемый результат выражения.
        /// </summary>
        public static Finding Analyze(string kind, string url, string param, string payload,
            int status, string location, string headers, string body, string baselineBody, string sstiProduct)
        {
            if (string.Equals(kind, "xss", StringComparison.OrdinalIgnoreCase))
            {
                if (IsReflected(body, payload) && IsHtmlResponse(headers) && !ContainsText(baselineBody, payload))
                {
                    return BuildFinding("xss", "Отражённый XSS в параметре " + param,
                        Risk.Medium, "Средняя", "CWE-79", "XSS Injection",
                        "Payload «" + Fmt.Clip(payload, 160) + "» возвращён в HTML-ответе без кодирования. " +
                        "Браузер выполнит его при открытии адреса.",
                        "Откройте найденный URL в браузере на своём стенде и проверьте выполнение безвредного маркера. " +
                        "Не используйте payload на чужих страницах.",
                        "Кража сессии и действий пользователя, фишинг, изменение страницы.",
                        "Экранируйте вывод по контексту (HTML, атрибут, JS, URL). Включите auto-escaping шаблонизатора, " +
                        "CSP и проверку входа. Не вставляйте данные через innerHTML.",
                        url, param, "HTTP " + status + " · payload отражён без кодирования");
                }
            }
            else if (string.Equals(kind, "ssti", StringComparison.OrdinalIgnoreCase))
            {
                if (!string.IsNullOrEmpty(sstiProduct) && body != null &&
                    body.IndexOf(sstiProduct, StringComparison.Ordinal) >= 0 &&
                    !ContainsOrdinal(baselineBody, sstiProduct))
                {
                    return BuildFinding("ssti", "SSTI: выражение вычислено в параметре " + param,
                        Risk.High, "Высокая", "CWE-1336", "Server Side Template Injection",
                        "Шаблонизатор вычислил «" + payload + "» и вернул " + sstiProduct +
                        ". Это признак server-side template injection.",
                        "Повторите запрос с арифметическим выражением на своём стенде. Не отправляйте команды ОС и не читайте файлы.",
                        "Выполнение кода в контексте шаблонизатора, доступ к данным и файлам сервера.",
                        "Не передавайте пользовательский ввод в шаблон. Используйте фиксированные шаблоны и передачу данных " +
                        "параметрами, обновите шаблонизатор, ограничьте песочницу.",
                        url, param, "HTTP " + status + " · " + sstiProduct);
                }
            }
            else if (string.Equals(kind, "redirect", StringComparison.OrdinalIgnoreCase))
            {
                string host = "";
                try { host = new Uri(url).Host; } catch { }
                if (IsOpenRedirectLocation(location, host))
                {
                    return BuildFinding("redirect", "Открытый редирект в параметре " + param,
                        Risk.Medium, "Высокая", "CWE-601", "Open Redirect",
                        "Ответ " + status + " перенаправляет на внешний адрес: " + Fmt.Clip(location, 180) +
                        ". Переход по ссылке уведёт пользователя с вашего домена.",
                        "Проверьте Location в ответе на свой стенд. Не переходите по внешнему адресу.",
                        "Фишинг с доверенного домена, кража токенов и перенаправление на вредоносный сайт.",
                        "Разрешайте только относительные пути или адреса из белого списка. Проверяйте схему и хост, " +
                        "не принимайте произвольный URL.",
                        url, param, "HTTP " + status + " · Location: " + Fmt.Clip(location, 140));
                }
            }
            else if (string.Equals(kind, "crlf", StringComparison.OrdinalIgnoreCase))
            {
                if (HasCrlf(headers))
                {
                    return BuildFinding("crlf", "CRLF/header injection в параметре " + param,
                        Risk.Medium, "Высокая", "CWE-113", "CRLF Injection",
                        "Сервер принял последовательность перевода строки и добавил заголовок " + Marker +
                        ". Это позволяет внедрять заголовки и разделять ответы.",
                        "Повторите запрос на своём стенде и проверьте заголовки ответа. Не отправляйте лишние заголовки на чужие сервисы.",
                        "Подмена заголовков, кэширование ответа, XSS через внедрённый заголовок, обход проверок.",
                        "Запрещайте CR/LF во вводе, которые попадают в заголовки. Используйте API для установки заголовков " +
                        "и валидируйте значения по белому списку.",
                        url, param, "HTTP " + status + " · заголовок " + Marker + " принят");
                }
            }
            else if (string.Equals(kind, "traversal", StringComparison.OrdinalIgnoreCase))
            {
                if (HasTraversalMarker(body) && !HasTraversalMarker(baselineBody))
                {
                    return BuildFinding("traversal", "Path traversal в параметре " + param,
                        Risk.High, "Высокая", "CWE-22", "Directory Traversal",
                        "Параметр «" + param + "» позволил выйти за пределы каталога: в ответе найден признак " +
                        "системного файла. Содержимое файла в отчёт не сохраняется.",
                        "Повторите запрос на своём стенде с тестовым файлом. Не читайте системные файлы на чужих сервисах.",
                        "Чтение конфигураций, ключей и исходного кода, иногда запись и выполнение файлов.",
                        "Канонизируйте путь и проверяйте, что он остаётся внутри разрешённого каталога. Используйте " +
                        "белый список имён и случайные имена файлов.",
                        url, param, "HTTP " + status + " · найден маркер системного файла");
                }
            }
            else if (string.Equals(kind, "sqli", StringComparison.OrdinalIgnoreCase))
            {
                string signature = SqlErrorSignature(body);
                if (signature != "" && SqlErrorSignature(baselineBody) != signature)
                {
                    Finding finding = BuildFinding("sqli", "SQL-ошибка в параметре " + param,
                        Risk.High, "Средняя", "CWE-89", "SQL Injection",
                        "Payload «" + Fmt.Clip(payload, 80) + "» вызвал ошибку СУБД (" + signature +
                        "). Это признак непараметризованного SQL-запроса; данные не выгружались.",
                        "Повторите запрос с кавычкой на своём стенде и проверьте ответ. Для подтверждения используйте " +
                        "sqlmap в режиме обнаружения, без дампа данных.",
                        "Чтение и изменение данных БД, обход авторизации, при достаточных правах — выполнение команд.",
                        "Перейдите на параметризованные запросы или ORM. Не склеивайте SQL из ввода. Ограничьте права БД, " +
                        "не выводите текст ошибок СУБД пользователю.",
                        url, param, "HTTP " + status + " · " + signature);
                    finding.Key = "sqli";
                    return finding;
                }
            }
            return null;
        }

        private static Finding BuildFinding(string kind, string title, Risk risk, string confidence, string cwe,
            string category, string evidence, string verify, string impact, string fix,
            string url, string param, string proof)
        {
            Finding finding = new Finding();
            finding.Key = "payloads-" + kind + "-" + param;
            finding.Id = "payloads-" + kind + "-" +
                ((url + "|" + param + "|" + kind).GetHashCode() & 0x7fffffff).ToString();
            finding.Title = title;
            finding.Risk = risk;
            finding.Confidence = confidence;
            finding.Url = url;
            finding.Method = "GET";
            finding.Param = param;
            finding.Attack = category;
            finding.Source = "PayloadsAllTheThings";
            finding.PluginId = "payloads";
            finding.CweId = cwe;
            finding.Description = evidence;
            finding.Evidence = proof;
            finding.Verify = verify;
            finding.Impact = impact;
            finding.Fix = fix;
            finding.Solution = fix;
            finding.Links.Add("https://cwe.mitre.org/data/definitions/" + cwe.Replace("CWE-", "") + ".html");
            finding.Links.Add("https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/" +
                Uri.EscapeDataString(category));
            finding.Urls.Add(url);
            return finding;
        }

        /// <summary>
        /// Payload вернулся буквально, без HTML- или URL-кодирования. URL-кодированное
        /// отражение (%3Csvg…) безопасно для браузера и находкой не считается.
        /// </summary>
        public static bool IsReflected(string body, string payload)
        {
            if (string.IsNullOrEmpty(body) || string.IsNullOrEmpty(payload) ||
                payload.Length < 5 || payload.IndexOf('<') < 0 || payload.IndexOf('>') < 0)
            {
                return false;
            }
            return body.IndexOf(payload, StringComparison.OrdinalIgnoreCase) >= 0;
        }

        /// <summary>
        /// Браузер исполнит разметку только в HTML/SVG. JSON, text/plain, CSS и JS с
        /// отражением payload — не XSS сами по себе. Без Content-Type браузер может угадать HTML.
        /// </summary>
        public static bool IsHtmlResponse(string headers)
        {
            string type = HeaderValue(headers, "Content-Type");
            if (type == null || type.Trim().Length == 0)
            {
                return true;
            }
            type = type.ToLowerInvariant();
            return type.IndexOf("html", StringComparison.Ordinal) >= 0 ||
                   type.IndexOf("svg", StringComparison.Ordinal) >= 0;
        }

        /// <summary>Значение заголовка из строки вида «Name: value\r\n…» или null.</summary>
        public static string HeaderValue(string headers, string name)
        {
            if (string.IsNullOrEmpty(headers) || string.IsNullOrEmpty(name))
            {
                return null;
            }
            foreach (string raw in headers.Split('\n'))
            {
                string line = raw.TrimEnd('\r');
                int colon = line.IndexOf(':');
                if (colon <= 0)
                {
                    continue;
                }
                if (string.Equals(line.Substring(0, colon).Trim(), name, StringComparison.OrdinalIgnoreCase))
                {
                    return line.Substring(colon + 1).Trim();
                }
            }
            return null;
        }

        public static bool IsOpenRedirectLocation(string location, string host)
        {
            if (string.IsNullOrEmpty(location) || string.IsNullOrEmpty(host))
            {
                return false;
            }
            string value = location.Trim();
            string normalized = value.Replace('\\', '/');
            string targetHost = "";
            if (normalized.StartsWith("//", StringComparison.Ordinal))
            {
                targetHost = normalized.Substring(2);
            }
            else if (normalized.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                     normalized.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                Uri uri;
                if (Uri.TryCreate(normalized, UriKind.Absolute, out uri))
                {
                    targetHost = uri.Host;
                }
            }
            if (targetHost == "")
            {
                return false;
            }
            int slash = targetHost.IndexOfAny(new char[] { '/', '?', '#' });
            if (slash >= 0)
            {
                targetHost = targetHost.Substring(0, slash);
            }
            int at = targetHost.LastIndexOf('@');
            if (at >= 0)
            {
                targetHost = targetHost.Substring(at + 1);
            }
            int port = targetHost.IndexOf(':');
            if (port >= 0)
            {
                targetHost = targetHost.Substring(0, port);
            }
            return targetHost.Length > 0 &&
                   !string.Equals(targetHost, host, StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>
        /// Внедрение засчитывается, только если в ответе появился отдельный заголовок
        /// ZapAudit-Probe. Маркер внутри Location или в теле страницы — это отражение, а не CRLF.
        /// </summary>
        public static bool HasCrlf(string headers)
        {
            return HeaderValue(headers, Marker) != null;
        }

        public static bool HasTraversalMarker(string body)
        {
            if (string.IsNullOrEmpty(body))
            {
                return false;
            }
            if (SafeMatch(body, @"(^|\n)root:[^:\r\n]{0,3}:0:0:"))
            {
                return true;
            }
            if (body.IndexOf("for 16-bit app support", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                return true;
            }
            return body.IndexOf("[fonts]", StringComparison.OrdinalIgnoreCase) >= 0 &&
                   body.IndexOf("[extensions]", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static readonly string[][] SqlErrorPatterns = new string[][]
        {
            new string[] { @"you have an error in your sql syntax", "MySQL: you have an error in your SQL syntax" },
            new string[] { @"warning:\s*mysqli?_", "MySQL: warning mysql_*" },
            new string[] { @"mysql_fetch_\w+\(", "MySQL: mysql_fetch" },
            new string[] { @"unclosed quotation mark after the character string", "MSSQL: unclosed quotation mark" },
            new string[] { @"microsoft ole db provider for (sql server|odbc)", "MSSQL: OLE DB provider" },
            new string[] { @"odbc sql server driver", "MSSQL: ODBC driver" },
            new string[] { @"quoted string not properly terminated", "Oracle: quoted string not properly terminated" },
            new string[] { @"\bORA-\d{5}\b", "Oracle: ORA-xxxxx" },
            new string[] { @"syntax error at or near", "PostgreSQL: syntax error at or near" },
            new string[] { @"pg_query\(\)|postgresql[^\n]{0,60}error|error[^\n]{0,20}postgresql", "PostgreSQL: error" },
            new string[] { @"sqlite[^\n]{0,30}(error|exception)|SQLITE_ERROR", "SQLite: error" },
            new string[] { @"SQLSTATE\[\w+\]", "PDO: SQLSTATE" }
        };

        public static string SqlErrorSignature(string body)
        {
            if (string.IsNullOrEmpty(body))
            {
                return "";
            }
            foreach (string[] pattern in SqlErrorPatterns)
            {
                if (SafeMatch(body, pattern[0]))
                {
                    return pattern[1];
                }
            }
            return "";
        }

        /// <summary>
        /// Можно ли автоматически отправить payload из библиотеки. Для SSTI, SQL и CRLF —
        /// никогда (используются встроенные безобидные варианты): в этих разделах
        /// библиотеки есть payload'ы с выполнением команд, задержками и изменением данных.
        /// </summary>
        public static bool IsSafeLibraryPayload(string kind, string payload)
        {
            if (string.IsNullOrEmpty(payload) || payload.Length > 220)
            {
                return false;
            }
            string lower = payload.ToLowerInvariant();
            foreach (string token in ForbiddenTokens)
            {
                if (lower.IndexOf(token, StringComparison.Ordinal) >= 0)
                {
                    return false;
                }
            }

            if (kind == "xss")
            {
                return lower.IndexOf('<') >= 0 && lower.IndexOf('>') >= 0 &&
                       lower.IndexOf("://", StringComparison.Ordinal) < 0 &&
                       (lower.Contains("alert(") || lower.Contains("confirm(") ||
                        lower.Contains("prompt(") || lower.Contains("print("));
            }
            if (kind == "redirect")
            {
                string trimmed = lower.Trim();
                bool external = trimmed.StartsWith("http://", StringComparison.Ordinal) ||
                                trimmed.StartsWith("https://", StringComparison.Ordinal) ||
                                trimmed.StartsWith("//", StringComparison.Ordinal) ||
                                trimmed.StartsWith("/\\", StringComparison.Ordinal);
                if (!external || trimmed.IndexOfAny(new char[] { '<', '>', ' ', '\r', '\n', '"', '\'' }) >= 0 ||
                    trimmed.Contains("%0d") || trimmed.Contains("%0a"))
                {
                    return false;
                }
                foreach (string internalHost in InternalHosts)
                {
                    if (trimmed.Contains(internalHost))
                    {
                        return false;
                    }
                }
                return true;
            }
            if (kind == "traversal")
            {
                bool climbs = lower.Contains("..") || lower.Contains("%2e%2e") || lower.Contains("%252e");
                bool knownTarget = lower.Contains("etc/passwd") || lower.Contains("etc%2fpasswd") ||
                                   lower.Contains("etc%252fpasswd") || lower.Contains("win.ini");
                return climbs && knownTarget;
            }
            return false;
        }

        private static readonly string[] ForbiddenTokens = new string[]
        {
            "popen", "system(", "exec(", "execute(", "eval(", "__import__", "__globals__", "__builtins__",
            "__subclasses__", "__class__", "subprocess", "getruntime", "processbuilder", "child_process",
            "require(", "os.system", "import os", "cmd.exe", "/bin/", "powershell", "bash", "wget ",
            "curl ", "nslookup", "ping ", "xp_cmdshell", "drop ", "delete ", "update ", "insert ",
            "truncate ", "alter ", "shutdown", "sleep(", "waitfor", "benchmark(", "pg_sleep",
            "load_file", "outfile", "dumpfile", "file:", "gopher:", "dict:", "php:", "expect:", "jar:",
            "ldap:", "data:", "document.cookie", "localstorage", "fetch(", "xmlhttprequest", "import(",
            "src=http", "src=//", "href=//", "/proc/", "shadow", ".ssh", "id_rsa", "web.config",
            ".htpasswd", "boot.ini", ".env"
        };

        private static readonly string[] InternalHosts = new string[]
        {
            "localhost", "127.", "0.0.0.0", "[::", "169.254.", "metadata", "10.", "192.168."
        };

        private static bool ContainsText(string text, string value)
        {
            return !string.IsNullOrEmpty(text) && !string.IsNullOrEmpty(value) &&
                   text.IndexOf(value, StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static bool ContainsOrdinal(string text, string value)
        {
            return !string.IsNullOrEmpty(text) && !string.IsNullOrEmpty(value) &&
                   text.IndexOf(value, StringComparison.Ordinal) >= 0;
        }

        private static bool SafeMatch(string text, string pattern)
        {
            try
            {
                return Regex.IsMatch(text, pattern,
                    RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout);
            }
            catch (RegexMatchTimeoutException)
            {
                return false;
            }
        }

        private static List<string> BuildCandidates(Uri root, List<string> discovered, int maxUrls,
            CancellationToken token, Action<string> log)
        {
            List<string> urls = new List<string>();
            AddCandidate(urls, root.ToString(), root.Host, maxUrls);
            if (discovered != null)
            {
                foreach (string value in discovered)
                {
                    token.ThrowIfCancellationRequested();
                    AddCandidate(urls, value, root.Host, maxUrls);
                    if (urls.Count >= maxUrls)
                    {
                        break;
                    }
                }
            }

            if (urls.Count < 2)
            {
                foreach (string link in HarvestLinks(root, token))
                {
                    AddCandidate(urls, link, root.Host, maxUrls);
                    if (urls.Count >= maxUrls)
                    {
                        break;
                    }
                }
            }
            return urls;
        }

        private static void AddCandidate(List<string> urls, string value, string host, int maxUrls)
        {
            if (urls.Count >= maxUrls || string.IsNullOrEmpty(value))
            {
                return;
            }
            try
            {
                Uri uri = new Uri(value);
                if (!string.Equals(uri.Host, host, StringComparison.OrdinalIgnoreCase))
                {
                    return;
                }
                if (string.IsNullOrEmpty(uri.Query) || uri.Query == "?")
                {
                    return;
                }
                string lower = uri.ToString().ToLowerInvariant();
                if (lower.Contains("logout") || lower.Contains("signout") || lower.Contains("logoff"))
                {
                    return;
                }
                string clean = uri.GetLeftPart(UriPartial.Path) + uri.Query;
                if (!urls.Contains(clean))
                {
                    urls.Add(clean);
                }
            }
            catch { }
        }

        private static List<string> HarvestLinks(Uri root, CancellationToken token)
        {
            List<string> links = new List<string>();
            int status;
            string location;
            string headers;
            string body;
            string error;
            if (!HttpProbe.Send(root.ToString(), 5000, out status, out location, out headers, out body, out error))
            {
                return links;
            }
            foreach (Match match in Regex.Matches(body, @"href\s*=\s*[""']([^""']+)[""']",
                RegexOptions.IgnoreCase))
            {
                token.ThrowIfCancellationRequested();
                string href = match.Groups[1].Value.Trim();
                if (href.Length == 0 || href.StartsWith("#", StringComparison.Ordinal) ||
                    href.StartsWith("javascript:", StringComparison.OrdinalIgnoreCase) ||
                    href.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
                try
                {
                    Uri resolved = new Uri(root, href);
                    if (string.Equals(resolved.Host, root.Host, StringComparison.OrdinalIgnoreCase) &&
                        !string.IsNullOrEmpty(resolved.Query))
                    {
                        links.Add(resolved.ToString());
                    }
                }
                catch { }
                if (links.Count >= 12)
                {
                    break;
                }
            }
            return links;
        }

        private static List<string> ParametersOf(string url)
        {
            List<string> names = new List<string>();
            try
            {
                Uri uri = new Uri(url);
                string query = uri.Query.TrimStart('?');
                foreach (string pair in query.Split('&'))
                {
                    if (pair.Length == 0)
                    {
                        continue;
                    }
                    int eq = pair.IndexOf('=');
                    string name = eq < 0 ? pair : pair.Substring(0, eq);
                    name = Uri.UnescapeDataString(name.Replace("+", " "));
                    if (name.Length > 0 && !names.Contains(name))
                    {
                        names.Add(name);
                    }
                }
            }
            catch { }
            return names;
        }

        private static string ReplaceParameter(string url, string param, string payload)
        {
            Uri uri = new Uri(url);
            string query = uri.Query.TrimStart('?');
            StringBuilder sb = new StringBuilder();
            foreach (string pair in query.Split('&'))
            {
                if (pair.Length == 0)
                {
                    continue;
                }
                int eq = pair.IndexOf('=');
                string name = eq < 0 ? pair : pair.Substring(0, eq);
                string value = eq < 0 ? "" : pair.Substring(eq + 1);
                string decoded = Uri.UnescapeDataString(name.Replace("+", " "));
                if (string.Equals(decoded, param, StringComparison.OrdinalIgnoreCase))
                {
                    value = Uri.EscapeDataString(payload);
                }
                if (sb.Length > 0)
                {
                    sb.Append('&');
                }
                sb.Append(name).Append('=').Append(value);
            }
            return uri.GetLeftPart(UriPartial.Path) + "?" + sb.ToString();
        }

        private static List<string> SelectLibrary(PayloadLibrary library, string category, int max,
            string required, string preferred, string secondPreferred = null)
        {
            List<string> result = new List<string>();
            if (library == null || library.Entries == null)
            {
                return result;
            }
            foreach (PayloadEntry entry in library.Entries)
            {
                if (!string.Equals(entry.Category, category, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
                string payload = entry.Payload;
                if (payload.Length < 2 || payload.Length > 220)
                {
                    continue;
                }
                if (!string.IsNullOrEmpty(required) &&
                    payload.IndexOf(required, StringComparison.OrdinalIgnoreCase) < 0)
                {
                    continue;
                }
                if (!string.IsNullOrEmpty(preferred) &&
                    payload.IndexOf(preferred, StringComparison.OrdinalIgnoreCase) < 0 &&
                    (string.IsNullOrEmpty(secondPreferred) ||
                     payload.IndexOf(secondPreferred, StringComparison.OrdinalIgnoreCase) < 0))
                {
                    continue;
                }
                if (!result.Contains(payload))
                {
                    result.Add(payload);
                }
                if (result.Count >= Math.Max(1, max))
                {
                    break;
                }
            }
            return result;
        }

        private static List<string> Merge(List<string> curated, List<string> library, int max)
        {
            int cap = Math.Max(1, max);
            List<string> result = new List<string>();
            if (curated.Count > 0)
            {
                result.Add(curated[0]);
            }
            foreach (string value in library)
            {
                if (result.Count >= cap)
                {
                    break;
                }
                if (!result.Contains(value))
                {
                    result.Add(value);
                }
            }
            foreach (string value in curated)
            {
                if (result.Count >= cap)
                {
                    break;
                }
                if (!result.Contains(value))
                {
                    result.Add(value);
                }
            }
            return result;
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

        private static List<string> SelectXss(PayloadLibrary library, int max)
        {
            List<string> curated = new List<string>();
            curated.Add("<svg/onload=alert(1)>");
            curated.Add("<script>alert(1)</script>");
            curated.Add("\"><img src=x onerror=alert(1)>");
            return Merge(curated, SafeLibrary(library, "XSS Injection", "xss", max, "<", "alert", "onerror"), max);
        }

        /// <summary>Только арифметика: без библиотечных payload'ов с выполнением кода.</summary>
        private static List<string> SelectSsti(SstiCheck check, int max)
        {
            List<string> curated = new List<string>();
            curated.Add("{{" + check.Expression + "}}");
            curated.Add("${" + check.Expression + "}");
            curated.Add("<%= " + check.Expression + " %>");
            curated.Add("#{" + check.Expression + "}");
            curated.Add("*{" + check.Expression + "}");
            curated.Add("@(" + check.Expression + ")");
            int cap = Math.Min(curated.Count, Math.Max(3, max + 1));
            return curated.GetRange(0, cap);
        }

        private static List<string> SelectRedirect(PayloadLibrary library, int max)
        {
            List<string> curated = new List<string>();
            curated.Add("https://example.org/");
            curated.Add("//example.org/");
            curated.Add("/\\example.org/");
            return Merge(curated, SafeLibrary(library, "Open Redirect", "redirect", max, "example", "//"), max);
        }

        private static List<string> SelectCrlf(int max)
        {
            List<string> curated = new List<string>();
            curated.Add("x\r\n" + Marker + ": zapaudit");
            curated.Add("x\n" + Marker + ": zapaudit");
            curated.Add("x%0d%0a" + Marker + ": zapaudit");
            return curated.GetRange(0, Math.Min(curated.Count, Math.Max(1, max)));
        }

        private static List<string> SelectTraversal(PayloadLibrary library, int max)
        {
            List<string> curated = new List<string>();
            curated.Add("../../../../etc/passwd");
            curated.Add("....//....//....//....//etc/passwd");
            curated.Add("..\\..\\..\\..\\windows\\win.ini");
            return Merge(curated, SafeLibrary(library, "Directory Traversal", "traversal", max, "../", ".."), max);
        }

        /// <summary>Только кавычки: признак ошибки СУБД без OR/UNION/задержек и изменения данных.</summary>
        private static List<string> SelectSqli(int max)
        {
            List<string> curated = new List<string>();
            curated.Add("'");
            curated.Add("\"");
            curated.Add("')");
            curated.Add("1'");
            curated.Add("1\"");
            return curated.GetRange(0, Math.Min(curated.Count, Math.Max(2, max)));
        }

        private static List<string> SafeLibrary(PayloadLibrary library, string category, string kind, int max,
            string required, string preferred, string secondPreferred = null)
        {
            List<string> safe = new List<string>();
            foreach (string payload in SelectLibrary(library, category, max * 20, required, preferred, secondPreferred))
            {
                if (IsSafeLibraryPayload(kind, payload))
                {
                    safe.Add(payload);
                    if (safe.Count >= Math.Max(1, max))
                    {
                        break;
                    }
                }
            }
            return safe;
        }
    }

    public static class HttpProbe
    {
        public static bool Send(string url, int timeoutMs, out int status, out string location,
            out string headers, out string body, out string error)
        {
            status = 0;
            location = "";
            headers = "";
            body = "";
            error = "";

            try
            {
                HttpWebRequest request = (HttpWebRequest)WebRequest.Create(url);
                request.Method = "GET";
                request.AllowAutoRedirect = false;
                request.Timeout = Math.Max(1000, timeoutMs);
                request.ReadWriteTimeout = Math.Max(1000, timeoutMs);
                request.UserAgent = "ZapAudit/" + AppInfo.Version + " (+authorized payload check)";
                request.Accept = "*/*";
                request.Headers["Cache-Control"] = "no-cache";

                using (HttpWebResponse response = (HttpWebResponse)request.GetResponse())
                {
                    status = (int)response.StatusCode;
                    location = response.Headers["Location"] == null ? "" : response.Headers["Location"];
                    headers = response.Headers.ToString();
                    body = ReadBody(response);
                    return true;
                }
            }
            catch (WebException ex)
            {
                HttpWebResponse response = ex.Response as HttpWebResponse;
                if (response != null)
                {
                    try
                    {
                        status = (int)response.StatusCode;
                        location = response.Headers["Location"] == null ? "" : response.Headers["Location"];
                        headers = response.Headers.ToString();
                        body = ReadBody(response);
                        return true;
                    }
                    catch
                    {
                    }
                    finally
                    {
                        try { response.Close(); } catch { }
                    }
                }
                error = ex.Message;
                return false;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        private static string ReadBody(HttpWebResponse response)
        {
            try
            {
                using (Stream stream = response.GetResponseStream())
                using (StreamReader reader = new StreamReader(stream, Encoding.UTF8, true))
                {
                    char[] buffer = new char[8192];
                    StringBuilder sb = new StringBuilder();
                    int total = 0;
                    while (total < 262144)
                    {
                        int read = reader.Read(buffer, 0, buffer.Length);
                        if (read <= 0)
                        {
                            break;
                        }
                        sb.Append(buffer, 0, read);
                        total += read;
                    }
                    return sb.ToString();
                }
            }
            catch
            {
                return "";
            }
        }
    }
}
