using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace ZapAudit
{
    /// <summary>
    /// Поиск portable ffuf: явный путь, папка tools рядом с программой, PATH.
    /// </summary>
    public static class FfufLocator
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
                        string inside = Path.Combine(trimmed, "ffuf.exe");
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
                Path.Combine(baseDir, "tools", "ffuf.exe"),
                Path.Combine(baseDir, "ffuf.exe"),
                Path.Combine(baseDir, "ffuf", "ffuf.exe")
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
                        string candidate = Path.Combine(part.Trim(), "ffuf.exe");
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

        public static string FindWordlist(string preferred)
        {
            if (!string.IsNullOrEmpty(preferred) && File.Exists(preferred.Trim().Trim('"')))
            {
                return preferred.Trim().Trim('"');
            }

            string baseDir = AppDomain.CurrentDomain.BaseDirectory;
            string[] local = new string[]
            {
                Path.Combine(baseDir, "tools", "wordlists", "common.txt"),
                Path.Combine(baseDir, "wordlists", "common.txt"),
                Path.Combine(baseDir, "common.txt")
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
    }

    /// <summary>
    /// Поиск скрытых путей через ffuf. Работает отдельным процессом с малой
    /// скоростью и фиксированным словарём; результаты читаются из JSON-файла.
    /// </summary>
    public static class FfufScanner
    {
        public static readonly int DefaultRate = 40;
        public static readonly int MaxFindings = 200;

        /// <summary>
        /// Запускает ffuf и возвращает находки. При любой ошибке список пустой,
        /// причина остаётся в error — остальные движки продолжают работу.
        /// </summary>
        public static List<Finding> Scan(string exe, string wordlist, string rootUrl, int timeoutMinutes,
            IProgress<AuditProgress> progress, CancellationToken token, Action<string> log,
            out string version, out int paths, out string error)
        {
            List<Finding> findings = new List<Finding>();
            version = "";
            paths = 0;
            error = "";

            if (string.IsNullOrEmpty(wordlist) || !File.Exists(wordlist))
            {
                error = "Словарь ffuf не найден. Укажите файл со списком путей в настройках.";
                AddLog(log, error);
                return findings;
            }

            version = ReadVersion(exe, token);
            string outputFile = Path.Combine(Path.GetTempPath(),
                "zapaudit-ffuf-" + Guid.NewGuid().ToString("N") + ".json");

            StringBuilder args = new StringBuilder();
            args.Append("-u ").Append(ProcessRunner.Quote(JoinUrl(rootUrl, "FUZZ")));
            args.Append(" -w ").Append(ProcessRunner.Quote(wordlist));
            args.Append(" -of json -o ").Append(ProcessRunner.Quote(outputFile));
            args.Append(" -ac -rate ").Append(DefaultRate).Append(" -t 5 -timeout 5");
            args.Append(" -mc 200,204,301,302,307,401,403 -s -noninteractive");

            Report(progress, 96, "Ffuf: поиск скрытых путей…");
            AddLog(log, "Ffuf: запуск, словарь " + Path.GetFileName(wordlist) +
                ", скорость " + DefaultRate + "/с");
            if (!string.IsNullOrEmpty(version))
            {
                AddLog(log, "Ffuf: версия " + version);
            }

            ProcessRunResult run = ProcessRunner.Run(exe, args.ToString(),
                Math.Max(1, timeoutMinutes) * 60000, token);
            if (run.Cancelled)
            {
                ProcessRunner.TryDelete(outputFile);
                throw new OperationCanceledException(token);
            }
            if (run.TimedOut)
            {
                error = "Ffuf остановлен по таймауту (" + timeoutMinutes + " мин). " +
                        "Часть путей могла не попасть в отчёт.";
                AddLog(log, error);
            }

            try
            {
                if (File.Exists(outputFile))
                {
                    string json = File.ReadAllText(outputFile, Encoding.UTF8);
                    findings = ParseResults(json, rootUrl, out paths);
                }
            }
            catch (Exception ex)
            {
                error = "Не удалось прочитать результаты ffuf: " + ex.Message;
                AddLog(log, error);
            }
            finally
            {
                ProcessRunner.TryDelete(outputFile);
            }

            if (findings.Count == 0 && string.IsNullOrEmpty(error) && run.ExitCode != 0)
            {
                string detail = ProcessRunner.FirstMeaningful(run.StdErr);
                if (detail == "")
                {
                    detail = ProcessRunner.FirstMeaningful(run.StdOut);
                }
                if (detail != "")
                {
                    error = "Ffuf завершился с кодом " + run.ExitCode + ": " + detail;
                    AddLog(log, error);
                }
            }

            AddLog(log, "Ffuf: найдено путей " + paths);
            return findings;
        }

        /// <summary>
        /// Проверка установки для настроек и CLI.
        /// </summary>
        public static string Check(string exe, CancellationToken token)
        {
            string version = ReadVersion(exe, token);
            if (string.IsNullOrEmpty(version))
            {
                throw new InvalidOperationException(
                    "ffuf.exe не ответил на -V. Проверьте, что это официальная сборка ffuf.");
            }
            return version;
        }

        private static string ReadVersion(string exe, CancellationToken token)
        {
            ProcessRunResult run = ProcessRunner.Run(exe, "-V", 30000, token);
            if (run.Cancelled)
            {
                throw new OperationCanceledException(token);
            }
            string text = run.StdOut + "\n" + run.StdErr;
            Match match = Regex.Match(text, @"ffuf\s+version:\s*v?([0-9][0-9A-Za-z\.\-]*)",
                RegexOptions.IgnoreCase);
            if (match.Success)
            {
                return match.Groups[1].Value.Trim();
            }
            match = Regex.Match(text, @"v?([0-9]+\.[0-9]+\.[0-9]+)");
            return match.Success ? match.Groups[1].Value.Trim() : "";
        }

        /// <summary>
        /// Разбирает JSON-выгрузку ffuf. Публичный для самотеста.
        /// </summary>
        public static List<Finding> ParseResults(string json, string rootUrl, out int paths)
        {
            List<Finding> findings = new List<Finding>();
            paths = 0;

            Dictionary<string, object> root;
            try
            {
                root = Json.Object(Json.Parse(json));
            }
            catch
            {
                return findings;
            }
            if (root == null)
            {
                return findings;
            }

            object[] results = Json.Array(root.ContainsKey("results") ? root["results"] : null);
            if (results == null)
            {
                return findings;
            }

            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (object item in results)
            {
                Dictionary<string, object> row = Json.Object(item);
                if (row == null)
                {
                    continue;
                }

                string url = Json.Str(row, "url");
                string word = "";
                Dictionary<string, object> input = Json.Object(row.ContainsKey("input") ? row["input"] : null);
                if (input != null && input.ContainsKey("FUZZ"))
                {
                    word = Convert.ToString(input["FUZZ"]);
                }
                if (string.IsNullOrEmpty(word))
                {
                    word = WordFromUrl(url);
                }
                if (string.IsNullOrEmpty(url))
                {
                    url = JoinUrl(rootUrl, word);
                }
                if (string.IsNullOrEmpty(word) && string.IsNullOrEmpty(url))
                {
                    continue;
                }

                string key = "ffuf:" + word.ToLowerInvariant();
                if (seen.Contains(key))
                {
                    continue;
                }
                seen.Add(key);
                paths++;

                Finding finding = BuildFinding(word, url, Json.Int(row, "status"),
                    Json.Long(row, "length"), Json.Str(row, "redirectlocation"));
                if (finding != null)
                {
                    findings.Add(finding);
                }
                if (findings.Count >= MaxFindings)
                {
                    break;
                }
            }

            return findings;
        }

        private static Finding BuildFinding(string word, string url, int status, long length, string redirect)
        {
            string path = "/" + (word == null ? "" : word.TrimStart('/'));
            string lower = path.ToLowerInvariant();
            Risk risk = Risk.Info;
            string title = "Обнаружен скрытый путь: " + path;
            string description;
            string fix;

            if (status == 401 || status == 403)
            {
                risk = Risk.Low;
                title = "Путь существует, но доступ ограничен: " + path;
                description = "Сервер отвечает кодом " + status + ", то есть путь существует, но требует " +
                    "авторизации или запрещён правилом. Такие адреса полезны для проверки прав доступа.";
                fix = "Убедитесь, что ограничение доступа нельзя обойти сменой метода, регистра или " +
                    "заголовков. Для административных разделов используйте VPN и MFA.";
            }
            else if (IsSensitive(lower))
            {
                risk = Risk.High;
                title = "Открыт чувствительный файл или путь: " + path;
                description = "Путь доступен без авторизации и относится к резервным копиям, конфигурации, " +
                    "служебным файлам или репозиторию. Такие файлы часто содержат пароли, ключи и структуру БД.";
                fix = "Удалите файл из веб-корня или закройте доступ на уровне веб-сервера. " +
                    "Храните резервные копии и .env вне DocumentRoot, запретите отдачу служебных файлов.";
            }
            else if (IsAdmin(lower))
            {
                risk = Risk.Medium;
                title = "Открыта административная страница: " + path;
                description = "Административный или служебный интерфейс доступен из интернета. " +
                    "Это увеличивает поверхность атаки: подбор паролей, известные уязвимости панелей.";
                fix = "Ограничьте доступ по IP или VPN, включите MFA, смените стандартный путь и пароли, " +
                    "обновите панель до актуальной версии.";
            }
            else if (IsService(lower))
            {
                risk = Risk.Low;
                title = "Открыт служебный интерфейс: " + path;
                description = "Служебный адрес (API, документация, метрики, отладка) доступен без авторизации. " +
                    "Он может раскрывать структуру приложения и внутренние данные.";
                fix = "Закройте служебные адреса в production или ограничьте доступ по авторизации, " +
                    "IP и отдельному порту.";
            }
            else
            {
                description = "Путь существует и отвечает без авторизации. Проверьте, должен ли он быть публичным.";
                fix = "Если путь не нужен публично, закройте его в конфигурации веб-сервера или приложения.";
            }

            Finding finding = new Finding();
            finding.Key = "ffuf:" + (word == null ? "" : word.Trim().ToLowerInvariant());
            finding.Id = "ffuf-" + ((word + "|" + status).GetHashCode() & 0x7fffffff).ToString();
            finding.Title = title;
            finding.Risk = risk;
            finding.Confidence = status == 200 || status == 204 ? "Высокая" : "Средняя";
            finding.Url = url;
            finding.Method = "GET";
            finding.Source = "ffuf";
            finding.PluginId = "ffuf";
            finding.Description = description;
            finding.Solution = fix;
            finding.Fix = fix;
            finding.Verify = "Откройте " + url + " в браузере без авторизации и убедитесь, что содержимое " +
                "действительно доступно. Для закрытых путей проверьте обход через другой метод и регистр.";
            finding.Impact = risk == Risk.High
                ? "Утечка конфигурации, резервных копий или исходного кода может привести к доступу к данным и серверу."
                : (risk == Risk.Medium
                    ? "Административная панель повышает риск подбора паролей и эксплуатации известных уязвимостей."
                    : "Раскрытие служебных адресов помогает атакующему построить карту приложения.");
            finding.Evidence = "HTTP " + status + " · " + length + " байт · " + path +
                (string.IsNullOrEmpty(redirect) ? "" : " → " + redirect);
            finding.Urls.Add(url);
            return finding;
        }

        private static bool IsSensitive(string path)
        {
            string[] tokens = new string[]
            {
                ".git", ".svn", ".env", ".htpasswd", ".htaccess", "web.config", "phpinfo",
                "backup", "dump", "database", ".sql", ".zip", ".tar", ".gz", "id_rsa",
                "secret", "config", "server-status", "server-info", "actuator/env",
                "actuator/heapdump", "docker-compose", "dockerfile", "composer.json",
                "package.json", "logs", "private", "keys"
            };
            foreach (string token in tokens)
            {
                if (path.IndexOf(token, StringComparison.Ordinal) >= 0)
                {
                    return true;
                }
            }
            return false;
        }

        private static bool IsAdmin(string path)
        {
            string[] tokens = new string[]
            {
                "admin", "login", "dashboard", "panel", "console", "manager", "phpmyadmin",
                "pma", "adminer", "wp-admin", "wp-login", "jenkins", "gitlab", "grafana",
                "kibana", "prometheus", "solr", "elasticsearch", "jmx-console"
            };
            foreach (string token in tokens)
            {
                if (path.IndexOf(token, StringComparison.Ordinal) >= 0)
                {
                    return true;
                }
            }
            return false;
        }

        private static bool IsService(string path)
        {
            string[] tokens = new string[]
            {
                "api", "swagger", "openapi", "graphql", "api-docs", "debug", "metrics",
                "health", "status", "robots.txt", "sitemap.xml", "security.txt"
            };
            foreach (string token in tokens)
            {
                if (path.IndexOf(token, StringComparison.Ordinal) >= 0)
                {
                    return true;
                }
            }
            return false;
        }

        private static string WordFromUrl(string url)
        {
            try
            {
                Uri uri = new Uri(url);
                return uri.AbsolutePath.TrimStart('/');
            }
            catch
            {
                return "";
            }
        }

        private static string JoinUrl(string root, string word)
        {
            if (string.IsNullOrEmpty(root))
            {
                return word;
            }
            if (root.EndsWith("/", StringComparison.Ordinal))
            {
                return root + word;
            }
            return root + "/" + word;
        }

        private static void Report(IProgress<AuditProgress> progress, int percent, string message)
        {
            if (progress != null)
            {
                progress.Report(new AuditProgress("Ffuf", Math.Max(0, Math.Min(100, percent)), message));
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
