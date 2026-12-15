using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Text;

namespace ZapAudit
{
    public static class SelfTest
    {
        private static int _passed;
        private static int _failed;

        public static int Run()
        {
            _passed = 0;
            _failed = 0;

            Console.WriteLine("ZapAudit " + AppInfo.Version + " — самотест");
            Console.WriteLine("===================");
            Console.WriteLine();

            TestUrlNormalization();
            TestRiskParsing();
            TestKnowledgeBase();
            TestMerge();
            TestReportJson();
            TestReportHtml();
            TestIncludeRegex();
            TestConfigDefaults();
            TestNucleiParsing();
            TestNucleiMerge();
            TestNucleiLocator();
            TestK6Script();
            TestK6Summary();
            TestK6Live();
            TestK6Locator();
            TestTheme();
            TestFfufParsing();
            TestFfufLocator();
            TestSqlmapParsing();
            TestSqlmapLocator();
            TestSstiArithmetic();
            TestProbeAnalysis();
            TestPayloadSafety();
            TestProcessQuote();
            TestCaptureHelpers();
            TestPassiveXss();
            TestModulesAndExitCodes();
            TestScope();
            TestReportJsonFields();
            TestSarif();
            TestBatchParsing();
            TestBatchFiles();
            TestBatchReport();

            Console.WriteLine();
            Console.WriteLine("Пройдено: " + _passed + ", провалено: " + _failed);
            return _failed == 0 ? 0 : 1;
        }

        private static void TestUrlNormalization()
        {
            string url;
            string error;

            Check("URL: пустой ввод отклонён",
                !UrlTools.TryNormalize("", out url, out error) && error.Length > 0);

            Check("URL: ftp отклонён",
                !UrlTools.TryNormalize("ftp://example.com/file", out url, out error));

            Check("URL: логин/пароль в URL отклонены",
                !UrlTools.TryNormalize("https://user:pass@example.com/", out url, out error));

            Check("URL: схема добавляется автоматически",
                UrlTools.TryNormalize("example.com", out url, out error) && url == "https://example.com/");

            Check("URL: fragment отбрасывается",
                UrlTools.TryNormalize("https://example.com/a#part", out url, out error) &&
                url == "https://example.com/a");

            Check("URL: порт сохраняется",
                UrlTools.TryNormalize("http://example.com:8080/app", out url, out error) &&
                url == "http://example.com:8080/app");
        }

        private static void TestRiskParsing()
        {
            Check("Риск: High", KnowledgeBase.ParseRisk("High") == Risk.High);
            Check("Риск: Medium", KnowledgeBase.ParseRisk("Medium") == Risk.Medium);
            Check("Риск: Low", KnowledgeBase.ParseRisk("Low") == Risk.Low);
            Check("Риск: Informational", KnowledgeBase.ParseRisk("Informational") == Risk.Info);
            Check("Риск: пустое значение", KnowledgeBase.ParseRisk("") == Risk.Info);
        }

        private static void TestKnowledgeBase()
        {
            Dictionary<string, object> alert = new Dictionary<string, object>();
            alert["pluginId"] = "40018";
            alert["alert"] = "SQL Injection";
            alert["risk"] = "High";
            alert["confidence"] = "Medium";
            alert["url"] = "https://example.com/item?id=1";
            alert["method"] = "GET";
            alert["param"] = "id";
            alert["attack"] = "1' OR '1'='1";
            alert["evidence"] = "SQL syntax error";
            alert["cweid"] = "89";
            alert["wascid"] = "19";
            alert["description"] = "SQL injection may be possible.";
            alert["solution"] = "Use prepared statements.";
            alert["reference"] = "https://owasp.org/www-community/attacks/SQL_Injection";

            Finding finding = KnowledgeBase.FromZap(alert);
            Check("ZAP: риск High разобран", finding.Risk == Risk.High);
            Check("ZAP: заголовок переведён", finding.Title.IndexOf("SQL-инъекция", StringComparison.OrdinalIgnoreCase) >= 0);
            Check("ZAP: сценарий проверки заполнен", !string.IsNullOrEmpty(finding.Verify));
            Check("ZAP: влияние заполнено", !string.IsNullOrEmpty(finding.Impact));
            Check("ZAP: исправление заполнено", !string.IsNullOrEmpty(finding.Fix));
            Check("ZAP: CWE-ссылка добавлена", finding.Links.Exists(delegate(string s)
            {
                return s.IndexOf("cwe.mitre.org/data/definitions/89.html", StringComparison.OrdinalIgnoreCase) >= 0;
            }));
            Check("ZAP: ключ не пустой", !string.IsNullOrEmpty(finding.Key));
        }

        private static void TestMerge()
        {
            Finding pre = new Finding();
            pre.Key = "xfo";
            pre.Title = "Нет защиты от встраивания в iframe";
            pre.Risk = Risk.Medium;
            pre.Source = "Предварительная проверка";

            Dictionary<string, object> alert = new Dictionary<string, object>();
            alert["pluginId"] = "10020";
            alert["alert"] = "Missing Anti-clickjacking Header";
            alert["risk"] = "Medium";
            alert["url"] = "https://example.com/";
            alert["description"] = "No X-Frame-Options.";
            alert["solution"] = "Add X-Frame-Options.";

            Finding zap = KnowledgeBase.FromZap(alert);
            List<Finding> merged = KnowledgeBase.Merge(
                new List<Finding>(new Finding[] { pre }), new List<Finding>(new Finding[] { zap }));

            Check("Слияние: дубль предпроверки убран", merged.Count == 1);
            Check("Слияние: осталась находка ZAP", merged.Count == 1 && merged[0].Source == "OWASP ZAP");

            Dictionary<string, object> first = new Dictionary<string, object>();
            first["pluginId"] = "40018";
            first["alert"] = "SQL Injection";
            first["risk"] = "High";
            first["url"] = "https://example.com/a?id=1";
            first["param"] = "id";
            first["description"] = "SQL.";
            first["solution"] = "Fix.";

            Dictionary<string, object> second = new Dictionary<string, object>();
            second["pluginId"] = "40018";
            second["alert"] = "SQL Injection";
            second["risk"] = "High";
            second["url"] = "https://example.com/b?id=2";
            second["param"] = "id";
            second["description"] = "SQL.";
            second["solution"] = "Fix.";

            List<Finding> grouped = KnowledgeBase.Merge(
                new List<Finding>(),
                new List<Finding>(new Finding[]
                {
                    KnowledgeBase.FromZap(first),
                    KnowledgeBase.FromZap(second)
                }));

            Check("Слияние: одинаковые находки сгруппированы", grouped.Count == 1);
            Check("Слияние: два адреса в группе", grouped.Count == 1 && grouped[0].Urls.Count == 2);
            Check("Слияние: счётчик срабатываний", grouped.Count == 1 && grouped[0].Occurrences == 2);
        }

        private static void TestReportJson()
        {
            ScanResult result = SampleResult();
            string json = Report.BuildJson(result).Trim();

            Check("JSON: начинается с {", json.StartsWith("{"));
            Check("JSON: заканчивается }", json.EndsWith("}"));

            bool parsed = false;
            int findingCount = -1;
            try
            {
                Dictionary<string, object> root = Json.Object(Json.Parse(json));
                parsed = root != null;
                object[] findings = Json.Array(root["findings"]);
                findingCount = findings == null ? 0 : findings.Length;
            }
            catch
            {
                parsed = false;
            }

            Check("JSON: разбирается парсером", parsed);
            Check("JSON: одна находка", findingCount == 1);

            string path = Path.Combine(Path.GetTempPath(), "zapaudit-selftest.json");
            Report.SaveJson(result, path);
            bool exists = File.Exists(path) && new FileInfo(path).Length > 100;
            Check("JSON: файл сохранён", exists);
            try { File.Delete(path); } catch { }
        }

        private static void TestReportHtml()
        {
            ScanResult result = SampleResult();
            string html = Report.BuildHtml(result);

            Check("HTML: есть DOCTYPE", html.StartsWith("<!DOCTYPE html>"));
            Check("HTML: заголовок экранирован", html.IndexOf("&lt;script&gt;", StringComparison.OrdinalIgnoreCase) >= 0);
            Check("HTML: нет сырого тега из данных", html.IndexOf("<script>alert", StringComparison.OrdinalIgnoreCase) < 0);
            Check("HTML: есть раздел исправления", html.IndexOf("Как исправить", StringComparison.OrdinalIgnoreCase) >= 0);
        }

        private static void TestIncludeRegex()
        {
            // Same expression as AuditEngine.BuildInclude, checked without reflection.
            string host = "example.com";
            string regex = "(?i)^https?://" + System.Text.RegularExpressions.Regex.Escape(host) + "(:\\d+)?/.*$";

            Check("Контекст: свой адрес разрешён",
                System.Text.RegularExpressions.Regex.IsMatch("https://example.com/page", regex));
            Check("Контекст: похожий домен отклонён",
                !System.Text.RegularExpressions.Regex.IsMatch("https://example.com.evil.org/", regex));
            Check("Контекст: порт разрешён",
                System.Text.RegularExpressions.Regex.IsMatch("http://example.com:8080/a", regex));
        }

        private static void TestConfigDefaults()
        {
            AppConfig config = new AppConfig();
            Check("Настройки: порт по умолчанию", config.ZapPort == 8090);
            Check("Настройки: таймаут по умолчанию", config.ActiveTimeoutMinutes == 12);
            Check("Настройки: геоданные включены", config.InternetEnrichment);
            Check("Настройки: Nuclei включён по умолчанию", config.NucleiEnabled);
            Check("Настройки: таймаут Nuclei", config.NucleiTimeoutMinutes == 12);
            Check("Настройки: скорость нагрузки", config.LoadRate == 20);
            Check("Настройки: длительность нагрузки", config.LoadDurationSeconds == 30);
            Check("Настройки: ffuf выключен по умолчанию", !config.FfufEnabled);
            Check("Настройки: sqlmap выключен по умолчанию", !config.SqlmapEnabled);
            Check("Настройки: таймаут sqlmap", config.SqlmapTimeoutMinutes == 10);
            Check("Настройки: запись трафика выключена", !config.PcapEnabled);
            Check("Настройки: tshark не задан", config.TsharkPath == "");
            Check("Настройки: пассивный XSS включён", config.PassiveXss);
        }

        private static void TestNucleiParsing()
        {
            string header = "{\"template-id\":\"http-missing-security-headers\",\"matcher-name\":\"x-frame-options\"," +
                "\"info\":{\"name\":\"HTTP Missing Security Headers\",\"severity\":\"info\"," +
                "\"description\":\"Missing header.\",\"remediation\":\"Add the header.\"," +
                "\"classification\":{\"cwe-id\":[\"cwe-693\"]}}," +
                "\"matched-at\":\"https://example.com/\",\"curl-command\":\"curl -X GET https://example.com/\"}";

            Finding finding = NucleiScanner.FromJson(header);
            Check("Nuclei: строка разобрана", finding != null);
            Check("Nuclei: заголовок переведён", finding != null &&
                finding.Title == "Нет защиты от встраивания в iframe");
            Check("Nuclei: общий ключ с предпроверкой", finding != null && finding.Key == "xfo");
            Check("Nuclei: источник указан", finding != null && finding.Source == "Nuclei");
            Check("Nuclei: CWE разобран", finding != null && finding.CweId == "693");
            Check("Nuclei: рекомендация заполнена", finding != null && finding.Fix.Length > 0);

            string critical = "{\"template-id\":\"CVE-2024-1234\",\"info\":{\"name\":\"Example RCE\"," +
                "\"severity\":\"critical\",\"description\":\"Remote code execution.\"," +
                "\"remediation\":\"Upgrade the component.\"," +
                "\"reference\":[\"https://example.com/advisory\"]," +
                "\"classification\":{\"cve-id\":[\"CVE-2024-1234\"],\"cwe-id\":[\"cwe-78\"]}}," +
                "\"matched-at\":\"https://example.com/x\",\"curl-command\":\"curl -X POST https://example.com/x\"}";
            Finding rce = NucleiScanner.FromJson(critical);
            Check("Nuclei: critical = High", rce != null && rce.Risk == Risk.High);
            Check("Nuclei: метод из curl", rce != null && rce.Method == "POST");
            Check("Nuclei: CVE в описании", rce != null &&
                rce.Description.IndexOf("CVE-2024-1234", StringComparison.OrdinalIgnoreCase) >= 0);
            Check("Nuclei: ссылка на CWE", rce != null && rce.Links.Exists(delegate(string s)
            {
                return s.IndexOf("cwe.mitre.org/data/definitions/78.html", StringComparison.OrdinalIgnoreCase) >= 0;
            }));
            Check("Nuclei: битая строка отклонена", NucleiScanner.FromJson("{not json") == null);
        }

        private static void TestNucleiMerge()
        {
            Finding primary = new Finding();
            primary.Key = "xfo";
            primary.Title = "Нет защиты от встраивания в iframe";
            primary.Risk = Risk.Medium;
            primary.Source = "Предпроверка";
            primary.Urls.Add("https://example.com/");
            primary.Occurrences = 1;

            Finding extra = new Finding();
            extra.Key = "xfo";
            extra.Title = "Nuclei header";
            extra.Risk = Risk.Low;
            extra.Source = "Nuclei";
            extra.Urls.Add("https://example.com/page");
            extra.Occurrences = 1;

            List<Finding> merged = KnowledgeBase.AddSecondary(
                new List<Finding>(new Finding[] { primary }),
                new List<Finding>(new Finding[] { extra }));

            Check("Nuclei-слияние: без дубля", merged.Count == 1);
            Check("Nuclei-слияние: оба адреса", merged.Count == 1 && merged[0].Urls.Count == 2);
            Check("Nuclei-слияние: основной источник сохранён", merged.Count == 1 && merged[0].Source == "Предпроверка");
            Check("Nuclei-слияние: риск не понижен", merged.Count == 1 && merged[0].Risk == Risk.Medium);

            Finding unique = new Finding();
            unique.Key = "nuclei-robots-txt";
            unique.Title = "robots.txt";
            unique.Source = "Nuclei";
            List<Finding> added = KnowledgeBase.AddSecondary(
                new List<Finding>(new Finding[] { primary }),
                new List<Finding>(new Finding[] { unique }));
            Check("Nuclei-слияние: новая находка добавлена", added.Count == 2);
        }

        private static void TestNucleiLocator()
        {
            string dir = Path.Combine(Path.GetTempPath(), "zapaudit-nuclei-locator");
            string exe = Path.Combine(dir, "nuclei.exe");
            try
            {
                Directory.CreateDirectory(dir);
                File.WriteAllText(exe, "");
                Check("Nuclei: явный путь к exe найден", NucleiLocator.FindExecutable(exe) == exe);
                Check("Nuclei: путь к папке найден", NucleiLocator.FindExecutable(dir) == exe);
            }
            catch
            {
                Check("Nuclei: явный путь к exe найден", false);
                Check("Nuclei: путь к папке найден", false);
            }
            finally
            {
                try { if (File.Exists(exe)) File.Delete(exe); } catch { }
                try { if (Directory.Exists(dir)) Directory.Delete(dir, true); } catch { }
            }
        }

        private static ScanResult SampleResult()
        {
            ScanResult result = new ScanResult();
            result.InputUrl = "https://example.com/";
            result.Started = new DateTime(2026, 1, 2, 10, 0, 0);
            result.Finished = new DateTime(2026, 1, 2, 10, 5, 0);
            result.ZapVersion = "2.17.1";
            result.ActiveScan = false;
            result.PagesFound = 12;

            TargetInfo target = new TargetInfo();
            target.InputUrl = "https://example.com/";
            target.Host = "example.com";
            target.FinalUrl = "https://example.com/";
            target.StatusCode = 200;
            target.IsHttps = true;
            target.Server = "nginx/1.24.0";
            target.PageTitle = "Example <script>alert(1)</script>";
            target.Technologies.Add("nginx");
            result.Target = target;

            Finding finding = new Finding();
            finding.Id = "test-1";
            finding.Key = "sql";
            finding.Title = "SQL-инъекция";
            finding.Risk = Risk.High;
            finding.Confidence = "Высокая";
            finding.Source = "OWASP ZAP";
            finding.Url = "https://example.com/item?id=1";
            finding.Param = "id";
            finding.Description = "Параметр подставляется в SQL.";
            finding.Verify = "Отправить тестовый ввод на стенде.";
            finding.Impact = "Чтение данных БД.";
            finding.Fix = "Параметризованные запросы.";
            finding.CweId = "89";
            finding.Links.Add("https://owasp.org/");
            result.Findings.Add(finding);
            return result;
        }

        private static void TestK6Script()
        {
            LoadTestOptions options = new LoadTestOptions();
            options.Url = "https://example.com/item?id=1'quote";
            options.Rate = 25;
            options.DurationSeconds = 60;
            options.MaxVus = 100;

            string script = LoadTestRunner.BuildScript(options);
            Check("k6: сценарий создан", script.IndexOf("constant-arrival-rate", StringComparison.Ordinal) >= 0);
            Check("k6: скорость в сценарии", script.IndexOf("rate: 25,", StringComparison.Ordinal) >= 0);
            Check("k6: длительность в сценарии", script.IndexOf("duration: '60s'", StringComparison.Ordinal) >= 0);
            Check("k6: апостроф в URL экранирован", script.IndexOf("1\\'quote", StringComparison.Ordinal) >= 0);
            Check("k6: без прокси и смены IP", script.IndexOf("proxy", StringComparison.OrdinalIgnoreCase) < 0);

            bool rejected = false;
            try
            {
                options.Rate = LoadTestRunner.MaxRate + 1;
                LoadTestRunner.Validate(options);
            }
            catch
            {
                rejected = true;
            }
            Check("k6: скорость выше лимита отклонена", rejected);

            rejected = false;
            try
            {
                options.Rate = 20;
                options.DurationSeconds = LoadTestRunner.MaxDurationSeconds + 1;
                LoadTestRunner.Validate(options);
            }
            catch
            {
                rejected = true;
            }
            Check("k6: длительность выше лимита отклонена", rejected);
        }

        private static void TestK6Summary()
        {
            string json = "{\"metrics\":{" +
                "\"http_reqs\":{\"count\":120,\"rate\":19.8}," +
                "\"http_req_failed\":{\"value\":0.05,\"passes\":114,\"fails\":6}," +
                "\"http_req_duration\":{\"avg\":120.5,\"p(95)\":300.2,\"p(99)\":450.1,\"max\":900.7}," +
                "\"vus_max\":{\"value\":60}," +
                "\"data_sent\":{\"count\":4096,\"rate\":680}," +
                "\"data_received\":{\"count\":81920,\"rate\":13600}}}";

            LoadTestResult result = new LoadTestResult();
            LoadTestRunner.ParseSummary(json, result);
            Check("k6: запросы разобраны", result.Requests == 120);
            Check("k6: RPS разобран", Math.Abs(result.RequestsPerSecond - 19.8) < 0.01);
            Check("k6: ошибки разобраны", Math.Abs(result.FailedRate - 0.05) < 0.001);
            Check("k6: p95 разобран", Math.Abs(result.P95Ms - 300.2) < 0.01);
            Check("k6: p99 разобран", Math.Abs(result.P99Ms - 450.1) < 0.01);
            Check("k6: виртуальные пользователи", result.VusMax == 60);
            Check("k6: отправлено байт", result.DataSent == 4096);
            Check("k6: получено байт", result.DataReceived == 81920);
            Check("k6: ошибки парсинга нет", string.IsNullOrEmpty(result.Error));
        }

        private static void TestK6Live()
        {
            K6LiveStats stats = new K6LiveStats();
            string point = "{\"metric\":\"http_reqs\",\"type\":\"Point\",\"data\":{\"time\":\"t\",\"value\":1}}";
            K6LiveReader.Consume(point, stats);
            K6LiveReader.Consume(point, stats);
            K6LiveReader.Consume("{\"metric\":\"http_req_failed\",\"type\":\"Point\",\"data\":{\"value\":1}}", stats);
            K6LiveReader.Consume("{\"metric\":\"http_req_failed\",\"type\":\"Point\",\"data\":{\"value\":0}}", stats);
            K6LiveReader.Consume("{\"metric\":\"http_req_duration\",\"type\":\"Point\",\"data\":{\"value\":100}}", stats);
            K6LiveReader.Consume("{\"metric\":\"http_req_duration\",\"type\":\"Point\",\"data\":{\"value\":200}}", stats);
            K6LiveReader.Consume("{\"metric\":\"http_req_duration\",\"type\":\"Point\",\"data\":{\"value\":300}}", stats);
            K6LiveReader.Consume("{\"metric\":\"vus\",\"type\":\"Point\",\"data\":{\"value\":12}}", stats);
            K6LiveReader.Consume("{\"metric\":\"data_sent\",\"type\":\"Point\",\"data\":{\"value\":1000}}", stats);
            K6LiveReader.Consume("{\"metric\":\"data_received\",\"type\":\"Point\",\"data\":{\"value\":2000}}", stats);
            K6LiveReader.Consume("{\"metric\":\"http_reqs\",\"type\":\"Metric\",\"data\":{\"value\":99}}", stats);
            K6LiveReader.Consume("не json", stats);

            Check("k6 live: запросы", stats.Requests == 2);
            Check("k6 live: ошибки", stats.Failed == 1);
            Check("k6 live: доля ошибок", Math.Abs(stats.FailedRate - 0.5) < 0.001);
            Check("k6 live: среднее время", Math.Abs(stats.AverageMs - 200) < 0.01);
            Check("k6 live: p95", Math.Abs(stats.Percentile(95) - 300) < 0.01);
            Check("k6 live: VUs", stats.Vus == 12);
            Check("k6 live: трафик", stats.DataSent == 1000 && stats.DataReceived == 2000);
            Check("k6 live: не-Point строки пропущены", stats.Requests == 2);
            Check("k6: байты форматируются", Fmt.Bytes(900) == "900 Б" &&
                Fmt.Bytes(2L * 1024 * 1024).IndexOf("МБ", StringComparison.Ordinal) > 0);
        }

        private static void TestTheme()
        {
            ThemeMode original = Theme.Mode;
            Theme.SetMode(ThemeMode.Dark);
            System.Drawing.Color darkBg = Theme.Bg;
            Theme.SetMode(ThemeMode.Light);
            Check("Тема: светлая включена", !Theme.IsDark);
            Check("Тема: фон светлый", Theme.Bg.GetBrightness() > 0.8F);
            Check("Тема: текст контрастный", Theme.Text.GetBrightness() < 0.35F);
            Check("Тема: цвет фона перекрашен", Theme.RemapColor(darkBg) == Theme.Bg);
            Check("Тема: акцент отличается от фона", Theme.Accent != Theme.Bg);
            Theme.SetMode(ThemeMode.Dark);
            Check("Тема: тёмная возвращается", Theme.IsDark);
            if (original != Theme.Mode)
            {
                Theme.SetMode(original);
            }
        }

        private static void TestK6Locator()
        {
            string dir = Path.Combine(Path.GetTempPath(), "zapaudit-k6-locator");
            string exe = Path.Combine(dir, "k6.exe");
            try
            {
                Directory.CreateDirectory(dir);
                File.WriteAllText(exe, "");
                Check("k6: явный путь к exe найден", K6Locator.FindExecutable(exe) == exe);
                Check("k6: путь к папке найден", K6Locator.FindExecutable(dir) == exe);
            }
            catch
            {
                Check("k6: явный путь к exe найден", false);
                Check("k6: путь к папке найден", false);
            }
            finally
            {
                try { if (File.Exists(exe)) File.Delete(exe); } catch { }
                try { if (Directory.Exists(dir)) Directory.Delete(dir, true); } catch { }
            }
        }

        private static void TestFfufParsing()
        {
            string json = "{\"results\":[" +
                "{\"input\":{\"FUZZ\":\".env\"},\"status\":200,\"length\":120,\"url\":\"https://example.com/.env\"}," +
                "{\"input\":{\"FUZZ\":\"login\"},\"status\":200,\"length\":44,\"url\":\"https://example.com/login\"}," +
                "{\"input\":{\"FUZZ\":\"api\"},\"status\":200,\"length\":19,\"url\":\"https://example.com/api\"}," +
                "{\"input\":{\"FUZZ\":\"admin\"},\"status\":403,\"length\":0,\"url\":\"https://example.com/admin\"}," +
                "{\"input\":{\"FUZZ\":\"page\"},\"status\":200,\"length\":10,\"url\":\"https://example.com/page\"}" +
                "]}";

            int paths;
            List<Finding> findings = FfufScanner.ParseResults(json, "https://example.com/", out paths);
            Check("ffuf: все пути разобраны", paths == 5 && findings.Count == 5);
            Check("ffuf: .env = High", findings[0].Risk == Risk.High);
            Check("ffuf: login = Medium", findings[1].Risk == Risk.Medium);
            Check("ffuf: api = Low", findings[2].Risk == Risk.Low);
            Check("ffuf: 403 = Low и отдельный заголовок", findings[3].Risk == Risk.Low &&
                findings[3].Title.IndexOf("ограничен", StringComparison.OrdinalIgnoreCase) >= 0);
            Check("ffuf: источник указан", findings[0].Source == "ffuf");
            Check("ffuf: доказательство с кодом", findings[0].Evidence.IndexOf("HTTP 200") >= 0);
            Check("ffuf: исправление заполнено", findings[0].Fix.Length > 0);

            List<Finding> empty = FfufScanner.ParseResults("{}", "https://example.com/", out paths);
            Check("ffuf: пустой ответ не падает", empty.Count == 0 && paths == 0);
        }

        private static void TestFfufLocator()
        {
            string dir = Path.Combine(Path.GetTempPath(), "zapaudit-ffuf-locator");
            string exe = Path.Combine(dir, "ffuf.exe");
            string list = Path.Combine(dir, "common.txt");
            try
            {
                Directory.CreateDirectory(dir);
                File.WriteAllText(exe, "");
                File.WriteAllText(list, "admin\n");
                Check("ffuf: явный путь к exe найден", FfufLocator.FindExecutable(exe) == exe);
                Check("ffuf: путь к папке найден", FfufLocator.FindExecutable(dir) == exe);
                Check("ffuf: словарь найден", FfufLocator.FindWordlist(list) == list);
            }
            catch
            {
                Check("ffuf: явный путь к exe найден", false);
                Check("ffuf: путь к папке найден", false);
                Check("ffuf: словарь найден", false);
            }
            finally
            {
                try { if (File.Exists(exe)) File.Delete(exe); } catch { }
                try { if (File.Exists(list)) File.Delete(list); } catch { }
                try { if (Directory.Exists(dir)) Directory.Delete(dir, true); } catch { }
            }
        }

        private static void TestSqlmapParsing()
        {
            string output =
                "[INFO] testing connection to the target URL\n" +
                "sqlmap identified the following injection point(s) with a total of 18 HTTP(s) requests:\n" +
                "---\n" +
                "Parameter: id (GET)\n" +
                "    Type: boolean-based blind\n" +
                "    Title: AND boolean-based blind - WHERE or HAVING clause\n" +
                "    Payload: id=1 AND 1=1\n" +
                "---\n" +
                "[INFO] the back-end DBMS is MySQL\n" +
                "back-end DBMS: MySQL >= 5.0\n";

            Finding finding = SqlmapScanner.ParseOutput(output, "http://127.0.0.1:8099/item?id=1");
            Check("sqlmap: инъекция разобрана", finding != null);
            Check("sqlmap: параметр id", finding != null && finding.Param == "id");
            Check("sqlmap: метод GET", finding != null && finding.Method == "GET");
            Check("sqlmap: риск High", finding != null && finding.Risk == Risk.High);
            Check("sqlmap: общий ключ sqli", finding != null && finding.Key == "sqli");
            Check("sqlmap: CWE-89", finding != null && finding.CweId == "89");
            Check("sqlmap: тип в доказательстве", finding != null &&
                finding.Evidence.IndexOf("boolean-based", StringComparison.OrdinalIgnoreCase) >= 0);
            Check("sqlmap: payload в доказательстве", finding != null &&
                finding.Evidence.IndexOf("Payload", StringComparison.OrdinalIgnoreCase) >= 0);
            Check("sqlmap: исправление заполнено", finding != null && finding.Fix.Length > 0);

            Finding safe = SqlmapScanner.ParseOutput(
                "[INFO] all tested parameters do not appear to be injectable", "http://example.com/?id=1");
            Check("sqlmap: отсутствие инъекции не даёт находку", safe == null);
        }

        private static void TestSqlmapLocator()
        {
            string dir = Path.Combine(Path.GetTempPath(), "zapaudit-sqlmap-locator");
            string python = Path.Combine(dir, "python.exe");
            string script = Path.Combine(dir, "sqlmap.py");
            try
            {
                Directory.CreateDirectory(dir);
                File.WriteAllText(python, "");
                File.WriteAllText(script, "");
                Check("sqlmap: python найден", SqlmapLocator.FindPython(python) == python);
                Check("sqlmap: скрипт найден", SqlmapLocator.FindScript(script) == script);
                Check("sqlmap: связка доступна", SqlmapLocator.IsAvailable(python, script));
            }
            catch
            {
                Check("sqlmap: python найден", false);
                Check("sqlmap: скрипт найден", false);
                Check("sqlmap: связка доступна", false);
            }
            finally
            {
                try { if (File.Exists(python)) File.Delete(python); } catch { }
                try { if (File.Exists(script)) File.Delete(script); } catch { }
                try { if (Directory.Exists(dir)) Directory.Delete(dir, true); } catch { }
            }
        }

        private static void TestSstiArithmetic()
        {
            PayloadProbeEngine.SstiCheck fixedCheck = PayloadProbeEngine.SstiFor(7919, 7919);
            Check("SSTI: 7919*7919 = 62710561 (раньше ожидалось неверное 62711761)",
                fixedCheck.Product == "62710561");

            PayloadProbeEngine.SstiCheck random = PayloadProbeEngine.NewSstiCheck(new Random(42));
            string[] parts = random.Expression.Split('*');
            long a = long.Parse(parts[0]);
            long b = long.Parse(parts[1]);
            Check("SSTI: случайное выражение считается верно", (a * b).ToString() == random.Product);

            Finding hit = PayloadProbeEngine.Analyze("ssti", "http://127.0.0.1/t?name=x", "name",
                "{{" + random.Expression + "}}", 200, "", "Content-Type: text/html\r\n",
                "<p>Hello " + random.Product + "</p>", "<p>Hello x</p>", random.Product);
            Check("SSTI: вычисленное выражение = High", hit != null && hit.Risk == Risk.High);

            Finding baseline = PayloadProbeEngine.Analyze("ssti", "http://127.0.0.1/t?name=x", "name",
                "{{" + random.Expression + "}}", 200, "", "", "total " + random.Product,
                "total " + random.Product, random.Product);
            Check("SSTI: число уже было на странице — не находка", baseline == null);
        }

        private static void TestProbeAnalysis()
        {
            string url = "http://127.0.0.1/search?q=x";
            string payload = "<svg/onload=alert(1)>";
            string html = "Content-Type: text/html; charset=utf-8\r\n";

            Check("XSS: отражение в HTML найдено", PayloadProbeEngine.Analyze("xss", url, "q", payload, 200, "",
                html, "<div>" + payload + "</div>", "<div>x</div>", "") != null);
            Check("XSS: отражение в JSON не считается XSS", PayloadProbeEngine.Analyze("xss", url, "q", payload, 200, "",
                "Content-Type: application/json\r\n", "{\"q\":\"" + payload + "\"}", "", "") == null);
            Check("XSS: URL-кодированное отражение не находка", PayloadProbeEngine.Analyze("xss", url, "q", payload, 200, "",
                html, "<a href=\"/s?q=%3Csvg%2Fonload%3Dalert(1)%3E\">", "", "") == null);
            Check("XSS: HTML-кодированное отражение не находка", PayloadProbeEngine.Analyze("xss", url, "q", payload, 200, "",
                html, "&lt;svg/onload=alert(1)&gt;", "", "") == null);

            Check("CRLF: внедрённый заголовок найден", PayloadProbeEngine.Analyze("crlf", url, "q", "x", 302, "/",
                "Location: /x\r\nZapAudit-Probe: zapaudit\r\n", "", "", "") != null);
            Check("CRLF: маркер внутри Location — не CRLF", PayloadProbeEngine.Analyze("crlf", url, "q", "x", 302, "",
                "Location: /xZapAudit-Probe: zapaudit\r\n", "", "", "") == null);
            Check("CRLF: маркер в теле — не CRLF", PayloadProbeEngine.Analyze("crlf", url, "q", "x", 200, "",
                html, "x\r\nZapAudit-Probe: zapaudit", "", "") == null);

            Check("Traversal: /etc/passwd найден", PayloadProbeEngine.Analyze("traversal", url, "q", "../etc/passwd", 200, "",
                "", "root:x:0:0:root:/root:/bin/bash\n", "readme", "") != null);
            Check("Traversal: маркер был в базовом ответе — не находка", PayloadProbeEngine.Analyze("traversal", url, "q",
                "../etc/passwd", 200, "", "", "root:x:0:0:root:/root:/bin/bash\n", "root:x:0:0:root:/root:/bin/bash\n", "") == null);
            Check("Traversal: одно слово [fonts] — не находка", !PayloadProbeEngine.HasTraversalMarker("CSS [fonts] guide"));

            Check("SQL: ошибка MySQL найдена", PayloadProbeEngine.Analyze("sqli", url, "q", "'", 500, "", "",
                "You have an error in your SQL syntax near", "<p>ok</p>", "") != null);
            Check("SQL: текст ошибки уже был на странице — не находка", PayloadProbeEngine.Analyze("sqli", url, "q", "'", 200, "", "",
                "FAQ: you have an error in your SQL syntax", "FAQ: you have an error in your SQL syntax", "") == null);
            Check("SQL: PostgreSQL и error в разных строках — не находка",
                PayloadProbeEngine.SqlErrorSignature("Powered by PostgreSQL\n\n\nNo errors today") == "");
            Check("SQL: ORA-01756 распознан", PayloadProbeEngine.SqlErrorSignature("ORA-01756: quoted") != "");
            Check("SQL: слово flora-0 не Oracle", PayloadProbeEngine.SqlErrorSignature("flora-0 garden") == "");

            Check("Redirect: внешний Location", PayloadProbeEngine.IsOpenRedirectLocation("https://example.org/", "127.0.0.1"));
            Check("Redirect: //user@host распознан", PayloadProbeEngine.IsOpenRedirectLocation("//127.0.0.1@example.org/", "127.0.0.1"));
            Check("Redirect: относительный путь безопасен", !PayloadProbeEngine.IsOpenRedirectLocation("/home", "127.0.0.1"));
        }

        private static void TestPayloadSafety()
        {
            Check("Безопасность: SSTI из библиотеки не используется",
                !PayloadProbeEngine.IsSafeLibraryPayload("ssti", "{{7*7}}"));
            Check("Безопасность: SSTI с popen отклонён",
                !PayloadProbeEngine.IsSafeLibraryPayload("xss", "{{config.__class__.__init__.__globals__['os'].popen('id').read()}}"));
            Check("Безопасность: SQL из библиотеки не используется",
                !PayloadProbeEngine.IsSafeLibraryPayload("sqli", "' OR 1=1--"));
            Check("Безопасность: XSS alert разрешён",
                PayloadProbeEngine.IsSafeLibraryPayload("xss", "<script>alert(1)</script>"));
            Check("Безопасность: XSS с внешним скриптом отклонён",
                !PayloadProbeEngine.IsSafeLibraryPayload("xss", "<script src=//evil.example/x.js></script>"));
            Check("Безопасность: XSS с fetch/cookie отклонён",
                !PayloadProbeEngine.IsSafeLibraryPayload("xss", "<img src=x onerror=fetch('/a?'+document.cookie)>"));
            Check("Безопасность: traversal к /etc/passwd разрешён",
                PayloadProbeEngine.IsSafeLibraryPayload("traversal", "../../../../etc/passwd"));
            Check("Безопасность: traversal к /etc/shadow отклонён",
                !PayloadProbeEngine.IsSafeLibraryPayload("traversal", "../../../../etc/shadow"));
            Check("Безопасность: redirect на внешний хост разрешён",
                PayloadProbeEngine.IsSafeLibraryPayload("redirect", "https://example.org/"));
            Check("Безопасность: redirect на metadata отклонён",
                !PayloadProbeEngine.IsSafeLibraryPayload("redirect", "http://169.254.169.254/latest/"));
        }

        private static void TestProcessQuote()
        {
            Check("Аргументы: простое значение без кавычек", ProcessRunner.Quote("abc") == "abc");
            Check("Аргументы: пустое значение", ProcessRunner.Quote("") == "\"\"");
            Check("Аргументы: путь с пробелом",
                ProcessRunner.Quote("C:\\Program Files\\x") == "\"C:\\Program Files\\x\"");
            Check("Аргументы: завершающий \\ удваивается",
                ProcessRunner.Quote("C:\\Мои файлы\\") == "\"C:\\Мои файлы\\\\\"");
            Check("Аргументы: кавычка экранируется",
                ProcessRunner.Quote("a\"b") == "\"a\\\"b\"");
        }

        private static void TestCaptureHelpers()
        {
            Check("Wireshark: BPF по IP и порту",
                CaptureLocator.BuildFilter("127.0.0.1", 8099) == "host 127.0.0.1 and tcp port 8099");
            Check("Wireshark: BPF без порта",
                CaptureLocator.BuildFilter("example.com", 0) == "host example.com");
            Check("Wireshark: BPF отбрасывает мусор в хосте",
                CaptureLocator.BuildFilter("exa mple.com", 0) == "host example.com");
            Check("Wireshark: BPF без хоста пуст",
                CaptureLocator.BuildFilter("", 443) == "");

            string listing = "1. \\Device\\NPF_{AAA} (Ethernet)\n" +
                             "7. \\Device\\NPF_Loopback (Adapter for loopback traffic capture)\n";
            List<CaptureInterfaceInfo> interfaces = CaptureLocator.ParseInterfaces(listing);
            Check("Wireshark: разбор tshark -D", interfaces.Count == 2);
            Check("Wireshark: имя интерфейса",
                interfaces.Count == 2 && interfaces[1].Name == "Adapter for loopback traffic capture");
            Check("Wireshark: loopback выбирается для 127.0.0.1",
                interfaces.Count == 2 &&
                CaptureLocator.SelectInterface(interfaces, "127.0.0.1", "") == "\\Device\\NPF_Loopback");
            Check("Wireshark: явный интерфейс в приоритете",
                interfaces.Count == 2 &&
                CaptureLocator.SelectInterface(interfaces, "127.0.0.1", "Ethernet") == "\\Device\\NPF_{AAA}");
            Check("Wireshark: путь pcap с расширением pcapng",
                CaptureLocator.DefaultPath("127.0.0.1").EndsWith(".pcapng", StringComparison.OrdinalIgnoreCase));
        }

        private static void TestPassiveXss()
        {
            List<KeyValuePair<string, string>> pairs =
                PassiveXss.QueryPairs("http://example.com/search?q=hello+world&x=%3Cb%3E");
            Check("XSS: два параметра разобраны", pairs.Count == 2);
            Check("XSS: плюс декодирован в пробел",
                pairs.Count == 2 && pairs[0].Key == "q" && pairs[0].Value == "hello world");
            Check("XSS: %3C декодирован в <",
                pairs.Count == 2 && pairs[1].Value == "<b>");

            Check("XSS: разметка в значении распознана", PassiveXss.HasMarkup("<b>x</b>"));
            Check("XSS: обычное слово без разметки", !PassiveXss.HasMarkup("hello"));

            string body = "<html><body><h1>hello</h1></body></html>";
            int index = body.IndexOf("hello", StringComparison.Ordinal);
            Check("XSS: контекст text", PassiveXss.ContextOf(body, index) == "text");
            string script = "<html><script>var q = 'hello';</script></html>";
            Check("XSS: контекст script",
                PassiveXss.ContextOf(script, script.IndexOf("hello", StringComparison.Ordinal)) == "script");
            string tag = "<html><div data-q=hello></div></html>";
            Check("XSS: контекст tag",
                PassiveXss.ContextOf(tag, tag.IndexOf("hello", StringComparison.Ordinal)) == "tag");

            string headers = "Content-Type: text/html; charset=utf-8";
            List<Finding> markup = PassiveXss.AnalyzePage(
                "http://example.com/search?q=%3Cb%3Edemo%3C%2Fb%3E", headers,
                "<html><body><div><b>demo</b></div></body></html>");
            Check("XSS: разметка без экранирования — находка", markup.Count == 1);
            Check("XSS: разметка без экранирования — Medium",
                markup.Count == 1 && markup[0].Risk == Risk.Medium);
            Check("XSS: источник находки",
                markup.Count == 1 && markup[0].Source == "Пассивный XSS" &&
                markup[0].CweId == "CWE-79");

            List<Finding> encoded = PassiveXss.AnalyzePage(
                "http://example.com/search?q=%3Cb%3Edemo%3C%2Fb%3E", headers,
                "<html><body>&lt;b&gt;demo&lt;/b&gt;</body></html>");
            Check("XSS: экранированное отражение — не находка", encoded.Count == 0);

            List<Finding> plain = PassiveXss.AnalyzePage(
                "http://example.com/search?q=hello", headers, "<html><body>hello</body></html>");
            Check("XSS: обычное отражение — Info",
                plain.Count == 1 && plain[0].Risk == Risk.Info);

            List<Finding> json = PassiveXss.AnalyzePage(
                "http://example.com/api?q=%3Cb%3Edemo%3C%2Fb%3E", "Content-Type: application/json",
                "{\"q\":\"<b>demo</b>\"}");
            Check("XSS: не-HTML ответ пропускается", json.Count == 0);

            List<Finding> none = PassiveXss.AnalyzePage(
                "http://example.com/page", headers, "<html><body>нет параметров</body></html>");
            Check("XSS: без параметров находок нет", none.Count == 0);
        }

        private static void TestModulesAndExitCodes()
        {
            ScanResult result = new ScanResult();
            result.SetModule("nuclei", ModuleStatus.Ok, "");
            result.SetModule("ffuf", ModuleStatus.Missing, "ffuf.exe не найден");
            Check("Модули: проблемный модуль найден", result.ProblemModules().Count == 1);
            Check("Модули: --strict даёт код 4", CliMain.ExitCodeFor(result, null, true) == 4);
            Check("Модули: без --strict код 0", CliMain.ExitCodeFor(result, null, false) == 0);
            result.SetModule("ffuf", ModuleStatus.Ok, "");
            Check("Модули: статус перезаписывается", result.Modules.Count == 2 && result.ProblemModules().Count == 0);
            result.SetModule("sqlmap", ModuleStatus.Disabled, "");
            Check("Модули: отключённый модуль не ошибка", CliMain.ExitCodeFor(result, null, true) == 0);

            Finding high = new Finding();
            high.Risk = Risk.High;
            result.Findings.Add(high);
            Check("Коды: --fail-on high = 3", CliMain.ExitCodeFor(result, "high", true) == 3);
            result.Findings.Clear();
            result.Error = "ZAP не найден";
            Check("Коды: общая ошибка = 1", CliMain.ExitCodeFor(result, "high", false) == 1);
            Check("Коды: опечатка в --fail-on отклоняется", !CliMain.IsValidFailOn("hihg"));
            Check("Коды: High без учёта регистра", CliMain.IsValidFailOn("High"));
        }

        private static void TestScope()
        {
            Check("Область: свой хост", AuditEngine.UrlInScope("https://example.com/a", "example.com", false));
            Check("Область: example.com.evil.org отклонён",
                !AuditEngine.UrlInScope("https://example.com.evil.org/a", "example.com", false));
            Check("Область: поддомен без флага отклонён",
                !AuditEngine.UrlInScope("https://api.example.com/a", "example.com", false));
            Check("Область: поддомен с флагом разрешён",
                AuditEngine.UrlInScope("https://api.example.com/a", "example.com", true));
        }

        private static void TestReportJsonFields()
        {
            ScanResult result = new ScanResult();
            result.InputUrl = "https://example.com/";
            result.Started = DateTime.Now;
            result.Finished = DateTime.Now;
            result.SqlmapVersion = "1.10";
            result.PayloadsEntries = 25284;
            result.PayloadsCategories = 66;
            result.ProbeRequests = 42;
            result.ProbeUrls = 3;
            result.ProbeNote = "URL: 3";
            result.PcapVersion = "5.0.0";
            result.PcapPath = "C:\\captures\\audit.pcapng";
            result.PcapPackets = 65;
            result.XssUrls = 3;
            result.XssNote = "проверено URL: 3 · отражений: 2";
            result.PcapNote = "фильтр: host 127.0.0.1";
            result.SetModule("zap", ModuleStatus.Failed, "нет \"Java\"");
            result.SetModule("payloads", ModuleStatus.Ok, "");

            Dictionary<string, object> json = null;
            try
            {
                json = Json.Object(Json.Parse(Report.BuildJson(result)));
            }
            catch { }
            Check("JSON v2: разбирается", json != null);
            Check("JSON v2: schemaVersion = 2", json != null && Json.Int(json, "schemaVersion") == AppInfo.ReportSchema);
            Check("JSON v2: toolVersion", json != null && Json.Str(json, "toolVersion") == AppInfo.Version);
            Check("JSON v2: sqlmapVersion", json != null && Json.Str(json, "sqlmapVersion") == "1.10");
            Check("JSON v2: payloadsEntries", json != null && Json.Int(json, "payloadsEntries") == 25284);
            Check("JSON v2: payloadsCategories", json != null && Json.Int(json, "payloadsCategories") == 66);
            Check("JSON v2: probeRequests", json != null && Json.Int(json, "probeRequests") == 42);
            Check("JSON v2: probeUrls", json != null && Json.Int(json, "probeUrls") == 3);
            Check("JSON v2: pcapPath", json != null &&
                Json.Str(json, "pcapPath") == "C:\\captures\\audit.pcapng");
            Check("JSON v2: pcapPackets", json != null && Json.Int(json, "pcapPackets") == 65);
            Check("JSON v2: pcapVersion", json != null && Json.Str(json, "pcapVersion") == "5.0.0");
            Check("JSON v2: xssUrls", json != null && Json.Int(json, "xssUrls") == 3);
            Check("JSON v2: xssNote", json != null &&
                Json.Str(json, "xssNote") == "проверено URL: 3 · отражений: 2");
            object[] modules = json == null ? null : Json.Array(json.ContainsKey("modules") ? json["modules"] : null);
            Check("JSON v2: модули выгружены", modules != null && modules.Length == 2);
            Dictionary<string, object> zap = modules == null ? null : Json.Object(modules[0]);
            Check("JSON v2: статус и примечание с кавычками", zap != null &&
                Json.Str(zap, "status") == "failed" && Json.Str(zap, "note") == "нет \"Java\"");

            string html = Report.BuildHtml(result);
            Check("HTML: строка PayloadsAllTheThings", html.IndexOf("PayloadsAllTheThings", StringComparison.Ordinal) >= 0);
            Check("HTML: строка пассивного XSS", html.IndexOf("Пассивный XSS", StringComparison.Ordinal) >= 0);
            Check("HTML: таблица статусов модулей", html.IndexOf("Статус модулей", StringComparison.Ordinal) >= 0);
            Check("HTML: примечание модуля экранировано", html.IndexOf("нет &quot;Java&quot;", StringComparison.Ordinal) >= 0);
        }

        private static void TestSarif()
        {
            ScanResult result = new ScanResult();
            result.InputUrl = "https://example.com/";
            Finding high = new Finding();
            high.Key = "sqli";
            high.Title = "SQL-инъекция \"id\"";
            high.Risk = Risk.High;
            high.CweId = "89";
            high.Url = "https://example.com/item?id=1";
            high.Links.Add("https://cwe.mitre.org/data/definitions/89.html");
            Finding low = new Finding();
            low.Key = "xfo";
            low.Title = "Нет X-Frame-Options";
            low.Risk = Risk.Low;
            Finding again = new Finding();
            again.Key = "sqli";
            again.Title = "SQL-инъекция";
            again.Risk = Risk.High;
            again.Url = "https://example.com/item?id=2";
            result.Findings.Add(high);
            result.Findings.Add(low);
            result.Findings.Add(again);

            Dictionary<string, object> sarif = null;
            try
            {
                sarif = Json.Object(Json.Parse(Report.BuildSarif(result)));
            }
            catch { }
            Check("SARIF: разбирается", sarif != null);
            Check("SARIF: версия 2.1.0", sarif != null && Json.Str(sarif, "version") == "2.1.0");
            object[] runs = sarif == null ? null : Json.Array(sarif["runs"]);
            Dictionary<string, object> run = runs == null || runs.Length == 0 ? null : Json.Object(runs[0]);
            object[] results = run == null ? null : Json.Array(run["results"]);
            Check("SARIF: три результата", results != null && results.Length == 3);
            Dictionary<string, object> driver = run == null ? null :
                Json.Object(Json.Object(run["tool"])["driver"]);
            object[] rules = driver == null ? null : Json.Array(driver["rules"]);
            Check("SARIF: правила без дублей", rules != null && rules.Length == 2);
            Dictionary<string, object> first = results == null ? null : Json.Object(results[0]);
            Check("SARIF: High = error", first != null && Json.Str(first, "level") == "error");
            Check("SARIF: Low = note", Report.SarifLevel(Risk.Low) == "note");
        }

        private static void TestBatchParsing()
        {
            BatchParseResult parsed = BatchParser.ParseText(
                "edo.adm.uz\r\n" +
                "https://example.com/path\r\n" +
                "http://example.org:8080/app\r\n" +
                "edo.adm.uz\r\n" +
                "Почта: user@example.net\r\n" +
                "Файл: report.pdf\r\n" +
                "- test.uz/\r\n" +
                "127.0.0.1:8099\r\n");

            Check("Список: домен нормализован в https",
                HasBatchUrl(parsed, "https://edo.adm.uz/"));
            Check("Список: URL с путём сохранён",
                HasBatchUrl(parsed, "https://example.com/path"));
            Check("Список: порт сохранён",
                HasBatchUrl(parsed, "http://example.org:8080/app"));
            Check("Список: маркер списка обработан",
                HasBatchUrl(parsed, "https://test.uz/"));
            Check("Список: localhost с портом",
                HasBatchUrl(parsed, "https://127.0.0.1:8099/"));
            Check("Список: дубли удалены", parsed.Entries.Count == 5);
            Check("Список: e-mail не попал", !HasBatchHost(parsed, "example.net"));
            Check("Список: имя файла не попало", !HasBatchHost(parsed, "report.pdf"));

            string url;
            string error;
            Check("Список: edo.adm.uz → https://edo.adm.uz/",
                BatchParser.TryNormalizeEntry("edo.adm.uz", out url, out error) &&
                url == "https://edo.adm.uz/");
            Check("Список: ftp отклонён",
                !BatchParser.TryNormalizeEntry("ftp://example.com", out url, out error));
            Check("Список: фраза без адреса отклонена",
                !BatchParser.TryNormalizeEntry("просто текст", out url, out error));
            Check("Список: точка с запятой отделяет примечание",
                HasBatchUrl(BatchParser.ParseText("https://example.com/app;note"),
                    "https://example.com/app"));
            Check("Список: запятая отделяет примечание",
                HasBatchUrl(BatchParser.ParseText("https://example.com/app, note"),
                    "https://example.com/app"));
        }

        private static void TestBatchFiles()
        {
            string xlsx = Path.Combine(Path.GetTempPath(),
                "zapaudit-batch-" + Guid.NewGuid().ToString("N") + ".xlsx");
            try
            {
                using (ZipArchive zip = ZipFile.Open(xlsx, ZipArchiveMode.Create))
                {
                    WriteZipEntry(zip, "xl/sharedStrings.xml",
                        "<?xml version=\"1.0\"?><sst><si><t>edo.adm.uz</t></si>" +
                        "<si><t>https://example.com/</t></si></sst>");
                    WriteZipEntry(zip, "xl/worksheets/sheet1.xml",
                        "<worksheet><sheetData>" +
                        "<row r=\"1\"><c r=\"A1\" t=\"s\"><v>0</v></c></row>" +
                        "<row r=\"2\"><c r=\"A2\" t=\"s\"><v>1</v></c></row>" +
                        "</sheetData></worksheet>");
                }

                BatchParseResult parsed = BatchParser.ParseFile(xlsx);
                Check("Excel: два адреса", parsed.Entries.Count == 2);
                Check("Excel: домен нормализован",
                    HasBatchUrl(parsed, "https://edo.adm.uz/"));
                Check("Excel: источник с листом и строкой",
                    parsed.Entries.Count > 0 &&
                    parsed.Entries[0].Source.IndexOf("строка", StringComparison.OrdinalIgnoreCase) >= 0);
            }
            finally
            {
                try { File.Delete(xlsx); } catch { }
            }

            string docx = Path.Combine(Path.GetTempPath(),
                "zapaudit-batch-" + Guid.NewGuid().ToString("N") + ".docx");
            try
            {
                using (ZipArchive zip = ZipFile.Open(docx, ZipArchiveMode.Create))
                {
                    WriteZipEntry(zip, "word/document.xml",
                        "<w:document><w:body>" +
                        "<w:p><w:r><w:t>edo.adm.uz</w:t></w:r></w:p>" +
                        "<w:p><w:r><w:t>example.com</w:t></w:r></w:p>" +
                        "</w:body></w:document>");
                }

                BatchParseResult parsed = BatchParser.ParseFile(docx);
                Check("Word: два адреса", parsed.Entries.Count == 2);
                Check("Word: example.com распознан",
                    HasBatchUrl(parsed, "https://example.com/"));
            }
            finally
            {
                try { File.Delete(docx); } catch { }
            }

            string xls = Path.Combine(Path.GetTempPath(),
                "zapaudit-batch-" + Guid.NewGuid().ToString("N") + ".xls");
            try
            {
                // Старый .xls: заголовок OLE + строки в UTF-16LE и шум после них.
                using (MemoryStream stream = new MemoryStream())
                {
                    stream.Write(new byte[] { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 }, 0, 8);
                    byte[] body = Encoding.Unicode.GetBytes("edo.adm.uz\r\nhttps://legacy.example/\r\n");
                    stream.Write(body, 0, body.Length);
                    stream.Write(new byte[] { 0x80, 0xC4, 0x83, 0xE7, 0x00, 0x01, 0x02 }, 0, 7);
                    File.WriteAllBytes(xls, stream.ToArray());
                }

                BatchParseResult parsed = BatchParser.ParseFile(xls);
                Check("Старый Excel: адреса найдены", parsed.Entries.Count == 2);
                Check("Старый Excel: домен распознан",
                    HasBatchUrl(parsed, "https://edo.adm.uz/"));
                Check("Старый Excel: URL без мусора из двоичных данных",
                    HasBatchUrl(parsed, "https://legacy.example/"));
            }
            finally
            {
                try { File.Delete(xls); } catch { }
            }
        }

        private static void TestBatchReport()
        {
            BatchResult batch = new BatchResult();
            batch.Source = "list.xlsx";
            batch.Format = "Excel";
            batch.Started = DateTime.Now.AddMinutes(-2);
            batch.Finished = DateTime.Now;

            BatchItem low = new BatchItem();
            low.Url = "https://low.example/";
            low.Status = "ok";
            low.Order = 0;
            low.Started = batch.Started;
            low.Finished = batch.Finished;
            low.Result = new ScanResult();
            Finding lowFinding = new Finding();
            lowFinding.Risk = Risk.Low;
            lowFinding.Title = "Нет заголовка";
            low.Result.Findings.Add(lowFinding);

            BatchItem high = new BatchItem();
            high.Url = "https://high.example/";
            high.Status = "ok";
            high.Order = 1;
            high.Started = batch.Started;
            high.Finished = batch.Finished;
            high.Result = new ScanResult();
            Finding highFinding = new Finding();
            highFinding.Risk = Risk.High;
            highFinding.Title = "SQL-инъекция";
            highFinding.Url = "https://high.example/item?id=1";
            high.Result.Findings.Add(highFinding);
            TargetInfo target = new TargetInfo();
            target.StatusCode = 200;
            target.FinalUrl = high.Url;
            high.Result.Target = target;

            BatchItem failed = new BatchItem();
            failed.Url = "https://down.example/";
            failed.Status = "error";
            failed.Order = 2;
            failed.Error = "таймаут";
            failed.Started = batch.Started;
            failed.Finished = batch.Finished;

            batch.Items.Add(low);
            batch.Items.Add(high);
            batch.Items.Add(failed);

            Check("Список: сортировка по риску", batch.SortedItems()[0] == high);
            Check("Список: сайтов с высоким риском", batch.CountSites(Risk.High) == 1);
            Check("Список: ошибки посчитаны", batch.CountErrors() == 1);
            Check("Список: находки посчитаны", batch.TotalFindings == 2);

            Dictionary<string, object> json = null;
            try
            {
                json = Json.Object(Json.Parse(BatchReport.BuildJson(batch)));
            }
            catch { }
            Check("Список JSON: разбирается", json != null);
            Check("Список JSON: kind = batch", json != null && Json.Str(json, "kind") == "batch");
            Check("Список JSON: schemaVersion", json != null &&
                Json.Int(json, "schemaVersion") == AppInfo.ReportSchema);
            Dictionary<string, object> summary = json == null ? null : Json.Object(json["summary"]);
            Check("Список JSON: summary high", summary != null && Json.Int(summary, "high") == 1);
            Check("Список JSON: summary errors", summary != null && Json.Int(summary, "errors") == 1);
            object[] sites = json == null ? null : Json.Array(json["sites"]);
            Check("Список JSON: три сайта", sites != null && sites.Length == 3);
            Dictionary<string, object> first = sites == null || sites.Length == 0 ? null : Json.Object(sites[0]);
            Check("Список JSON: первый сайт — HIGH", first != null && Json.Str(first, "risk") == "HIGH");

            string html = BatchReport.BuildHtml(batch);
            Check("Список HTML: красная метка HIGH", html.IndexOf("tag HIGH", StringComparison.Ordinal) >= 0);
            Check("Список HTML: строка HIGH подсвечена", html.IndexOf("row-HIGH", StringComparison.Ordinal) >= 0);
            Check("Список HTML: ошибки видны", html.IndexOf("Ошибки", StringComparison.Ordinal) >= 0);
        }

        private static bool HasBatchUrl(BatchParseResult parsed, string url)
        {
            foreach (BatchEntry entry in parsed.Entries)
            {
                if (string.Equals(entry.Url, url, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            return false;
        }

        private static bool HasBatchHost(BatchParseResult parsed, string host)
        {
            foreach (BatchEntry entry in parsed.Entries)
            {
                Uri uri;
                if (Uri.TryCreate(entry.Url, UriKind.Absolute, out uri) &&
                    string.Equals(uri.Host, host, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            return false;
        }

        private static void WriteZipEntry(ZipArchive zip, string name, string text)
        {
            ZipArchiveEntry entry = zip.CreateEntry(name);
            using (Stream stream = entry.Open())
            using (StreamWriter writer = new StreamWriter(stream, new UTF8Encoding(false)))
            {
                writer.Write(text);
            }
        }

        private static void Check(string name, bool condition)
        {
            if (condition)
            {
                _passed++;
                Console.WriteLine("  [ OK ] " + name);
            }
            else
            {
                _failed++;
                Console.WriteLine("  [FAIL] " + name);
            }
        }
    }
}
