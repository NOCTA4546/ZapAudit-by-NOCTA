using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;

namespace ZapAudit
{
    public sealed class ConsoleProgress : IProgress<AuditProgress>
    {
        private int _lastPercent = -1;
        private string _lastStage = "";

        public void Report(AuditProgress value)
        {
            if (value == null)
            {
                return;
            }

            if (value.Stage != _lastStage || value.Percent != _lastPercent)
            {
                _lastStage = value.Stage;
                _lastPercent = value.Percent;
                Console.Write("\r");
                Console.Write(("[" + value.Percent.ToString().PadLeft(3) + "%] " + value.Stage).PadRight(26));
                Console.Write(Fmt.Clip(value.Message, 90).PadRight(92));
                if (value.Percent >= 100)
                {
                    Console.WriteLine();
                }
            }
        }
    }

    public sealed class LoadConsoleProgress : IProgress<LoadTestProgress>
    {
        private int _lastPercent = -1;
        private string _lastStage = "";

        public void Report(LoadTestProgress value)
        {
            if (value == null)
            {
                return;
            }

            if (value.Stage != _lastStage || value.Percent != _lastPercent)
            {
                _lastStage = value.Stage;
                _lastPercent = value.Percent;
                Console.Write("\r");
                Console.Write(("[" + value.Percent.ToString().PadLeft(3) + "%] " + value.Stage).PadRight(26));
                Console.Write(Fmt.Clip(value.Message, 90).PadRight(92));
                if (value.Percent >= 100)
                {
                    Console.WriteLine();
                }
            }
        }
    }

    public sealed class BatchConsoleProgress : IProgress<BatchProgress>
    {
        public void Report(BatchProgress value)
        {
            if (value == null)
            {
                return;
            }

            if (value.Done)
            {
                Console.WriteLine();
                Console.WriteLine("[" + (value.Index + 1) + "/" + value.Total + "] " + value.Url +
                                  " — " + value.Message);
                return;
            }

            string line = "[" + (value.Index + 1) + "/" + value.Total + "] " +
                          value.Percent.ToString().PadLeft(3) + "% " +
                          Fmt.Clip(value.Stage + " · " + value.Message, 80);
            Console.Write("\r" + line.PadRight(112));
        }
    }

    public static class CliMain
    {
        public static int Main(string[] args)
        {
            try
            {
                Console.OutputEncoding = Encoding.UTF8;
            }
            catch { }

            if (HasArg(args, "--selftest"))
            {
                return SelfTest.Run();
            }
            if (HasArg(args, "--version"))
            {
                Console.WriteLine("ZapAudit " + AppInfo.Version);
                return 0;
            }
            if (HasArg(args, "--check-zap"))
            {
                return CheckZap(args);
            }
            if (HasArg(args, "--check-nuclei"))
            {
                return CheckNuclei(args);
            }
            if (HasArg(args, "--check-k6"))
            {
                return CheckK6(args);
            }
            if (HasArg(args, "--check-ffuf"))
            {
                return CheckFfuf(args);
            }
            if (HasArg(args, "--check-sqlmap"))
            {
                return CheckSqlmap(args);
            }
            if (HasArg(args, "--check-payloads"))
            {
                return CheckPayloads(args);
            }
            if (HasArg(args, "--check-wireshark"))
            {
                return CheckWireshark(args);
            }
            if (HasArg(args, "--load-test"))
            {
                return RunLoadTest(args);
            }
            if (HasArg(args, "--batch"))
            {
                return RunBatch(args);
            }
            if (HasArg(args, "--scan"))
            {
                return RunScan(args);
            }

            Console.WriteLine("ZapAudit " + AppInfo.Version + " — проверка безопасности сервиса через OWASP ZAP");
            Console.WriteLine();
            Console.WriteLine("  --scan <url> --authorized [--active] [--out report.html] [--json report.json] [--sarif r.sarif]");
            Console.WriteLine("  --batch <файл> --authorized [--active] [--out list.html] [--json list.json]");
            Console.WriteLine("                              Excel, Word, TXT/CSV; домены нормализуются в https://");
            Console.WriteLine("  --load-test <url> --authorized [--rate 20] [--duration 30] [--load-out load.json]");
            Console.WriteLine("  --check-zap                 проверить установку ZAP");
            Console.WriteLine("  --check-nuclei              проверить nuclei.exe и шаблоны");
            Console.WriteLine("  --check-k6                  проверить k6.exe");
            Console.WriteLine("  --check-ffuf                проверить ffuf.exe и словарь");
            Console.WriteLine("  --check-sqlmap              проверить portable Python и sqlmap");
            Console.WriteLine("  --check-payloads            проверить библиотеку PayloadsAllTheThings");
            Console.WriteLine("  --check-wireshark           проверить Wireshark/tshark и интерфейсы");
            Console.WriteLine("  --payloads                  безопасные пробы по библиотеке при скане");
            Console.WriteLine("  --xss, --no-xss             пассивный XSS-сканер (анализ отражений)");
            Console.WriteLine("  --selftest                  проверить разбор URL, отчёт и базу знаний");
            Console.WriteLine();
            Console.WriteLine("  --timeout <мин>             лимит активного анализа (по умолчанию 12)");
            Console.WriteLine("  --no-geo                    не запрашивать геоданные по IP");
            Console.WriteLine("  --cve                       подтянуть кандидаты CVE из NVD по баннерам");
            Console.WriteLine("  --no-nuclei                 не запускать дополнительный сканер Nuclei");
            Console.WriteLine("  --nuclei-path <exe>         путь к nuclei.exe (иначе tools\\nuclei.exe или PATH)");
            Console.WriteLine("  --nuclei-timeout <мин>      лимит Nuclei (по умолчанию 12)");
            Console.WriteLine("  --ffuf                      искать скрытые пути через ffuf");
            Console.WriteLine("  --ffuf-path <exe>           путь к ffuf.exe (иначе tools\\ffuf.exe)");
            Console.WriteLine("  --wordlist <файл>           словарь путей для ffuf");
            Console.WriteLine("  --sqlmap                    проверять SQL-инъекции (только обнаружение)");
            Console.WriteLine("  --sqlmap-timeout <мин>      лимит sqlmap на один URL (2–30)");
            Console.WriteLine("  --sqlmap-python <exe>       portable python.exe для sqlmap");
            Console.WriteLine("  --sqlmap-script <py>        путь к sqlmap.py");
            Console.WriteLine("  --payloads-dir <папка>      папка PayloadsAllTheThings (иначе tools\\payloads)");
            Console.WriteLine("  --probe-limit <n>           payload'ов на категорию для проб (1–5)");
            Console.WriteLine("  --probe-timeout <сек>       таймаут одной пробы (3–30)");
            Console.WriteLine("  --pcap [файл]               записать трафик проверки в .pcapng (Wireshark)");
            Console.WriteLine("  --no-pcap                   не записывать трафик");
            Console.WriteLine("  --tshark-path <exe>         путь к tshark.exe (иначе автопоиск)");
            Console.WriteLine("  --capture-interface <id>    интерфейс захвата (по умолчанию — по адресу цели)");
            Console.WriteLine("  --k6-path <exe>             путь к k6.exe (иначе tools\\k6.exe или PATH)");
            Console.WriteLine("  --rate <n>                  запросов в секунду для --load-test (1–200)");
            Console.WriteLine("  --duration <сек>            длительность нагрузки (10–300)");
            Console.WriteLine("  --fail-on high|medium|low   код 3, если есть находки не ниже уровня");
            Console.WriteLine("  --sarif <файл>              отчёт SARIF 2.1.0 для GitHub/GitLab code scanning");
            Console.WriteLine("  --strict                    код 4, если включённый модуль не отработал");
            Console.WriteLine("                              (не найден, ошибка или таймаут)");
            Console.WriteLine("  --version                   версия ZapAudit");
            Console.WriteLine();
            Console.WriteLine("Нагрузка идёт с одного IP. Это не DDoS-инструмент: без смены IP,");
            Console.WriteLine("прокси и распределённых ботов. Только свои сервисы или письменное разрешение.");
            Console.WriteLine();
            Console.WriteLine("Без --authorized сканирование не запускается.");
            Console.WriteLine("Используйте только на своих сервисах или при письменном разрешении.");
            return 0;
        }

        private static int CheckZap(string[] args)
        {
            AppConfig config = Config.Load();
            string dir = GetArgValue(args, "--zap-dir");
            if (!string.IsNullOrEmpty(dir))
            {
                config.ZapDirectory = dir;
            }

            Console.WriteLine("ZapAudit — проверка ZAP");
            Console.WriteLine("Папка: " + (config.ZapDirectory == "" ? "не найдена" : config.ZapDirectory));
            if (config.ZapDirectory == "")
            {
                Console.WriteLine("Укажите --zap-dir <папка> или установите OWASP ZAP.");
                return 1;
            }

            try
            {
                using (ZapManager manager = new ZapManager())
                {
                    manager.Start(config, new ConsoleProgress());
                    Console.WriteLine();
                    Console.WriteLine("ZAP " + manager.Version + " работает на порту " + manager.Port);
                    manager.Stop();
                }
                return 0;
            }
            catch (Exception ex)
            {
                Console.WriteLine();
                Console.WriteLine("Ошибка: " + ex.Message);
                return 1;
            }
        }

        private static int CheckNuclei(string[] args)
        {
            AppConfig config = Config.Load();
            string path = GetArgValue(args, "--nuclei-path");
            if (string.IsNullOrEmpty(path))
            {
                path = config.NucleiPath;
            }

            string exe = NucleiLocator.FindExecutable(path);
            Console.WriteLine("ZapAudit — проверка Nuclei");
            if (exe == "")
            {
                Console.WriteLine("nuclei.exe не найден. Положите его в tools\\nuclei.exe или укажите --nuclei-path.");
                return 1;
            }

            Console.WriteLine("Файл: " + exe);
            try
            {
                string version = NucleiScanner.Check(exe, CancellationToken.None, null);
                string templates = NucleiLocator.FindTemplates(exe);
                Console.WriteLine("Версия: " + (string.IsNullOrEmpty(version) ? "не определена" : version));
                Console.WriteLine("Шаблоны: " + templates);
                Console.WriteLine("Всего шаблонов: " + NucleiLocator.CountTemplates(templates));
                return 0;
            }
            catch (Exception ex)
            {
                Console.WriteLine("Ошибка: " + ex.Message);
                return 1;
            }
        }

        private static int CheckK6(string[] args)
        {
            AppConfig config = Config.Load();
            string path = GetArgValue(args, "--k6-path");
            if (string.IsNullOrEmpty(path))
            {
                path = config.K6Path;
            }

            string exe = K6Locator.FindExecutable(path);
            Console.WriteLine("ZapAudit — проверка k6");
            if (exe == "")
            {
                Console.WriteLine("k6.exe не найден. Положите его в tools\\k6.exe или укажите --k6-path.");
                return 1;
            }

            Console.WriteLine("Файл: " + exe);
            try
            {
                Console.WriteLine("Версия: " + LoadTestRunner.Check(exe, CancellationToken.None));
                return 0;
            }
            catch (Exception ex)
            {
                Console.WriteLine("Ошибка: " + ex.Message);
                return 1;
            }
        }

        private static int CheckFfuf(string[] args)
        {
            AppConfig config = Config.Load();
            string path = GetArgValue(args, "--ffuf-path");
            if (string.IsNullOrEmpty(path))
            {
                path = config.FfufPath;
            }

            string exe = FfufLocator.FindExecutable(path);
            Console.WriteLine("ZapAudit — проверка ffuf");
            if (exe == "")
            {
                Console.WriteLine("ffuf.exe не найден. Положите его в tools\\ffuf.exe или укажите --ffuf-path.");
                return 1;
            }

            Console.WriteLine("Файл: " + exe);
            string wordlist = FfufLocator.FindWordlist(GetArgValue(args, "--wordlist"));
            Console.WriteLine("Словарь: " + (wordlist == "" ? "не найден" : wordlist));
            try
            {
                Console.WriteLine("Версия: " + FfufScanner.Check(exe, CancellationToken.None));
                return wordlist == "" ? 1 : 0;
            }
            catch (Exception ex)
            {
                Console.WriteLine("Ошибка: " + ex.Message);
                return 1;
            }
        }

        private static int CheckPayloads(string[] args)
        {
            AppConfig config = Config.Load();
            string path = GetArgValue(args, "--payloads-dir");
            if (string.IsNullOrEmpty(path))
            {
                path = config.PayloadsPath;
            }

            Console.WriteLine("ZapAudit — проверка PayloadsAllTheThings");
            PayloadLibrary library = PayloadLibrary.Load(path, 60000);
            if (library.Stats.Entries == 0)
            {
                Console.WriteLine("Библиотека не найдена: " + library.Stats.Error);
                Console.WriteLine("Ожидается tools\\payloads\\PayloadsAllTheThings-master или флаг --payloads-dir.");
                return 1;
            }

            Console.WriteLine("Папка: " + library.Root);
            Console.WriteLine("Категорий: " + library.Stats.Categories);
            Console.WriteLine("Файлов: " + library.Stats.Files);
            Console.WriteLine("Записей: " + library.Stats.Entries);
            if (!string.IsNullOrEmpty(library.Stats.Error))
            {
                Console.WriteLine("Замечание: " + library.Stats.Error);
            }
            return 0;
        }

        private static int CheckSqlmap(string[] args)
        {
            AppConfig config = Config.Load();
            string python = GetArgValue(args, "--sqlmap-python");
            if (string.IsNullOrEmpty(python))
            {
                python = config.SqlmapPython;
            }
            string script = GetArgValue(args, "--sqlmap-script");
            if (string.IsNullOrEmpty(script))
            {
                script = config.SqlmapScript;
            }

            string pythonExe = SqlmapLocator.FindPython(python);
            string scriptPath = SqlmapLocator.FindScript(script);
            Console.WriteLine("ZapAudit — проверка sqlmap");
            if (!SqlmapLocator.IsAvailable(pythonExe, scriptPath))
            {
                Console.WriteLine("Не найдены python.exe и sqlmap.py. Ожидаются tools\\python\\python.exe " +
                                  "и tools\\sqlmap\\sqlmap.py, либо флаги --sqlmap-python/--sqlmap-script.");
                return 1;
            }

            Console.WriteLine("Python: " + pythonExe);
            Console.WriteLine("Скрипт: " + scriptPath);
            try
            {
                Console.WriteLine("Версия: " + SqlmapScanner.Check(pythonExe, scriptPath, CancellationToken.None));
                return 0;
            }
            catch (Exception ex)
            {
                Console.WriteLine("Ошибка: " + ex.Message);
                return 1;
            }
        }

        private static int CheckWireshark(string[] args)
        {
            AppConfig config = Config.Load();
            string path = GetArgValue(args, "--tshark-path");
            if (string.IsNullOrEmpty(path))
            {
                path = config.TsharkPath;
            }

            string exe = CaptureLocator.FindTshark(path);
            Console.WriteLine("ZapAudit — проверка Wireshark");
            if (exe == "")
            {
                Console.WriteLine("tshark.exe не найден. Установите Wireshark или укажите " +
                                  "--tshark-path <папка или tshark.exe>.");
                return 1;
            }

            Console.WriteLine("Файл: " + exe);
            try
            {
                string version = CaptureLocator.Version(exe, CancellationToken.None);
                Console.WriteLine("Версия: " + (string.IsNullOrEmpty(version) ? "не определена" : version));
                string dumpcap = CaptureLocator.FindDumpcap(exe);
                Console.WriteLine("dumpcap: " + (dumpcap == "" ? "не найден рядом (запись через tshark)" : dumpcap));
                List<CaptureInterfaceInfo> interfaces = CaptureLocator.Interfaces(exe, CancellationToken.None);
                Console.WriteLine("Интерфейсов: " + interfaces.Count);
                bool loopback = false;
                foreach (CaptureInterfaceInfo item in interfaces)
                {
                    if (item.Id.IndexOf("loopback", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        item.Name.IndexOf("loopback", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        loopback = true;
                    }
                }
                Console.WriteLine("Loopback для 127.0.0.1: " + (loopback ? "есть" : "нет"));
                return interfaces.Count == 0 ? 1 : 0;
            }
            catch (Exception ex)
            {
                Console.WriteLine("Ошибка: " + ex.Message);
                return 1;
            }
        }

        private static int RunLoadTest(string[] args)
        {
            string url = GetArgValue(args, "--load-test");
            if (string.IsNullOrEmpty(url) || url.StartsWith("--"))
            {
                Console.WriteLine("Укажите URL: --load-test https://example.com");
                return 1;
            }

            if (!HasArg(args, "--authorized"))
            {
                Console.WriteLine("Нет подтверждения.");
                Console.WriteLine("Подтвердите право на нагрузку флагом --authorized.");
                Console.WriteLine("Только свои сервисы или письменное разрешение.");
                return 1;
            }

            string normalized;
            string error;
            if (!UrlTools.TryNormalize(url, out normalized, out error))
            {
                Console.WriteLine("Ошибка URL: " + error);
                return 1;
            }

            AppConfig config = Config.Load();
            int rate = config.LoadRate;
            int duration = config.LoadDurationSeconds;

            string rateValue = GetArgValue(args, "--rate");
            int parsedRate;
            if (!string.IsNullOrEmpty(rateValue) && int.TryParse(rateValue, out parsedRate))
            {
                rate = parsedRate;
            }

            string durationValue = GetArgValue(args, "--duration");
            int parsedDuration;
            if (!string.IsNullOrEmpty(durationValue) && int.TryParse(durationValue, out parsedDuration))
            {
                duration = parsedDuration;
            }

            LoadTestOptions options = new LoadTestOptions();
            options.Url = normalized;
            options.Rate = rate;
            options.DurationSeconds = duration;
            options.MaxVus = LoadTestRunner.MaxVus;
            options.K6Path = GetArgValue(args, "--k6-path");
            if (string.IsNullOrEmpty(options.K6Path))
            {
                options.K6Path = config.K6Path;
            }

            try
            {
                LoadTestRunner.Validate(options);
            }
            catch (Exception ex)
            {
                Console.WriteLine("Ошибка параметров: " + ex.Message);
                return 1;
            }

            string exe = K6Locator.FindExecutable(options.K6Path);
            if (exe == "")
            {
                Console.WriteLine("k6.exe не найден. Положите его в tools\\k6.exe или укажите --k6-path.");
                return 1;
            }

            Console.WriteLine("ZapAudit — нагрузочная проверка");
            Console.WriteLine("Цель: " + normalized);
            Console.WriteLine("Профиль: " + rate + " запросов/с · " + duration + " с · один источник");
            Console.WriteLine("Разрешение: подтверждено флагом --authorized");
            Console.WriteLine("k6: " + exe);
            Console.WriteLine();

            CancellationTokenSource cts = new CancellationTokenSource();
            Console.CancelKeyPress += delegate(object sender, ConsoleCancelEventArgs e)
            {
                e.Cancel = true;
                cts.Cancel();
                Console.WriteLine();
                Console.WriteLine("Остановка…");
            };

            LoadTestResult result;
            try
            {
                result = LoadTestRunner.Run(options, new LoadConsoleProgress(), cts.Token, null);
            }
            catch (OperationCanceledException)
            {
                Console.WriteLine("Нагрузка отменена.");
                return 2;
            }
            catch (Exception ex)
            {
                Console.WriteLine("Ошибка: " + ex.Message);
                return 1;
            }
            finally
            {
                cts.Dispose();
            }

            Console.WriteLine();
            Console.WriteLine("k6: v" + result.K6Version);
            Console.WriteLine("Запросов: " + Fmt.Number(result.Requests) +
                              " · RPS: " + result.RequestsPerSecond.ToString("0.0"));
            Console.WriteLine("Ошибок: " + (result.FailedRate * 100).ToString("0.0") + "%");
            Console.WriteLine("Время ответа: avg " + result.AvgMs.ToString("0") +
                              " мс · p95 " + result.P95Ms.ToString("0") +
                              " мс · p99 " + result.P99Ms.ToString("0") +
                              " мс · max " + result.MaxMs.ToString("0") + " мс");
            if (result.DataSent + result.DataReceived > 0)
            {
                Console.WriteLine("Трафик: отправлено " + Fmt.Bytes(result.DataSent) +
                                  " · получено " + Fmt.Bytes(result.DataReceived));
            }
            if (!string.IsNullOrEmpty(result.Note))
            {
                Console.WriteLine(result.Note);
            }
            if (!string.IsNullOrEmpty(result.Error))
            {
                Console.WriteLine("Ошибка: " + result.Error);
            }

            string outFile = GetArgValue(args, "--load-out");
            if (!string.IsNullOrEmpty(outFile))
            {
                try
                {
                    File.WriteAllText(outFile, Json.Write(LoadTestRunner.ToReport(result)),
                        new UTF8Encoding(true));
                    Console.WriteLine("JSON: " + outFile);
                }
                catch (Exception ex)
                {
                    Console.WriteLine("Не удалось сохранить JSON: " + ex.Message);
                    return 1;
                }
            }

            return string.IsNullOrEmpty(result.Error) ? 0 : 1;
        }

        private static int RunScan(string[] args)
        {
            string url = GetArgValue(args, "--scan");
            if (string.IsNullOrEmpty(url) || url.StartsWith("--"))
            {
                Console.WriteLine("Укажите URL: --scan https://example.com");
                return 1;
            }

            if (!HasArg(args, "--authorized"))
            {
                Console.WriteLine("Сканирование не запущено.");
                Console.WriteLine("Подтвердите право на проверку флагом --authorized.");
                Console.WriteLine("Используйте только на своих сервисах или при наличии письменного разрешения.");
                return 1;
            }

            string normalized;
            string error;
            if (!UrlTools.TryNormalize(url, out normalized, out error))
            {
                Console.WriteLine("Ошибка URL: " + error);
                return 1;
            }

            string failOnValue = GetArgValue(args, "--fail-on");
            if (HasArg(args, "--fail-on") && !IsValidFailOn(failOnValue))
            {
                // Опечатка (например, «hihg») раньше молча превращалась в Info и роняла CI на любой находке.
                Console.WriteLine("Неверное значение --fail-on: " + (failOnValue ?? "(пусто)") +
                    ". Допустимо: critical, high, medium, low, info.");
                return 1;
            }

            AppConfig config = Config.Load();
            ScanOptions options = BuildScanOptions(args, config);
            options.Url = normalized;

            Console.WriteLine("ZapAudit");
            Console.WriteLine("Цель: " + normalized);
            Console.WriteLine("Режим: " + (options.Active
                ? "активный (паук + пассивный + активный анализ, низкая агрессивность)"
                : "пассивный (паук + пассивный анализ)"));
            Console.WriteLine("Разрешение: подтверждено флагом --authorized");
            Console.WriteLine("Nuclei: " + (options.NucleiEnabled ? "включён" : "отключён"));
            Console.WriteLine("Ffuf: " + (options.FfufEnabled ? "включён" : "отключён"));
            Console.WriteLine("sqlmap: " + (options.SqlmapEnabled
                ? "включён (только обнаружение, без дампа данных)"
                : "отключён"));
            Console.WriteLine("PayloadsAllTheThings: " + (options.PayloadProbesEnabled
                ? "безопасные пробы включены"
                : "отключено"));
            Console.WriteLine("Wireshark: " + (options.PcapEnabled
                ? "запись трафика включена"
                : "отключён"));
            Console.WriteLine("Пассивный XSS: " + (options.PassiveXss
                ? "включён (без отправки payload'ов)"
                : "отключён"));
            Console.WriteLine();

            CancellationTokenSource cts = new CancellationTokenSource();
            Console.CancelKeyPress += delegate(object sender, ConsoleCancelEventArgs e)
            {
                e.Cancel = true;
                cts.Cancel();
                Console.WriteLine();
                Console.WriteLine("Остановка…");
            };

            ScanResult result;
            try
            {
                AuditEngine engine = new AuditEngine();
                result = engine.Run(options, new ConsoleProgress(), cts.Token, null);
            }
            catch (OperationCanceledException)
            {
                Console.WriteLine("Проверка отменена.");
                return 2;
            }
            finally
            {
                cts.Dispose();
            }

            Console.WriteLine();
            if (!string.IsNullOrEmpty(result.Error))
            {
                Console.WriteLine("Замечание: " + result.Error);
            }

            if (result.Target != null)
            {
                Console.WriteLine("HTTP " + result.Target.StatusCode + " · " + result.Target.FinalUrl);
                if (result.Target.Addresses.Count > 0)
                {
                    IpDetails ip = result.Target.Addresses[0];
                    Console.WriteLine("IP: " + ip.Address +
                        (string.IsNullOrEmpty(ip.Country) ? "" : " · " + ip.Country +
                        (string.IsNullOrEmpty(ip.City) ? "" : ", " + ip.City)) +
                        (string.IsNullOrEmpty(ip.Org) ? "" : " · " + ip.Org) +
                        (ip.IsCdn ? " · CDN/WAF" : ""));
                }
                if (result.Target.CdnDetected)
                {
                    Console.WriteLine("CDN/WAF: " + result.Target.CdnNote);
                }
            }

            Console.WriteLine();
            Console.WriteLine("Находки: высоких " + result.Count(Risk.High) +
                              ", средних " + result.Count(Risk.Medium) +
                              ", низких " + result.Count(Risk.Low) +
                              ", инфо " + result.Count(Risk.Info));
            Console.WriteLine("Время: " + Fmt.Duration(result.Finished - result.Started) +
                              ", страниц: " + result.PagesFound);
            if (result.Modules.Count > 0)
            {
                StringBuilder modules = new StringBuilder("Модули:");
                foreach (ModuleState module in result.Modules)
                {
                    modules.Append(' ').Append(module.Name).Append('=').Append(module.Status);
                }
                Console.WriteLine(modules.ToString());
            }

            if (!string.IsNullOrEmpty(result.NucleiVersion) || result.NucleiTemplateCount > 0 ||
                !string.IsNullOrEmpty(result.NucleiNote))
            {
                string nuclei = "Nuclei: ";
                if (!string.IsNullOrEmpty(result.NucleiVersion))
                {
                    nuclei += "v" + result.NucleiVersion;
                    if (result.NucleiTemplateCount > 0)
                    {
                        nuclei += ", шаблонов " + result.NucleiTemplateCount;
                    }
                }
                else
                {
                    nuclei += "не запускался";
                }
                if (!string.IsNullOrEmpty(result.NucleiNote))
                {
                    nuclei += " · " + result.NucleiNote;
                }
                Console.WriteLine(nuclei);
            }

            if (!string.IsNullOrEmpty(result.PcapPath) || !string.IsNullOrEmpty(result.PcapNote) ||
                result.PcapPackets > 0)
            {
                string pcap = "Wireshark: ";
                if (!string.IsNullOrEmpty(result.PcapPath))
                {
                    pcap += result.PcapPath + " · пакетов " + result.PcapPackets;
                }
                else
                {
                    pcap += "запись не выполнена";
                }
                if (!string.IsNullOrEmpty(result.PcapNote))
                {
                    pcap += " · " + result.PcapNote;
                }
                Console.WriteLine(pcap);
            }

            if (!string.IsNullOrEmpty(result.XssNote))
            {
                Console.WriteLine("XSS: " + result.XssNote);
            }

            int shown = 0;
            foreach (Finding finding in result.Findings)
            {
                if (shown >= 40)
                {
                    Console.WriteLine("… ещё " + (result.Findings.Count - 40) + " находок в отчёте");
                    break;
                }
                Console.WriteLine("  [" + finding.RiskShort + "] " + Fmt.Clip(finding.Title, 70) +
                                  (string.IsNullOrEmpty(finding.Param) ? "" : " · параметр " + finding.Param));
                shown++;
            }

            string host = UrlTools.HostOf(normalized).Replace(":", "_");
            string outPath = GetArgValue(args, "--out");
            if (string.IsNullOrEmpty(outPath))
            {
                outPath = Path.Combine(Directory.GetCurrentDirectory(),
                    "zap-audit-" + host + "-" + DateTime.Now.ToString("yyyyMMdd-HHmm") + ".html");
            }

            try
            {
                string full = Path.GetFullPath(outPath);
                string dir = Path.GetDirectoryName(full);
                if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                {
                    Directory.CreateDirectory(dir);
                }
                Report.SaveHtml(result, full);
                Console.WriteLine();
                Console.WriteLine("HTML: " + full);
            }
            catch (Exception ex)
            {
                Console.WriteLine("Не удалось сохранить HTML: " + ex.Message);
            }

            string jsonPath = GetArgValue(args, "--json");
            if (!string.IsNullOrEmpty(jsonPath))
            {
                try
                {
                    string full = Path.GetFullPath(jsonPath);
                    string dir = Path.GetDirectoryName(full);
                    if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                    {
                        Directory.CreateDirectory(dir);
                    }
                    Report.SaveJson(result, full);
                    Console.WriteLine("JSON: " + full);
                }
                catch (Exception ex)
                {
                    Console.WriteLine("Не удалось сохранить JSON: " + ex.Message);
                }
            }

            string sarifPath = GetArgValue(args, "--sarif");
            if (!string.IsNullOrEmpty(sarifPath))
            {
                try
                {
                    string full = Path.GetFullPath(sarifPath);
                    string dir = Path.GetDirectoryName(full);
                    if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                    {
                        Directory.CreateDirectory(dir);
                    }
                    Report.SaveSarif(result, full);
                    Console.WriteLine("SARIF: " + full);
                }
                catch (Exception ex)
                {
                    Console.WriteLine("Не удалось сохранить SARIF: " + ex.Message);
                }
            }

            if (HasArg(args, "--cve") && result.Target != null)
            {
                Console.WriteLine();
                Console.WriteLine("Поиск CVE в NVD (кандидаты, не подтверждение)…");
                CveLookupResult cves = CveLookup.Find(result.Target, 3);
                if (!string.IsNullOrEmpty(cves.Error))
                {
                    Console.WriteLine("CVE: " + cves.Error);
                }
                foreach (CveCandidate cve in cves.Items)
                {
                    Console.WriteLine("  " + cve.Id + " · " + cve.Severity + " " +
                                      cve.Score.ToString("0.0") + " · " + Fmt.Clip(cve.Summary, 100));
                }
            }

            bool strict = HasArg(args, "--strict");
            int code = ExitCodeFor(result, failOnValue, strict);
            if (strict)
            {
                foreach (ModuleState module in result.ProblemModules())
                {
                    Console.WriteLine("--strict: модуль " + module.Name + " — " +
                        ModuleStatus.Text(module.Status) +
                        (string.IsNullOrEmpty(module.Note) ? "" : " (" + Fmt.Clip(module.Note, 160) + ")"));
                }
            }
            return code;
        }

        /// <summary>
        /// Общие параметры скана для --scan и --batch: одни и те же флаги и настройки.
        /// </summary>
        private static ScanOptions BuildScanOptions(string[] args, AppConfig config)
        {
            ScanOptions options = new ScanOptions();
            options.Active = HasArg(args, "--active");
            options.IncludeSubdomains = HasArg(args, "--subdomains");
            options.InternetEnrichment = config.InternetEnrichment && !HasArg(args, "--no-geo");
            options.TimeoutMinutes = config.ActiveTimeoutMinutes;
            options.ZapDirectory = config.ZapDirectory;
            options.JavaPath = config.JavaPath;
            options.ZapPort = config.ZapPort;

            options.NucleiEnabled = config.NucleiEnabled;
            if (HasArg(args, "--nuclei")) options.NucleiEnabled = true;
            if (HasArg(args, "--no-nuclei")) options.NucleiEnabled = false;
            options.NucleiPath = config.NucleiPath;
            options.NucleiTimeoutMinutes = config.NucleiTimeoutMinutes;

            options.FfufEnabled = config.FfufEnabled;
            if (HasArg(args, "--ffuf")) options.FfufEnabled = true;
            if (HasArg(args, "--no-ffuf")) options.FfufEnabled = false;
            options.FfufPath = config.FfufPath;
            options.FfufWordlist = config.FfufWordlist;

            options.SqlmapEnabled = config.SqlmapEnabled;
            if (HasArg(args, "--sqlmap")) options.SqlmapEnabled = true;
            if (HasArg(args, "--no-sqlmap")) options.SqlmapEnabled = false;
            options.SqlmapPython = config.SqlmapPython;
            options.SqlmapScript = config.SqlmapScript;
            options.SqlmapTimeoutMinutes = config.SqlmapTimeoutMinutes;

            options.PayloadProbesEnabled = config.PayloadProbesEnabled;
            if (HasArg(args, "--payloads")) options.PayloadProbesEnabled = true;
            if (HasArg(args, "--no-payloads")) options.PayloadProbesEnabled = false;
            options.PayloadsPath = config.PayloadsPath;
            options.ProbePayloadLimit = config.ProbePayloadLimit;
            options.ProbeTimeoutSeconds = config.ProbeTimeoutSeconds;

            options.PcapEnabled = config.PcapEnabled;
            options.TsharkPath = config.TsharkPath;
            options.CaptureInterface = config.CaptureInterface;
            options.PassiveXss = config.PassiveXss;
            if (HasArg(args, "--xss")) options.PassiveXss = true;
            if (HasArg(args, "--no-xss")) options.PassiveXss = false;
            if (HasArg(args, "--pcap")) options.PcapEnabled = true;
            if (HasArg(args, "--no-pcap")) options.PcapEnabled = false;
            string pcapPath = GetArgValue(args, "--pcap");
            if (!string.IsNullOrEmpty(pcapPath) && !pcapPath.StartsWith("--"))
            {
                options.PcapPath = pcapPath;
            }

            string nucleiPath = GetArgValue(args, "--nuclei-path");
            if (!string.IsNullOrEmpty(nucleiPath)) options.NucleiPath = nucleiPath;
            string nucleiTimeout = GetArgValue(args, "--nuclei-timeout");
            int nucleiMinutes;
            if (!string.IsNullOrEmpty(nucleiTimeout) && int.TryParse(nucleiTimeout, out nucleiMinutes) &&
                nucleiMinutes >= 2 && nucleiMinutes <= 60)
            {
                options.NucleiTimeoutMinutes = nucleiMinutes;
            }

            string ffufPath = GetArgValue(args, "--ffuf-path");
            if (!string.IsNullOrEmpty(ffufPath)) options.FfufPath = ffufPath;
            string wordlist = GetArgValue(args, "--wordlist");
            if (!string.IsNullOrEmpty(wordlist)) options.FfufWordlist = wordlist;

            string sqlmapPython = GetArgValue(args, "--sqlmap-python");
            if (!string.IsNullOrEmpty(sqlmapPython)) options.SqlmapPython = sqlmapPython;
            string sqlmapScript = GetArgValue(args, "--sqlmap-script");
            if (!string.IsNullOrEmpty(sqlmapScript)) options.SqlmapScript = sqlmapScript;
            string sqlmapTimeout = GetArgValue(args, "--sqlmap-timeout");
            int sqlmapMinutes;
            if (!string.IsNullOrEmpty(sqlmapTimeout) && int.TryParse(sqlmapTimeout, out sqlmapMinutes) &&
                sqlmapMinutes >= 2 && sqlmapMinutes <= 30)
            {
                options.SqlmapTimeoutMinutes = sqlmapMinutes;
            }

            string payloadsDir = GetArgValue(args, "--payloads-dir");
            if (!string.IsNullOrEmpty(payloadsDir)) options.PayloadsPath = payloadsDir;
            string probeLimit = GetArgValue(args, "--probe-limit");
            int probeCount;
            if (!string.IsNullOrEmpty(probeLimit) && int.TryParse(probeLimit, out probeCount) &&
                probeCount >= 1 && probeCount <= 5)
            {
                options.ProbePayloadLimit = probeCount;
            }
            string probeTimeout = GetArgValue(args, "--probe-timeout");
            int probeSeconds;
            if (!string.IsNullOrEmpty(probeTimeout) && int.TryParse(probeTimeout, out probeSeconds) &&
                probeSeconds >= 3 && probeSeconds <= 30)
            {
                options.ProbeTimeoutSeconds = probeSeconds;
            }

            string timeoutValue = GetArgValue(args, "--timeout");
            int timeout;
            if (!string.IsNullOrEmpty(timeoutValue) && int.TryParse(timeoutValue, out timeout) &&
                timeout >= 3 && timeout <= 60)
            {
                options.TimeoutMinutes = timeout;
            }

            string tsharkPath = GetArgValue(args, "--tshark-path");
            if (!string.IsNullOrEmpty(tsharkPath)) options.TsharkPath = tsharkPath;
            string captureInterface = GetArgValue(args, "--capture-interface");
            if (!string.IsNullOrEmpty(captureInterface) && !captureInterface.StartsWith("--"))
            {
                options.CaptureInterface = captureInterface;
            }

            string zapDir = GetArgValue(args, "--zap-dir");
            if (!string.IsNullOrEmpty(zapDir)) options.ZapDirectory = zapDir;
            string javaPath = GetArgValue(args, "--java");
            if (!string.IsNullOrEmpty(javaPath)) options.JavaPath = javaPath;

            return options;
        }

        private static int RunBatch(string[] args)
        {
            string path = GetArgValue(args, "--batch");
            if (string.IsNullOrEmpty(path) || path.StartsWith("--"))
            {
                Console.WriteLine("Укажите файл со списком: --batch sites.xlsx");
                return 1;
            }

            if (!HasArg(args, "--authorized"))
            {
                Console.WriteLine("Пакетная проверка не запущена.");
                Console.WriteLine("Подтвердите право на проверку флагом --authorized.");
                Console.WriteLine("Используйте только на своих сервисах или при наличии письменного разрешения.");
                return 1;
            }

            string failOnValue = GetArgValue(args, "--fail-on");
            if (HasArg(args, "--fail-on") && !IsValidFailOn(failOnValue))
            {
                Console.WriteLine("Неверное значение --fail-on: " + (failOnValue ?? "(пусто)") +
                    ". Допустимо: critical, high, medium, low, info.");
                return 1;
            }

            BatchParseResult parsed;
            try
            {
                parsed = BatchParser.ParseFile(path);
            }
            catch (Exception ex)
            {
                Console.WriteLine("Не удалось прочитать список: " + ex.Message);
                return 1;
            }

            Console.WriteLine("ZapAudit — пакетная проверка");
            Console.WriteLine("Источник: " + Path.GetFullPath(path));
            Console.WriteLine("Формат: " + (string.IsNullOrEmpty(parsed.Format) ? "неизвестен" : parsed.Format) +
                              " · " + parsed.Note);
            if (parsed.Entries.Count == 0)
            {
                Console.WriteLine("В файле не найдено адресов сайтов.");
                if (parsed.Rejected.Count > 0)
                {
                    Console.WriteLine("Примеры пропущенных строк:");
                    foreach (string line in parsed.Rejected)
                    {
                        Console.WriteLine("  " + line);
                    }
                }
                return 1;
            }

            AppConfig config = Config.Load();
            ScanOptions template = BuildScanOptions(args, config);
            // Для списка запись pcap включаем только по явному --pcap,
            // иначе каждый сайт создавал бы отдельный файл.
            template.PcapEnabled = HasArg(args, "--pcap") && !HasArg(args, "--no-pcap");
            template.PcapPath = "";

            Console.WriteLine("Сайтов: " + parsed.Entries.Count);
            Console.WriteLine("Режим: " + (template.Active
                ? "активный (паук + пассивный + активный анализ)"
                : "пассивный (паук + пассивный анализ)"));
            Console.WriteLine("Nuclei: " + (template.NucleiEnabled ? "включён" : "отключён") +
                              " · Ffuf: " + (template.FfufEnabled ? "включён" : "отключён") +
                              " · sqlmap: " + (template.SqlmapEnabled ? "включён" : "отключён"));
            Console.WriteLine("Wireshark: " + (template.PcapEnabled ? "включён" : "отключён") +
                              " · Пассивный XSS: " + (template.PassiveXss ? "включён" : "отключён"));
            Console.WriteLine("Разрешение: подтверждено флагом --authorized");
            Console.WriteLine();

            CancellationTokenSource cts = new CancellationTokenSource();
            Console.CancelKeyPress += delegate(object sender, ConsoleCancelEventArgs e)
            {
                e.Cancel = true;
                cts.Cancel();
                Console.WriteLine();
                Console.WriteLine("Остановка…");
            };

            BatchResult batch;
            try
            {
                batch = BatchRunner.Run(parsed.Entries, template, Path.GetFullPath(path),
                    new BatchConsoleProgress(), cts.Token, null);
                batch.Format = parsed.Format;
            }
            catch (OperationCanceledException)
            {
                Console.WriteLine("Проверка отменена.");
                return 2;
            }
            finally
            {
                cts.Dispose();
            }

            Console.WriteLine();
            if (!string.IsNullOrEmpty(batch.Error))
            {
                Console.WriteLine("Замечание: " + batch.Error);
            }

            Console.WriteLine("Итог по сайтам:");
            PrintBatchGroup(batch, Risk.High, "HIGH");
            PrintBatchGroup(batch, Risk.Medium, "MED");
            PrintBatchGroup(batch, Risk.Low, "LOW");
            PrintBatchGroup(batch, Risk.Info, "INFO");
            Console.WriteLine("  Ошибки: " + batch.CountErrors());
            foreach (BatchItem item in batch.SortedItems())
            {
                if (item.Failed)
                {
                    Console.WriteLine("    " + item.Url + " — " + Fmt.Clip(item.Error, 140));
                }
            }
            Console.WriteLine("Находок: " + batch.TotalFindings + " · время: " +
                              Fmt.Duration(batch.Finished - batch.Started));

            string outPath = GetArgValue(args, "--out");
            if (string.IsNullOrEmpty(outPath))
            {
                outPath = Path.Combine(Directory.GetCurrentDirectory(),
                    "zap-audit-list-" + DateTime.Now.ToString("yyyyMMdd-HHmm") + ".html");
            }
            try
            {
                string full = Path.GetFullPath(outPath);
                string dir = Path.GetDirectoryName(full);
                if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                {
                    Directory.CreateDirectory(dir);
                }
                BatchReport.SaveHtml(batch, full);
                Console.WriteLine();
                Console.WriteLine("HTML: " + full);
            }
            catch (Exception ex)
            {
                Console.WriteLine("Не удалось сохранить HTML: " + ex.Message);
            }

            string jsonPath = GetArgValue(args, "--json");
            if (!string.IsNullOrEmpty(jsonPath))
            {
                try
                {
                    string full = Path.GetFullPath(jsonPath);
                    string dir = Path.GetDirectoryName(full);
                    if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                    {
                        Directory.CreateDirectory(dir);
                    }
                    BatchReport.SaveJson(batch, full);
                    Console.WriteLine("JSON: " + full);
                }
                catch (Exception ex)
                {
                    Console.WriteLine("Не удалось сохранить JSON: " + ex.Message);
                }
            }

            if (IsCancelled(batch))
            {
                Console.WriteLine("Отчёт сохранён, но проверка была прервана пользователем.");
                return 2;
            }

            return ExitCodeForBatch(batch, failOnValue, HasArg(args, "--strict"));
        }

        private static bool IsCancelled(BatchResult batch)
        {
            return batch != null && !string.IsNullOrEmpty(batch.Error) &&
                batch.Error.IndexOf("отменена", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static void PrintBatchGroup(BatchResult batch, Risk risk, string label)
        {
            List<BatchItem> items = new List<BatchItem>();
            foreach (BatchItem item in batch.SortedItems())
            {
                if (item.Status == "ok" && item.MaxRisk == risk)
                {
                    items.Add(item);
                }
            }

            string prefix = label.PadRight(5) + " " + items.Count.ToString().PadLeft(3) + ": ";
            if (items.Count == 0)
            {
                Console.WriteLine("  " + prefix + "—");
                return;
            }

            Console.Write("  " + prefix);
            int shown = Math.Min(items.Count, 12);
            for (int i = 0; i < shown; i++)
            {
                if (i > 0) Console.Write(", ");
                Console.Write(items[i].Url);
            }
            if (items.Count > shown)
            {
                Console.Write(" … ещё " + (items.Count - shown));
            }
            Console.WriteLine();
        }

        public static int ExitCodeForBatch(BatchResult batch, string failOn, bool strict)
        {
            if (batch == null)
            {
                return 1;
            }

            if (!string.IsNullOrEmpty(failOn))
            {
                Risk threshold = KnowledgeBase.ParseRisk(failOn);
                if (batch.CountAtLeast(threshold) > 0)
                {
                    return 3;
                }
            }

            int ok = 0;
            int errors = 0;
            foreach (BatchItem item in batch.Items)
            {
                if (item.Status == "ok") ok++;
                if (item.Failed) errors++;
            }

            if (strict && errors > 0)
            {
                return 4;
            }

            return ok == 0 && errors > 0 ? 1 : 0;
        }

        /// <summary>
        /// Код возврата скана: 3 — находки не ниже --fail-on, 4 — --strict и модуль не отработал,
        /// 1 — общая ошибка (например, ZAP не запустился), 0 — успех. Публичный для самотеста.
        /// </summary>
        public static int ExitCodeFor(ScanResult result, string failOn, bool strict)
        {
            if (!string.IsNullOrEmpty(failOn))
            {
                Risk threshold = KnowledgeBase.ParseRisk(failOn);
                if (result.CountAtLeast(threshold) > 0)
                {
                    return 3;
                }
            }

            if (strict && result.ProblemModules().Count > 0)
            {
                return 4;
            }

            return string.IsNullOrEmpty(result.Error) ? 0 : 1;
        }

        public static bool IsValidFailOn(string value)
        {
            if (string.IsNullOrEmpty(value))
            {
                return false;
            }
            string lower = value.Trim().ToLowerInvariant();
            return lower == "critical" || lower == "high" || lower == "medium" || lower == "low" ||
                   lower == "info" || lower == "informational";
        }

        private static bool HasArg(string[] args, string name)
        {
            foreach (string arg in args)
            {
                if (string.Equals(arg, name, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            return false;
        }

        private static string GetArgValue(string[] args, string name)
        {
            for (int i = 0; i < args.Length - 1; i++)
            {
                if (string.Equals(args[i], name, StringComparison.OrdinalIgnoreCase))
                {
                    return args[i + 1];
                }
            }
            return null;
        }
    }
}