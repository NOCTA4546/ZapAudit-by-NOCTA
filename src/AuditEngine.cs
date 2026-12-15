using System;
using System.Collections.Generic;
using System.Threading;

namespace ZapAudit
{
    public sealed class AuditEngine
    {
        public ScanResult Run(ScanOptions options, IProgress<AuditProgress> progress,
            CancellationToken token, Action<string> log)
        {
            ScanResult result = new ScanResult();
            result.Started = DateTime.Now;
            result.InputUrl = options.Url;
            result.ActiveScan = options.Active;
            result.IncludeSubdomains = options.IncludeSubdomains;
            WiresharkCapture capture = null;

            try
            {
                AddLog(result, log, "Старт проверки: " + options.Url);
                Report(progress, "Подготовка", 2, "Проверка адреса…");

                string normalized;
                string error;
                if (!UrlTools.TryNormalize(options.Url, out normalized, out error))
                {
                    result.Error = error;
                    result.Finished = DateTime.Now;
                    return result;
                }
                options.Url = normalized;

                string captureHost = "";
                int capturePort = 0;
                try
                {
                    Uri targetUri = new Uri(normalized);
                    captureHost = targetUri.Host;
                    capturePort = targetUri.Port;
                }
                catch { }

                // Запись трафика стартует до первого запроса, чтобы в pcap попали
                // и предварительная проверка, и работа ZAP/Nuclei.
                capture = StartCapture(result, options, captureHost, capturePort, token, log);

                Report(progress, "Цель", 8, "DNS, HTTP и предварительный анализ…");
                result.Target = Preflight.Analyze(normalized, options.InternetEnrichment, progress, token);
                AddLog(result, log, "HTTP " + result.Target.StatusCode + ", финальный адрес: " + result.Target.FinalUrl);
                if (!string.IsNullOrEmpty(result.Target.Error))
                {
                    AddLog(result, log, "Предварительная проверка: " + result.Target.Error);
                }
                foreach (Finding finding in result.Target.PreflightFindings)
                {
                    AddLog(result, log, "Предпроверка: [" + finding.RiskText + "] " + finding.Title);
                }
                result.SetModule("preflight",
                    string.IsNullOrEmpty(result.Target.Error) ? ModuleStatus.Ok : ModuleStatus.Failed,
                    result.Target.Error);

                token.ThrowIfCancellationRequested();

                string root = UrlTools.RootOf(normalized);

                // ffuf идёт до ZAP: найденные пути передаются в ZAP, и паук с активным
                // анализом видят их так же, как ссылки со страниц.
                if (options.FfufEnabled)
                {
                    RunFfuf(result, options, root, new StageProgress(progress, "Ffuf", 6, 8), token, log);
                }
                else
                {
                    result.FfufNote = "отключён в настройках";
                    result.SetModule("ffuf", ModuleStatus.Disabled, "");
                    AddLog(result, log, "Ffuf отключён в настройках");
                }

                AppConfig config = new AppConfig();
                config.ZapDirectory = options.ZapDirectory;
                config.JavaPath = options.JavaPath;
                config.ZapPort = options.ZapPort;

                List<Finding> zapFindings = new List<Finding>();
                bool zapMissing = ZapLocator.FindDirectory(config.ZapDirectory) == "";

                using (ZapManager zap = new ZapManager())
                {
                    try
                    {
                        zap.Start(config, new StageProgress(progress, "ZAP", 8, 12));
                        result.ZapVersion = zap.Version;
                        AddLog(result, log, "ZAP " + zap.Version + " запущен на порту " + zap.Port);
                        token.ThrowIfCancellationRequested();

                        string host = result.Target.Host;
                        string context = "audit-" + DateTime.Now.ToString("HHmmss");
                        string include = BuildInclude(host, options.IncludeSubdomains);
                        string exclude = "(?i)^.*(logout|logoff|signout|exit)(\\?.*)?$";

                        Report(progress, "Контекст", 14, "Ограничение области сканирования…");
                        zap.Client.NewContext(context);
                        zap.Client.IncludeInContext(context, include);
                        zap.Client.ExcludeFromContext(context, exclude);
                        AddLog(result, log, "Область: " + include);

                        int seeded = SeedZap(zap.Client, result.DiscoveredUrls, host,
                            options.IncludeSubdomains, token);
                        if (seeded > 0)
                        {
                            AddLog(result, log, "ZAP: передано путей от ffuf: " + seeded);
                        }

                        Report(progress, "Паук", 20, "Обход страниц и сбор ссылок…");                        string spiderId = zap.Client.SpiderScan(root, context, options.MaxChildren);
                        int spiderStatus = 0;
                        DateTime spiderDeadline = DateTime.Now.AddMinutes(5);

                        while (spiderStatus < 100)
                        {
                            token.ThrowIfCancellationRequested();
                            spiderStatus = zap.Client.SpiderStatus(spiderId);
                            Report(progress, "Паук", 20 + spiderStatus * 25 / 100,
                                "Обход сайта: " + spiderStatus + "%");
                            if (spiderStatus >= 100)
                            {
                                break;
                            }
                            if (DateTime.Now > spiderDeadline)
                            {
                                AddLog(result, log, "Паук остановлен по таймауту");
                                zap.Client.SpiderStop(spiderId);
                                break;
                            }
                            Thread.Sleep(1000);
                        }

                        result.PagesFound = zap.Client.SpiderResults(spiderId);
                        AddLog(result, log, "Найдено страниц: " + result.PagesFound);

                        int parameterUrls = 0;
                        foreach (string page in zap.Client.SpiderUrls(spiderId))
                        {
                            if (page.IndexOf('?') >= 0 && !result.DiscoveredUrls.Contains(page))
                            {
                                result.DiscoveredUrls.Add(page);
                                parameterUrls++;
                            }
                        }
                        if (parameterUrls > 0)
                        {
                            AddLog(result, log, "Адресов с параметрами для sqlmap: " + parameterUrls);
                        }

                        Report(progress, "Пассивный анализ", 48, "Проверка ответов и заголовков…");
                        DateTime passiveStart = DateTime.Now;
                        DateTime passiveDeadline = passiveStart.AddMinutes(3);
                        int records = zap.Client.PassiveRecordsToScan();
                        int stableEmpty = 0;
                        while (true)
                        {
                            token.ThrowIfCancellationRequested();
                            bool settling = (DateTime.Now - passiveStart).TotalSeconds >= 3;
                            if (records > 0)
                            {
                                stableEmpty = 0;
                            }
                            else if (settling)
                            {
                                stableEmpty++;
                            }

                            Report(progress, "Пассивный анализ", 48 + Math.Min(14, (int)(DateTime.Now - passiveStart).TotalSeconds / 2),
                                "Осталось записей: " + records);
                            if (records == 0 && stableEmpty >= 3)
                            {
                                break;
                            }
                            if (DateTime.Now > passiveDeadline)
                            {
                                AddLog(result, log, "Пассивный анализ остановлен по таймауту");
                                break;
                            }
                            Thread.Sleep(700);
                            records = zap.Client.PassiveRecordsToScan();
                        }

                        // ZAP индексирует предупреждения асинхронно. Небольшая пауза убирает
                        // гонку, из-за которой пассивный отчёт мог остаться пустым.
                        Thread.Sleep(1500);

                        if (options.Active)
                        {
                            Report(progress, "Активный анализ", 65,
                                "Проверка инъекций и конфигурации (низкая агрессивность)…");
                            zap.Client.AddScanPolicy("ZapAuditLow");
                            string activeId = zap.Client.ActiveScan(root, context, "ZapAuditLow");
                            int activeStatus = 0;
                            DateTime activeDeadline = DateTime.Now.AddMinutes(options.TimeoutMinutes);

                            while (activeStatus < 100)
                            {
                                token.ThrowIfCancellationRequested();
                                activeStatus = zap.Client.ActiveStatus(activeId);
                                Report(progress, "Активный анализ", 65 + activeStatus * 27 / 100,
                                    "Активные проверки: " + activeStatus + "%");
                                if (activeStatus >= 100)
                                {
                                    break;
                                }
                                if (DateTime.Now > activeDeadline)
                                {
                                    AddLog(result, log, "Активный анализ остановлен по таймауту");
                                    zap.Client.ActiveStop(activeId);
                                    break;
                                }
                                Thread.Sleep(1000);
                            }
                        }

                        Report(progress, "Результаты", 94, "Сбор и классификация находок…");
                        List<Dictionary<string, object>> alerts = zap.Client.Alerts(3000);
                        foreach (Dictionary<string, object> alert in alerts)
                        {
                            Finding finding = KnowledgeBase.FromZap(alert);
                            if (!string.IsNullOrEmpty(finding.Url) &&
                                !UrlInScope(finding.Url, host, options.IncludeSubdomains))
                            {
                                continue;
                            }
                            zapFindings.Add(finding);
                        }

                        AddLog(result, log, "Находок ZAP: " + zapFindings.Count);
                        result.SetModule("zap", ModuleStatus.Ok, "");
                    }
                    catch (OperationCanceledException)
                    {
                        throw;
                    }
                    catch (Exception ex)
                    {
                        result.Error = ex.Message;
                        result.SetModule("zap", zapMissing ? ModuleStatus.Missing : ModuleStatus.Failed,
                            Fmt.Clip(ex.Message, 300));
                        AddLog(result, log, "Ошибка ZAP: " + ex.Message);
                    }
                    finally
                    {
                        zap.Stop();
                    }
                }

                List<Finding> preflight = result.Target != null
                    ? result.Target.PreflightFindings
                    : new List<Finding>();
                // Находки ffuf уже собраны до ZAP: Merge строит список заново, поэтому
                // возвращаем их вторым шагом, иначе они пропали бы из отчёта.
                List<Finding> earlyFindings = result.Findings;
                result.Findings = KnowledgeBase.Merge(preflight, zapFindings);
                if (earlyFindings.Count > 0)
                {
                    result.Findings = KnowledgeBase.AddSecondary(result.Findings, earlyFindings);
                }
                AddLog(result, log, "Находок с учётом предпроверки: " + result.Findings.Count);

                if (options.PassiveXss)
                {
                    RunPassiveXss(result, options, normalized, progress, token, log);
                }
                else
                {
                    result.XssNote = "отключён в настройках";
                    result.SetModule("xss", ModuleStatus.Disabled, "");
                    AddLog(result, log, "Пассивный XSS отключён в настройках");
                }

                if (options.NucleiEnabled)
                {
                    RunNuclei(result, options, root, progress, token, log);
                }
                else
                {
                    result.NucleiNote = "отключён в настройках";
                    result.SetModule("nuclei", ModuleStatus.Disabled, "");
                    AddLog(result, log, "Nuclei отключён в настройках");
                }

                if (options.SqlmapEnabled)
                {
                    RunSqlmap(result, options, normalized, progress, token, log);
                }
                else
                {
                    result.SqlmapNote = "отключён в настройках";
                    result.SetModule("sqlmap", ModuleStatus.Disabled, "");
                    AddLog(result, log, "sqlmap отключён в настройках");
                }

                if (options.PayloadProbesEnabled)
                {
                    RunPayloadProbes(result, options, normalized, progress, token, log);
                }
                else
                {
                    result.PayloadsNote = "безопасные пробы отключены в настройках";
                    result.SetModule("payloads", ModuleStatus.Disabled, "");
                    AddLog(result, log, "PayloadsAllTheThings: пробы отключены");
                }

                Report(progress, "Готово", 100, "Проверка завершена");
            }
            catch (OperationCanceledException)
            {
                result.Error = "Проверка отменена пользователем.";
                result.Finished = DateTime.Now;
                AddLog(result, log, "Проверка отменена");
                throw;
            }
            catch (Exception ex)
            {
                result.Error = ex.Message;
                AddLog(result, log, "Ошибка: " + ex.Message);
            }
            finally
            {
                StopCapture(result, capture);
            }

            result.Finished = DateTime.Now;
            AddLog(result, log, "Завершено за " + Fmt.Duration(result.Finished - result.Started));
            return result;
        }

        private static WiresharkCapture StartCapture(ScanResult result, ScanOptions options,
            string host, int port, CancellationToken token, Action<string> log)
        {
            if (!options.PcapEnabled)
            {
                result.PcapNote = "отключена в настройках";
                result.SetModule("wireshark", ModuleStatus.Disabled, "");
                AddLog(result, log, "Wireshark: запись трафика отключена");
                return null;
            }

            try
            {
                string tshark = CaptureLocator.FindTshark(options.TsharkPath);
                if (tshark == "")
                {
                    result.PcapNote = "tshark.exe не найден";
                    result.SetModule("wireshark", ModuleStatus.Missing, result.PcapNote);
                    AddLog(result, log, "Wireshark не найден: укажите папку установки в настройках");
                    return null;
                }

                result.PcapVersion = CaptureLocator.Version(tshark, token);
                List<CaptureInterfaceInfo> interfaces = CaptureLocator.Interfaces(tshark, token);
                string captureInterface = CaptureLocator.SelectInterface(
                    interfaces, host, options.CaptureInterface);
                if (captureInterface == "")
                {
                    result.PcapNote = "не найден сетевой интерфейс для записи";
                    result.SetModule("wireshark", ModuleStatus.Failed, result.PcapNote);
                    AddLog(result, log, "Wireshark: " + result.PcapNote);
                    return null;
                }

                string filter = CaptureLocator.BuildFilter(host, port);
                string path = string.IsNullOrEmpty(options.PcapPath)
                    ? CaptureLocator.DefaultPath(host)
                    : options.PcapPath;

                WiresharkCapture started = new WiresharkCapture(tshark, captureInterface, filter, path);
                string error;
                if (!started.Start(out error))
                {
                    result.PcapNote = error;
                    result.PcapPath = "";
                    result.SetModule("wireshark", ModuleStatus.Failed, Fmt.Clip(error, 300));
                    AddLog(result, log, "Wireshark: запись не запущена — " + error);
                    return null;
                }

                result.PcapPath = path;
                result.PcapNote = "фильтр: " + (string.IsNullOrEmpty(filter) ? "весь трафик" : filter);
                result.SetModule("wireshark", ModuleStatus.Ok, "");
                AddLog(result, log, "Wireshark: запись трафика " +
                    (string.IsNullOrEmpty(filter) ? "" : "(" + filter + ") ") + "в " + path);
                return started;
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                result.PcapNote = "ошибка записи: " + ex.Message;
                result.SetModule("wireshark", ModuleStatus.Failed, Fmt.Clip(ex.Message, 300));
                AddLog(result, log, "Wireshark: " + ex.Message);
                return null;
            }
        }

        private static void StopCapture(ScanResult result, WiresharkCapture capture)
        {
            if (capture == null)
            {
                return;
            }

            try
            {
                int packets;
                string error;
                if (!capture.Stop(out packets, out error))
                {
                    result.PcapPackets = packets;
                    result.PcapNote = AppendNote(result.PcapNote, error);
                    result.SetModule("wireshark", ModuleStatus.Failed, Fmt.Clip(error, 300));
                    AddLog(result, null, "Wireshark: " + error);
                    return;
                }

                result.PcapPath = capture.PathName;
                result.PcapPackets = packets;
                if (packets <= 0)
                {
                    result.PcapNote = AppendNote(result.PcapNote,
                        "файл записан, но пакетов нет (проверьте фильтр и интерфейс)");
                    result.SetModule("wireshark", ModuleStatus.Skipped, Fmt.Clip(result.PcapNote, 300));
                    AddLog(result, null, "Wireshark: " + result.PcapNote);
                    return;
                }

                result.SetModule("wireshark", ModuleStatus.Ok, "");
                AddLog(result, null, "Wireshark: сохранено пакетов " + packets + " в " + result.PcapPath);
            }
            catch (Exception ex)
            {
                result.PcapNote = AppendNote(result.PcapNote, "ошибка остановки записи: " + ex.Message);
                result.SetModule("wireshark", ModuleStatus.Failed, Fmt.Clip(ex.Message, 300));
                AddLog(result, null, "Wireshark: " + ex.Message);
            }
        }

        private static void RunNuclei(ScanResult result, ScanOptions options, string url,
            IProgress<AuditProgress> progress, CancellationToken token, Action<string> log)
        {
            string exe = NucleiLocator.FindExecutable(options.NucleiPath);
            if (exe == "")
            {
                result.NucleiNote = "nuclei.exe не найден";
                result.SetModule("nuclei", ModuleStatus.Missing, result.NucleiNote);
                AddLog(result, log, "Nuclei не найден: положите portable-сборку в tools\\nuclei.exe " +
                    "или укажите путь в настройках");
                return;
            }

            AddLog(result, log, "Nuclei: " + exe);
            try
            {
                string version;
                int templateCount;
                string error;
                List<Finding> findings = NucleiScanner.Scan(exe, url, options.NucleiTimeoutMinutes,
                    progress, token, log, out version, out templateCount, out error);

                result.NucleiVersion = version;
                result.NucleiTemplateCount = templateCount;
                result.NucleiNote = error;
                result.SetModule("nuclei", StatusFromError(error), error);
                if (findings.Count > 0)
                {
                    result.Findings = KnowledgeBase.AddSecondary(result.Findings, findings);
                    AddLog(result, log, "Находок Nuclei: " + findings.Count +
                        ", всего: " + result.Findings.Count);
                }
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                result.NucleiNote = "ошибка Nuclei: " + ex.Message;
                result.SetModule("nuclei", ModuleStatus.Failed, result.NucleiNote);
                AddLog(result, log, "Ошибка Nuclei: " + ex.Message);
            }
        }

        private static void RunFfuf(ScanResult result, ScanOptions options, string root,
            IProgress<AuditProgress> progress, CancellationToken token, Action<string> log)
        {
            string exe = FfufLocator.FindExecutable(options.FfufPath);
            if (exe == "")
            {
                result.FfufNote = "ffuf.exe не найден";
                result.SetModule("ffuf", ModuleStatus.Missing, result.FfufNote);
                AddLog(result, log, "Ffuf не найден: положите ffuf.exe в tools\\ffuf.exe " +
                    "или укажите путь в настройках");
                return;
            }

            string wordlist = FfufLocator.FindWordlist(options.FfufWordlist);
            if (wordlist == "")
            {
                result.FfufNote = "словарь ffuf не найден";
                result.SetModule("ffuf", ModuleStatus.Missing, result.FfufNote);
                AddLog(result, log, "Ffuf: не найден словарь tools\\wordlists\\common.txt");
                return;
            }

            AddLog(result, log, "Ffuf: " + exe);
            try
            {
                string version;
                int paths;
                string error;
                List<Finding> findings = FfufScanner.Scan(exe, wordlist, root, 5,
                    progress, token, log, out version, out paths, out error);

                result.FfufVersion = version;
                result.FfufPaths = paths;
                result.FfufNote = string.IsNullOrEmpty(error) && findings.Count == 0
                    ? "новых путей не найдено"
                    : error;
                result.SetModule("ffuf", StatusFromError(error), error);

                if (findings.Count > 0)
                {
                    result.Findings = KnowledgeBase.AddSecondary(result.Findings, findings);
                    foreach (Finding finding in findings)
                    {
                        foreach (string url in finding.Urls)
                        {
                            if (!string.IsNullOrEmpty(url) && !result.DiscoveredUrls.Contains(url))
                            {
                                result.DiscoveredUrls.Add(url);
                            }
                        }
                    }
                    AddLog(result, log, "Находок ffuf: " + findings.Count +
                        ", всего: " + result.Findings.Count);
                }
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                result.FfufNote = "ошибка ffuf: " + ex.Message;
                result.SetModule("ffuf", ModuleStatus.Failed, result.FfufNote);
                AddLog(result, log, "Ошибка ffuf: " + ex.Message);
            }
        }

        private static void RunSqlmap(ScanResult result, ScanOptions options, string normalized,
            IProgress<AuditProgress> progress, CancellationToken token, Action<string> log)
        {
            string python = SqlmapLocator.FindPython(options.SqlmapPython);
            string script = SqlmapLocator.FindScript(options.SqlmapScript);
            if (!SqlmapLocator.IsAvailable(python, script))
            {
                result.SqlmapNote = "python.exe или sqlmap.py не найдены";
                result.SetModule("sqlmap", ModuleStatus.Missing, result.SqlmapNote);
                AddLog(result, log, "sqlmap не найден: положите portable Python в tools\\python " +
                    "и sqlmap в tools\\sqlmap или укажите путь в настройках");
                return;
            }

            List<string> urls = CandidateUrls(result, normalized);
            if (urls.Count == 0)
            {
                result.SqlmapNote = "нет URL с параметрами для проверки";
                result.SetModule("sqlmap", ModuleStatus.Skipped, result.SqlmapNote);
                AddLog(result, log, "sqlmap: в найденных адресах нет параметров запроса");
                return;
            }

            result.SqlmapUrls = urls.Count;
            try
            {
                result.SqlmapVersion = SqlmapScanner.Check(python, script, token);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch { }
            int confirmed = 0;
            string sqlmapStatus = ModuleStatus.Ok;
            AddLog(result, log, "sqlmap: URL для проверки " + urls.Count +
                ", лимит " + options.SqlmapTimeoutMinutes + " мин на адрес");

            foreach (string url in urls)
            {
                token.ThrowIfCancellationRequested();
                try
                {
                    string error;
                    List<Finding> findings = SqlmapScanner.Scan(python, script, url,
                        options.SqlmapTimeoutMinutes, progress, token, log, out error);
                    if (!string.IsNullOrEmpty(error))
                    {
                        result.SqlmapNote = AppendNote(result.SqlmapNote, error);
                        sqlmapStatus = WorseStatus(sqlmapStatus, StatusFromError(error));
                    }
                    if (findings.Count > 0)
                    {
                        confirmed += findings.Count;
                        result.Findings = KnowledgeBase.AddSecondary(result.Findings, findings);
                    }
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    result.SqlmapNote = AppendNote(result.SqlmapNote,
                        "ошибка sqlmap для " + url + ": " + ex.Message);
                    sqlmapStatus = ModuleStatus.Failed;
                    AddLog(result, log, "Ошибка sqlmap: " + ex.Message);
                }
            }

            if (confirmed == 0 && string.IsNullOrEmpty(result.SqlmapNote))
            {
                result.SqlmapNote = "проверено адресов: " + urls.Count + ", инъекций не найдено";
            }
            else if (confirmed > 0)
            {
                result.SqlmapNote = AppendNote(result.SqlmapNote,
                    "подтверждено инъекций: " + confirmed);
            }
            result.SetModule("sqlmap", sqlmapStatus, sqlmapStatus == ModuleStatus.Ok ? "" : result.SqlmapNote);
            AddLog(result, log, "sqlmap: " + (result.SqlmapNote == null ? "готово" : result.SqlmapNote));
        }

        private static void RunPassiveXss(ScanResult result, ScanOptions options, string normalized,
            IProgress<AuditProgress> progress, CancellationToken token, Action<string> log)
        {
            try
            {
                Report(progress, "XSS", 96, "Поиск отражений параметров в HTML…");
                PassiveXssResult run = PassiveXss.Scan(normalized, result.DiscoveredUrls,
                    6, 3, token, log);
                result.XssUrls = run.Urls;
                result.XssNote = run.Note;

                if (run.Findings.Count > 0)
                {
                    result.Findings = KnowledgeBase.AddSecondary(result.Findings, run.Findings);
                }

                if (run.Urls == 0)
                {
                    result.SetModule("xss", ModuleStatus.Skipped, run.Note);
                }
                else
                {
                    result.SetModule("xss", ModuleStatus.Ok, "");
                }

                AddLog(result, log, "Пассивный XSS: " + run.Note +
                    (run.Findings.Count > 0 ? ", находок: " + run.Findings.Count : ""));
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                result.XssNote = "ошибка: " + ex.Message;
                result.SetModule("xss", ModuleStatus.Failed, Fmt.Clip(ex.Message, 300));
                AddLog(result, log, "XSS: " + ex.Message);
            }
        }

        private static void RunPayloadProbes(ScanResult result, ScanOptions options, string normalized,
            IProgress<AuditProgress> progress, CancellationToken token, Action<string> log)
        {
            result.PayloadsVersion = "master";
            try
            {
                Report(progress, "Payloads", 98, "Загрузка библиотеки PayloadsAllTheThings…");
                PayloadLibrary library = PayloadLibrary.Load(options.PayloadsPath, 60000);
                result.PayloadsEntries = library.Stats.Entries;
                result.PayloadsCategories = library.Stats.Categories;
                result.PayloadsNote = library.Stats.Error;
                if (library.Stats.Entries == 0)
                {
                    // Без библиотеки пробы всё равно идут на встроенных безобидных payload'ах.
                    AddLog(result, log, "PayloadsAllTheThings: " + result.PayloadsNote +
                        " — используются встроенные payload'ы");
                }
                else
                {
                    AddLog(result, log, "PayloadsAllTheThings: категорий " +
                        library.Stats.Categories + ", записей " + library.Stats.Entries);
                }

                ProbeOptions probe = new ProbeOptions();
                probe.MaxPayloads = Math.Max(1, Math.Min(5, options.ProbePayloadLimit));
                probe.TimeoutSeconds = Math.Max(3, Math.Min(30, options.ProbeTimeoutSeconds));
                probe.MaxRequests = 120;
                probe.MaxUrls = 8;

                List<string> urls = new List<string>();
                foreach (string url in result.DiscoveredUrls)
                {
                    urls.Add(url);
                }
                foreach (Finding finding in result.Findings)
                {
                    if (!string.IsNullOrEmpty(finding.Url))
                    {
                        urls.Add(finding.Url);
                    }
                    foreach (string url in finding.Urls)
                    {
                        urls.Add(url);
                    }
                }

                Report(progress, "Payloads", 99, "Безопасные пробы по библиотеке…");
                ProbeRunResult run = PayloadProbeEngine.Run(normalized, urls, library, probe, token, log);
                result.ProbeRequests = run.Requests;
                result.ProbeUrls = run.Urls;
                result.ProbeNote = run.Note;
                if (!string.IsNullOrEmpty(run.Error))
                {
                    result.ProbeNote = AppendNote(result.ProbeNote, run.Error);
                    result.SetModule("payloads", ModuleStatus.Failed, run.Error);
                }
                else if (run.Urls == 0)
                {
                    result.SetModule("payloads", ModuleStatus.Skipped, run.Note);
                }
                else
                {
                    result.SetModule("payloads", ModuleStatus.Ok, "");
                }
                if (run.Findings.Count > 0)
                {
                    result.Findings = KnowledgeBase.AddSecondary(result.Findings, run.Findings);
                    AddLog(result, log, "Payloads: находок " + run.Findings.Count +
                        ", всего " + result.Findings.Count);
                }
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                result.PayloadsNote = "ошибка библиотеки: " + ex.Message;
                result.SetModule("payloads", ModuleStatus.Failed, result.PayloadsNote);
                result.ProbeNote = AppendNote(result.ProbeNote, "пробы не выполнены: " + ex.Message);
                AddLog(result, log, "Payloads: " + ex.Message);
            }
        }

        private static List<string> CandidateUrls(ScanResult result, string normalized)
        {
            List<string> urls = new List<string>();
            string host = "";
            try
            {
                host = new Uri(normalized).Host;
            }
            catch { }

            AddCandidate(urls, normalized, host);
            // Сначала адреса, где параметр похож на идентификатор: там инъекция
            // вероятнее и проверка окупается быстрее.
            foreach (string url in result.DiscoveredUrls)
            {
                if (IsLikelyInjectable(url))
                {
                    AddCandidate(urls, url, host);
                }
            }
            foreach (string url in result.DiscoveredUrls)
            {
                AddCandidate(urls, url, host);
            }
            foreach (Finding finding in result.Findings)
            {
                AddCandidate(urls, finding.Url, host);
                foreach (string url in finding.Urls)
                {
                    AddCandidate(urls, url, host);
                }
                if (urls.Count >= SqlmapScanner.MaxUrls)
                {
                    break;
                }
            }

            if (urls.Count > SqlmapScanner.MaxUrls)
            {
                urls.RemoveRange(SqlmapScanner.MaxUrls, urls.Count - SqlmapScanner.MaxUrls);
            }
            return urls;
        }

        private static bool IsLikelyInjectable(string url)
        {
            if (string.IsNullOrEmpty(url))
            {
                return false;
            }
            string lower = url.ToLowerInvariant();
            string[] tokens = new string[]
            {
                "id=", "item", "product", "user", "account", "page=", "cat=", "category",
                "news", "post", "article", "order", "file=", "path=", "url=", "q=", "search"
            };
            foreach (string token in tokens)
            {
                if (lower.IndexOf(token, StringComparison.Ordinal) >= 0)
                {
                    return true;
                }
            }
            return false;
        }

        private static void AddCandidate(List<string> urls, string url, string host)
        {
            if (urls.Count >= SqlmapScanner.MaxUrls || string.IsNullOrEmpty(url))
            {
                return;
            }
            if (url.IndexOf('?') < 0)
            {
                return;
            }
            string lower = url.ToLowerInvariant();
            if (lower.Contains("logout") || lower.Contains("signout") || lower.Contains("logoff"))
            {
                return;
            }
            try
            {
                Uri uri = new Uri(url);
                if (!string.IsNullOrEmpty(host) &&
                    !string.Equals(uri.Host, host, StringComparison.OrdinalIgnoreCase))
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

        /// <summary>Передаёт в ZAP пути, найденные ffuf, чтобы паук и активный анализ их учли.</summary>
        private static int SeedZap(ZapClient client, List<string> urls, string host, bool subdomains,
            CancellationToken token)
        {
            int seeded = 0;
            int errors = 0;
            foreach (string url in new List<string>(urls))
            {
                token.ThrowIfCancellationRequested();
                if (seeded >= 40 || errors >= 3)
                {
                    break;
                }
                if (!UrlInScope(url, host, subdomains))
                {
                    continue;
                }
                try
                {
                    client.AccessUrl(url);
                    seeded++;
                }
                catch (ZapApiException)
                {
                    errors++;
                }
            }
            return seeded;
        }

        /// <summary>Точное сравнение хоста (подстрока пропускала example.com.evil.org).</summary>
        public static bool UrlInScope(string url, string host, bool subdomains)
        {
            Uri uri;
            if (string.IsNullOrEmpty(url) || string.IsNullOrEmpty(host) ||
                !Uri.TryCreate(url, UriKind.Absolute, out uri))
            {
                return false;
            }
            if (string.Equals(uri.Host, host, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
            return subdomains && uri.Host.EndsWith("." + host, StringComparison.OrdinalIgnoreCase);
        }

        private static string StatusFromError(string error)
        {
            if (string.IsNullOrEmpty(error))
            {
                return ModuleStatus.Ok;
            }
            if (error.IndexOf("таймаут", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                return ModuleStatus.Timeout;
            }
            if (error.IndexOf("не установлен", StringComparison.OrdinalIgnoreCase) >= 0 ||
                error.IndexOf("не найден", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                return ModuleStatus.Missing;
            }
            return ModuleStatus.Failed;
        }

        private static string WorseStatus(string current, string next)
        {
            string[] order = new string[] { ModuleStatus.Ok, ModuleStatus.Timeout, ModuleStatus.Missing, ModuleStatus.Failed };
            return Array.IndexOf(order, next) > Array.IndexOf(order, current) ? next : current;
        }

        private static string AppendNote(string current, string addition)
        {
            if (string.IsNullOrEmpty(current))
            {
                return addition;
            }
            return current + "; " + addition;
        }

        private static string BuildInclude(string host, bool subdomains)
        {
            string escaped = UrlTools.EscapeRegex(host);
            if (subdomains && !IsIp(host))
            {
                escaped = "([a-z0-9-]+\\.)*" + escaped;
            }
            return "(?i)^https?://" + escaped + "(:\\d+)?/.*$";
        }

        private static bool IsIp(string host)
        {
            System.Net.IPAddress address;
            return System.Net.IPAddress.TryParse(host, out address);
        }

        private static void Report(IProgress<AuditProgress> progress, string stage, int percent, string message)
        {
            if (progress != null)
            {
                progress.Report(new AuditProgress(stage, Math.Max(0, Math.Min(100, percent)), message));
            }
        }

        /// <summary>
        /// Переводит внутреннюю шкалу запуска ZAP (4–10%) в общую шкалу проверки,
        /// чтобы прогресс не откатывался назад после предварительного анализа.
        /// </summary>
        private sealed class StageProgress : IProgress<AuditProgress>
        {
            private readonly IProgress<AuditProgress> _inner;
            private readonly string _stage;
            private readonly int _from;
            private readonly int _to;

            public StageProgress(IProgress<AuditProgress> inner, string stage, int from, int to)
            {
                _inner = inner;
                _stage = stage;
                _from = from;
                _to = to;
            }

            public void Report(AuditProgress value)
            {
                if (_inner == null || value == null)
                {
                    return;
                }
                int percent = _from + Math.Max(0, Math.Min(100, value.Percent)) * (_to - _from) / 100;
                _inner.Report(new AuditProgress(_stage, percent, value.Message));
            }
        }

        private static void AddLog(ScanResult result, Action<string> log, string message)
        {
            string line = DateTime.Now.ToString("HH:mm:ss") + "  " + message;
            result.Log.Add(line);
            if (log != null)
            {
                try { log(line); } catch { }
            }
        }
    }
}
