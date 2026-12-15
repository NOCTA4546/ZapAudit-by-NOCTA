using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace ZapAudit
{
    /// <summary>
    /// Поиск portable-сборки k6: явный путь, папка tools рядом с программой, PATH.
    /// </summary>
    public static class K6Locator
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
                        string inside = Path.Combine(trimmed, "k6.exe");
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
                Path.Combine(baseDir, "tools", "k6.exe"),
                Path.Combine(baseDir, "k6.exe"),
                Path.Combine(baseDir, "k6", "k6.exe")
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

            string[] common = new string[]
            {
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "k6", "k6.exe"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "k6", "k6.exe")
            };
            foreach (string candidate in common)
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
                        string candidate = Path.Combine(part.Trim(), "k6.exe");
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
    }

    /// <summary>
    /// Управляемая нагрузочная проверка через k6. Всегда один адрес и один
    /// источник трафика. Никакой смены IP, прокси и распределённых ботов.
    /// </summary>
    public static class LoadTestRunner
    {
        public const int MaxRate = 200;
        public const int MaxDurationSeconds = 300;
        public const int MaxVus = 200;

        private sealed class ExecResult
        {
            public int ExitCode;
            public string StdOut = "";
            public string StdErr = "";
            public bool TimedOut;
            public bool Cancelled;
        }

        public static string Check(string exe, CancellationToken token)
        {
            ExecResult result = Execute(exe, "version", 30000, token);
            if (result.Cancelled)
            {
                throw new OperationCanceledException(token);
            }

            string text = (result.StdOut + "\n" + result.StdErr).Trim();
            Match match = Regex.Match(text, @"v(\d+\.\d+\.\d+)");
            if (!match.Success)
            {
                throw new InvalidOperationException(
                    "k6.exe не ответил на команду version. Проверьте, что это официальная сборка k6.");
            }
            return match.Groups[1].Value;
        }

        public static LoadTestResult Run(LoadTestOptions options, IProgress<LoadTestProgress> progress,
            CancellationToken token, Action<string> log)
        {
            if (options == null)
            {
                throw new ArgumentNullException("options");
            }
            Validate(options);

            string exe = K6Locator.FindExecutable(options.K6Path);
            if (exe == "")
            {
                throw new InvalidOperationException(
                    "k6.exe не найден. Положите portable-сборку в tools\\k6.exe или укажите путь вручную.");
            }

            LoadTestResult result = new LoadTestResult();
            result.Url = options.Url;
            result.Rate = options.Rate;
            result.DurationSeconds = options.DurationSeconds;
            result.Started = DateTime.Now;

            string version = Check(exe, token);
            result.K6Version = version;
            Report(progress, "k6", 3, "k6 " + version + " готов");

            string scriptFile = Path.Combine(Path.GetTempPath(),
                "zapaudit-k6-" + Guid.NewGuid().ToString("N") + ".js");
            string summaryFile = Path.Combine(Path.GetTempPath(),
                "zapaudit-k6-" + Guid.NewGuid().ToString("N") + ".json");
            string liveFile = Path.Combine(Path.GetTempPath(),
                "zapaudit-k6-" + Guid.NewGuid().ToString("N") + ".jsonl");
            result.SummaryFile = summaryFile;

            K6LiveStats live = new K6LiveStats();
            ManualResetEvent liveStop = new ManualResetEvent(false);
            Thread liveThread = null;

            try
            {
                File.WriteAllText(scriptFile, BuildScript(options), new UTF8Encoding(false));

                StringBuilder args = new StringBuilder();
                args.Append("run --quiet --no-color --no-usage-report");
                args.Append(" --summary-export ").Append(ProcessRunner.Quote(summaryFile));
                args.Append(" --summary-trend-stats \"avg,min,med,max,p(90),p(95),p(99)\"");
                args.Append(" --out ").Append(ProcessRunner.Quote("json=" + liveFile));
                args.Append(" ").Append(ProcessRunner.Quote(scriptFile));

                // Живой поток метрик читается отдельным потоком: пока k6 работает,
                // интерфейс показывает реальные запросы, RPS и ошибки.
                liveThread = new Thread(delegate()
                {
                    TailLive(liveFile, live, progress, options.DurationSeconds, liveStop);
                });
                liveThread.IsBackground = true;
                liveThread.Start();

                AddLog(log, "k6: " + options.Rate + " запросов/с, " + options.DurationSeconds +
                    " с, один источник (" + exe + ")");
                Report(progress, "Нагрузка", 5,
                    "k6: отправка запросов с постоянной скоростью " + options.Rate + "/с…");

                ExecResult run = Execute(exe, args.ToString(),
                    (options.DurationSeconds + 60) * 1000, token);

                if (run.Cancelled)
                {
                    throw new OperationCanceledException(token);
                }

                result.ExitCode = run.ExitCode;
                if (run.TimedOut)
                {
                    result.Error = "k6 остановлен по таймауту. Проверьте доступность цели и повторите с меньшей нагрузкой.";
                }

                Report(progress, "Результаты", 94, "k6: разбор метрик…");
                if (File.Exists(summaryFile))
                {
                    ParseSummary(File.ReadAllText(summaryFile, Encoding.UTF8), result);
                }
                else if (string.IsNullOrEmpty(result.Error))
                {
                    result.Error = "k6 не сохранил итоговые метрики. " +
                        Fmt.Clip(run.StdErr, 400);
                }

                // Если итоговый файл не разобрался, показываем данные живого потока.
                if (result.Requests == 0 && live.Requests > 0)
                {
                    result.Requests = live.Requests;
                    result.RequestsPerSecond = live.Rps(DateTime.Now - result.Started);
                    result.FailedRate = live.FailedRate;
                    result.AvgMs = live.AverageMs;
                    result.P95Ms = live.Percentile(95);
                    result.P99Ms = live.Percentile(99);
                    result.VusMax = live.Vus > 0 ? live.Vus : result.VusMax;
                    result.Error = "";
                }
                if (result.DataSent == 0)
                {
                    result.DataSent = live.DataSent;
                }
                if (result.DataReceived == 0)
                {
                    result.DataReceived = live.DataReceived;
                }

                if (result.ExitCode != 0 && string.IsNullOrEmpty(result.Error))
                {
                    result.Note = "k6 завершился с кодом " + result.ExitCode +
                        ". Метрики сохранены, проверьте журнал.";
                }

                if (string.IsNullOrEmpty(result.Note) && string.IsNullOrEmpty(result.Error))
                {
                    result.Note = BuildNote(result);
                }

                AddLog(log, "k6: запросов " + Fmt.Number(result.Requests) +
                    ", RPS " + result.RequestsPerSecond.ToString("0.0", CultureInfo.CurrentCulture) +
                    ", ошибок " + (result.FailedRate * 100).ToString("0.0", CultureInfo.CurrentCulture) + "%" +
                    ", p95 " + result.P95Ms.ToString("0", CultureInfo.CurrentCulture) + " мс" +
                    ", трафик " + Fmt.Bytes(result.DataSent + result.DataReceived));
            }
            finally
            {
                liveStop.Set();
                if (liveThread != null)
                {
                    try { liveThread.Join(2000); } catch { }
                }
                result.Finished = DateTime.Now;
                TryDelete(scriptFile);
                TryDelete(liveFile);
            }

            Report(progress, "Готово", 100, "Нагрузочная проверка завершена");
            return result;
        }

        public static void Validate(LoadTestOptions options)
        {
            if (options.Rate < 1 || options.Rate > MaxRate)
            {
                throw new ArgumentException("Скорость должна быть от 1 до " + MaxRate + " запросов в секунду.");
            }
            if (options.DurationSeconds < 10 || options.DurationSeconds > MaxDurationSeconds)
            {
                throw new ArgumentException("Длительность должна быть от 10 до " + MaxDurationSeconds + " секунд.");
            }
            if (options.MaxVus < 1 || options.MaxVus > MaxVus)
            {
                throw new ArgumentException("Число виртуальных пользователей должно быть от 1 до " + MaxVus + ".");
            }
            if (string.IsNullOrEmpty(options.Url))
            {
                throw new ArgumentException("Не указан адрес цели.");
            }
        }

        public static string BuildScript(LoadTestOptions options)
        {
            int preVus = Math.Min(50, Math.Max(5, options.Rate));
            int maxVus = Math.Min(MaxVus, Math.Max(20, options.Rate * 3));

            StringBuilder js = new StringBuilder();
            js.AppendLine("import http from 'k6/http';");
            js.AppendLine();
            js.AppendLine("export const options = {");
            js.AppendLine("  scenarios: {");
            js.AppendLine("    load: {");
            js.AppendLine("      executor: 'constant-arrival-rate',");
            js.AppendLine("      rate: " + options.Rate + ",");
            js.AppendLine("      timeUnit: '1s',");
            js.AppendLine("      duration: '" + options.DurationSeconds + "s',");
            js.AppendLine("      preAllocatedVUs: " + preVus + ",");
            js.AppendLine("      maxVUs: " + maxVus + ",");
            js.AppendLine("      gracefulStop: '5s'");
            js.AppendLine("    }");
            js.AppendLine("  }");
            js.AppendLine("};");
            js.AppendLine();
            js.AppendLine("export default function () {");
            js.AppendLine("  http.get('" + JavaScriptString(options.Url) + "', {");
            js.AppendLine("    redirects: 5,");
            js.AppendLine("    timeout: '10s',");
            js.AppendLine("    tags: { name: 'ZapAuditLoad' }");
            js.AppendLine("  });");
            js.AppendLine("}");
            return js.ToString();
        }

        public static void ParseSummary(string text, LoadTestResult result)
        {
            Dictionary<string, object> root = Json.Object(Json.Parse(text));
            if (root == null || !root.ContainsKey("metrics"))
            {
                result.Error = "Не удалось разобрать итоговые метрики k6.";
                return;
            }

            Dictionary<string, object> metrics = Json.Object(root["metrics"]);
            if (metrics == null)
            {
                result.Error = "В ответе k6 нет блока metrics.";
                return;
            }

            Dictionary<string, object> requests = Metric(metrics, "http_reqs");
            Dictionary<string, object> failed = Metric(metrics, "http_req_failed");
            Dictionary<string, object> duration = Metric(metrics, "http_req_duration");
            Dictionary<string, object> vus = Metric(metrics, "vus_max");
            Dictionary<string, object> sent = Metric(metrics, "data_sent");
            Dictionary<string, object> received = Metric(metrics, "data_received");

            result.Requests = (long)Number(requests, "count");
            result.RequestsPerSecond = Number(requests, "rate");
            result.DataSent = (long)Number(sent, "count");
            result.DataReceived = (long)Number(received, "count");

            double failedValue = Number(failed, "value");
            result.FailedRate = Math.Max(0, Math.Min(1, failedValue));

            result.AvgMs = Number(duration, "avg");
            result.P95Ms = Number(duration, "p(95)");
            result.P99Ms = Number(duration, "p(99)");
            result.MaxMs = Number(duration, "max");
            result.VusMax = (int)Number(vus, "value");

            if (result.Requests == 0)
            {
                result.Error = "k6 не выполнил ни одного запроса. Проверьте адрес и доступность цели.";
            }
        }

        public static Dictionary<string, object> ToReport(LoadTestResult result)
        {
            Dictionary<string, object> report = new Dictionary<string, object>();
            report["tool"] = "ZapAudit / k6";
            report["url"] = result.Url;
            report["k6Version"] = result.K6Version;
            report["started"] = result.Started.ToString("yyyy-MM-dd HH:mm:ss");
            report["finished"] = result.Finished.ToString("yyyy-MM-dd HH:mm:ss");
            report["rate"] = result.Rate;
            report["durationSeconds"] = result.DurationSeconds;
            report["requests"] = result.Requests;
            report["requestsPerSecond"] = Math.Round(result.RequestsPerSecond, 2);
            report["failedRate"] = Math.Round(result.FailedRate, 4);
            report["dataSentBytes"] = result.DataSent;
            report["dataReceivedBytes"] = result.DataReceived;
            report["dataTotal"] = Fmt.Bytes(result.DataSent + result.DataReceived);
            report["avgMs"] = Math.Round(result.AvgMs, 2);
            report["p95Ms"] = Math.Round(result.P95Ms, 2);
            report["p99Ms"] = Math.Round(result.P99Ms, 2);
            report["maxMs"] = Math.Round(result.MaxMs, 2);
            report["vusMax"] = result.VusMax;
            report["exitCode"] = result.ExitCode;
            report["error"] = result.Error == null ? "" : result.Error;
            report["note"] = result.Note == null ? "" : result.Note;
            report["source"] = "Один источник, без смены IP и прокси";
            return report;
        }

        private static string BuildNote(LoadTestResult result)
        {
            if (result.FailedRate >= 0.5)
            {
                return "Более половины запросов завершились ошибкой. Сервер ограничивает, не успевает " +
                    "или недоступен — снизьте скорость и проверьте журналы.";
            }
            if (result.FailedRate >= 0.05)
            {
                return "Есть ошибки запросов. Возможны ограничение скорости (429), блокировка или " +
                    "нехватка ресурсов. Сравните с журналами сервера.";
            }
            if (result.P95Ms >= 1000)
            {
                return "95-й процентиль выше 1 секунды: под нагрузкой время ответа заметно растёт.";
            }
            return "Ошибок мало, время ответа в норме. Для многорегиональной нагрузки используйте " +
                "Grafana Cloud k6 или собственные агенты — без смены IP и обхода блокировок.";
        }

        private static Dictionary<string, object> Metric(Dictionary<string, object> metrics, string name)
        {
            if (metrics == null || !metrics.ContainsKey(name))
            {
                return null;
            }
            Dictionary<string, object> metric = Json.Object(metrics[name]);
            if (metric == null)
            {
                return null;
            }
            if (metric.ContainsKey("values"))
            {
                Dictionary<string, object> nested = Json.Object(metric["values"]);
                if (nested != null)
                {
                    return nested;
                }
            }
            return metric;
        }

        private static double Number(Dictionary<string, object> obj, string key)
        {
            if (obj == null || !obj.ContainsKey(key) || obj[key] == null)
            {
                return 0;
            }

            object value = obj[key];
            if (value is double)
            {
                return (double)value;
            }
            if (value is float)
            {
                return (float)value;
            }
            if (value is decimal)
            {
                return (double)(decimal)value;
            }
            if (value is int)
            {
                return (int)value;
            }
            if (value is long)
            {
                return (long)value;
            }

            double parsed;
            if (double.TryParse(Convert.ToString(value, CultureInfo.InvariantCulture),
                NumberStyles.Float, CultureInfo.InvariantCulture, out parsed))
            {
                return parsed;
            }
            return 0;
        }

        private static string JavaScriptString(string value)
        {
            if (value == null)
            {
                return "";
            }
            StringBuilder sb = new StringBuilder(value.Length + 8);
            foreach (char c in value)
            {
                switch (c)
                {
                    case '\\': sb.Append("\\\\"); break;
                    case '\'': sb.Append("\\'"); break;
                    case '\r': break;
                    case '\n': sb.Append("\\n"); break;
                    default: sb.Append(c); break;
                }
            }
            return sb.ToString();
        }

        /// <summary>
        /// Читает дописываемый k6 файл `--out json` и раз в 400 мс отправляет
        /// снимок живых метрик. Файл читается с FileShare.ReadWrite, потому что
        /// k6 держит его открытым. Неполные строки не разбираются.
        /// </summary>
        private static void TailLive(string file, K6LiveStats stats,
            IProgress<LoadTestProgress> progress, int durationSeconds, ManualResetEvent stop)
        {
            DateTime started = DateTime.Now;
            long position = 0;
            byte[] buffer = new byte[4 * 1024 * 1024];

            while (!stop.WaitOne(400))
            {
                try
                {
                    if (File.Exists(file))
                    {
                        using (FileStream stream = new FileStream(file, FileMode.Open,
                            FileAccess.Read, FileShare.ReadWrite))
                        {
                            if (stream.Length > position)
                            {
                                stream.Seek(position, SeekOrigin.Begin);
                                int read = stream.Read(buffer, 0, buffer.Length);
                                int lastNewline = -1;
                                for (int i = read - 1; i >= 0; i--)
                                {
                                    if (buffer[i] == (byte)'\n')
                                    {
                                        lastNewline = i;
                                        break;
                                    }
                                }
                                if (lastNewline >= 0)
                                {
                                    string text = Encoding.UTF8.GetString(buffer, 0, lastNewline);
                                    string[] lines = text.Split('\n');
                                    for (int i = 0; i < lines.Length; i++)
                                    {
                                        K6LiveReader.Consume(lines[i].TrimEnd('\r'), stats);
                                    }
                                    position += lastNewline + 1;
                                }
                            }
                        }
                    }
                }
                catch
                {
                    // Файл ещё создаётся или уже удалён — просто ждём следующий такт.
                }

                ReportLive(progress, stats, durationSeconds, started);
            }
        }

        private static void ReportLive(IProgress<LoadTestProgress> progress, K6LiveStats stats,
            int durationSeconds, DateTime started)
        {
            if (progress == null)
            {
                return;
            }

            TimeSpan elapsed = DateTime.Now - started;
            int percent = 5 + (int)Math.Min(90, 90 * elapsed.TotalSeconds /
                Math.Max(1, durationSeconds));

            string message = "k6: " + Fmt.Number(stats.Requests) + " запросов";
            if (elapsed.TotalSeconds >= 1)
            {
                message += " · RPS " + stats.Rps(elapsed).ToString("0.0", CultureInfo.CurrentCulture);
            }
            message += " · ошибок " + (stats.FailedRate * 100).ToString("0.0", CultureInfo.CurrentCulture) + "%";
            if (stats.Requests > 0)
            {
                message += " · p95 " + stats.Percentile(95).ToString("0", CultureInfo.CurrentCulture) + " мс";
            }
            if (stats.Vus > 0)
            {
                message += " · VUs " + stats.Vus;
            }
            if (stats.DataSent + stats.DataReceived > 0)
            {
                message += " · отправлено " + Fmt.Bytes(stats.DataSent) +
                    " · получено " + Fmt.Bytes(stats.DataReceived);
            }

            LoadTestProgress update = new LoadTestProgress("Нагрузка", percent, message);
            update.HasMetrics = true;
            update.Requests = stats.Requests;
            update.Rps = stats.Rps(elapsed);
            update.FailedRate = stats.FailedRate;
            update.P95Ms = stats.Percentile(95);
            update.Vus = stats.Vus;
            update.DataSent = stats.DataSent;
            update.DataReceived = stats.DataReceived;
            progress.Report(update);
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
            try
            {
                startInfo.EnvironmentVariables["K6_NO_USAGE_REPORT"] = "true";
            }
            catch { }

            using (Process process = new Process())
            {
                process.StartInfo = startInfo;
                process.OutputDataReceived += delegate(object sender, DataReceivedEventArgs e)
                {
                    if (e.Data != null)
                    {
                        lock (stdOut) { stdOut.AppendLine(e.Data); }
                    }
                };
                process.ErrorDataReceived += delegate(object sender, DataReceivedEventArgs e)
                {
                    if (e.Data != null)
                    {
                        lock (stdErr) { stdErr.AppendLine(e.Data); }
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

                DateTime deadline = DateTime.Now.AddMilliseconds(Math.Max(5000, timeoutMs));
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

                try { process.WaitForExit(); } catch { }
                if (process.HasExited)
                {
                    try { result.ExitCode = process.ExitCode; } catch { }
                }
            }

            lock (stdOut) { result.StdOut = stdOut.ToString(); }
            lock (stdErr) { result.StdErr = stdErr.ToString(); }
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

        private static void Report(IProgress<LoadTestProgress> progress, string stage, int percent, string message)
        {
            if (progress != null)
            {
                progress.Report(new LoadTestProgress(stage, Math.Max(0, Math.Min(100, percent)), message));
            }
        }

        private static void AddLog(Action<string> log, string message)
        {
            if (log != null)
            {
                log(message);
            }
        }
    }
}
