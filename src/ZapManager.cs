using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace ZapAudit
{
    public sealed class ZapManager : IDisposable
    {
        private Process _process;
        private ZapClient _client;
        private readonly StringBuilder _tail = new StringBuilder();
        private readonly object _tailSync = new object();
        private string _sessionPath;

        public ZapClient Client
        {
            get { return _client; }
        }

        public int Port { get; private set; }
        public string Version { get; private set; }
        public string Tail
        {
            get
            {
                lock (_tailSync)
                {
                    return _tail.ToString();
                }
            }
        }

        public bool IsRunning
        {
            get
            {
                try
                {
                    return _process != null && !_process.HasExited && _client != null;
                }
                catch
                {
                    return false;
                }
            }
        }

        public void Start(AppConfig config, IProgress<AuditProgress> progress)
        {
            if (_process != null)
            {
                return;
            }

            string zapDir = ZapLocator.FindDirectory(config.ZapDirectory);
            if (zapDir == "")
            {
                throw new InvalidOperationException(
                    "OWASP ZAP не найден. Укажите папку установки ZAP в настройках.\n" +
                    "Скачать: https://www.zaproxy.org/download/");
            }

            string jar = ZapLocator.FindJar(zapDir);
            if (jar == "")
            {
                throw new InvalidOperationException("В папке ZAP не найден zap-*.jar: " + zapDir);
            }

            if (IsZapProcessRunning())
            {
                throw new InvalidOperationException(
                    "OWASP ZAP уже запущен. Закройте его и повторите проверку — " +
                    "приложение запускает отдельный экземпляр ZAP для аудита.");
            }

            string java = ZapLocator.FindJava(config.JavaPath);
            Port = FindFreePort(config.ZapPort);
            string key = RandomKey();

            string sessions = Path.Combine(Trace.Directory, "sessions");
            if (!System.IO.Directory.Exists(sessions))
            {
                System.IO.Directory.CreateDirectory(sessions);
            }
            _sessionPath = Path.Combine(sessions, "audit-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".session");

            string arguments =
                "-Xmx1024m -jar " + ProcessRunner.Quote(jar) + " -daemon -host 127.0.0.1 -port " + Port +
                " -config api.key=" + key +
                " -newsession " + ProcessRunner.Quote(_sessionPath) +
                " -silent -nostdout";

            Trace.Write("ZAP start: " + java + " " + arguments);

            ProcessStartInfo info = new ProcessStartInfo(java, arguments);
            info.WorkingDirectory = zapDir;
            info.UseShellExecute = false;
            info.CreateNoWindow = true;
            info.RedirectStandardOutput = true;
            info.RedirectStandardError = true;

            _process = new Process();
            _process.StartInfo = info;
            _process.OutputDataReceived += delegate(object sender, DataReceivedEventArgs e)
            {
                AppendTail(e.Data);
            };
            _process.ErrorDataReceived += delegate(object sender, DataReceivedEventArgs e)
            {
                AppendTail(e.Data);
            };

            _process.Start();
            ChildProcessJob.Attach(_process);
            _process.BeginOutputReadLine();
            _process.BeginErrorReadLine();

            _client = new ZapClient(Port, key);

            progress.Report(new AuditProgress("ZAP", 4, "Запуск OWASP ZAP…"));
            Exception last = null;

            for (int i = 0; i < 90; i++)
            {
                Thread.Sleep(1000);

                try
                {
                    if (_process.HasExited)
                    {
                        throw new InvalidOperationException(
                            "ZAP завершился при запуске (код " + _process.ExitCode + ").\n" +
                            TailHint() + "\n" + Tail);
                    }
                }
                catch (InvalidOperationException)
                {
                    throw;
                }
                catch
                {
                    // HasExited can throw while the process is starting.
                }

                try
                {
                    Version = _client.Version();
                    if (!string.IsNullOrEmpty(Version))
                    {
                        Trace.Write("ZAP ready: " + Version + " on port " + Port);
                        progress.Report(new AuditProgress("ZAP", 10,
                            "OWASP ZAP " + Version + " готов (порт " + Port + ")"));
                        return;
                    }
                }
                catch (Exception ex)
                {
                    last = ex;
                }

                if (i > 0 && i % 5 == 0)
                {
                    progress.Report(new AuditProgress("ZAP", 4 + Math.Min(6, i / 10),
                        "Ожидание ZAP… " + (i + 1) + " с"));
                }
            }

            Stop();
            throw new InvalidOperationException(
                "ZAP не ответил за 90 секунд. " + (last == null ? "" : last.Message) +
                "\n" + TailHint() + "\n" + Tail);
        }

        public void Stop()
        {
            try
            {
                if (_client != null)
                {
                    _client.Shutdown();
                }
            }
            catch { }

            try
            {
                if (_process != null && !_process.HasExited)
                {
                    if (!_process.WaitForExit(6000))
                    {
                        _process.Kill();
                        _process.WaitForExit(3000);
                    }
                }
            }
            catch { }
            finally
            {
                try
                {
                    if (_process != null)
                    {
                        _process.Dispose();
                    }
                }
                catch { }
                _process = null;
                _client = null;
                Version = "";
            }
        }

        public void Dispose()
        {
            Stop();
        }

        private void AppendTail(string line)
        {
            if (line == null)
            {
                return;
            }
            lock (_tailSync)
            {
                _tail.AppendLine(line);
                if (_tail.Length > 6000)
                {
                    _tail.Remove(0, _tail.Length - 6000);
                }
            }
        }

        private string TailHint()
        {
            string home = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "ZAP", "zap.log");
            return "Журнал ZAP: " + home;
        }

        private static bool IsZapProcessRunning()
        {
            try
            {
                return Process.GetProcessesByName("ZAP").Length > 0;
            }
            catch
            {
                return false;
            }
        }

        private static string RandomKey()
        {
            byte[] bytes = new byte[16];
            using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
            {
                rng.GetBytes(bytes);
            }

            StringBuilder sb = new StringBuilder(bytes.Length * 2);
            foreach (byte b in bytes)
            {
                sb.Append(b.ToString("x2"));
            }
            return sb.ToString();
        }

        private static int FindFreePort(int preferred)
        {
            for (int port = preferred; port < preferred + 30 && port < 65000; port++)
            {
                TcpListener listener = null;
                try
                {
                    listener = new TcpListener(IPAddress.Loopback, port);
                    listener.Start();
                    listener.Stop();
                    return port;
                }
                catch
                {
                    if (listener != null)
                    {
                        try { listener.Stop(); } catch { }
                    }
                }
            }
            throw new InvalidOperationException("Не удалось найти свободный локальный порт для ZAP.");
        }
    }
}
