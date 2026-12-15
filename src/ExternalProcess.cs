using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace ZapAudit
{
    public sealed class ProcessRunResult
    {
        public int ExitCode;
        public string StdOut = "";
        public string StdErr = "";
        public bool TimedOut;
        public bool Cancelled;
    }

    /// <summary>
    /// Единый запуск внешнего консольного движка: таймаут, отмена, перехват
    /// stdout/stderr. Ошибка одного движка не прерывает остальные проверки.
    /// </summary>
    public static class ProcessRunner
    {
        public static ProcessRunResult Run(string exe, string arguments, int timeoutMs, CancellationToken token)
        {
            string workingDirectory = "";
            try
            {
                workingDirectory = Path.GetDirectoryName(exe);
            }
            catch { }
            return Run(exe, arguments, timeoutMs, token, workingDirectory);
        }

        public static ProcessRunResult Run(string exe, string arguments, int timeoutMs,
            CancellationToken token, string workingDirectory)
        {
            ProcessRunResult result = new ProcessRunResult();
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
            if (!string.IsNullOrEmpty(workingDirectory) && Directory.Exists(workingDirectory))
            {
                startInfo.WorkingDirectory = workingDirectory;
            }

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

        public static void Kill(Process process)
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

        /// <summary>
        /// Экранирует один аргумент командной строки по правилам CommandLineToArgvW:
        /// пробелы и кавычки внутри, обратные слэши перед кавычкой и в конце пути.
        /// Без этого путь вида "C:\папка\" или URL с кавычкой ломает разбор аргументов.
        /// </summary>
        public static string Quote(string value)
        {
            if (value == null)
            {
                value = "";
            }
            if (value.Length > 0 && value.IndexOfAny(new char[] { ' ', '\t', '\n', '\v', '"' }) < 0)
            {
                return value;
            }

            StringBuilder sb = new StringBuilder(value.Length + 8);
            sb.Append('"');
            int backslashes = 0;
            foreach (char c in value)
            {
                if (c == '\\')
                {
                    backslashes++;
                    continue;
                }
                if (c == '"')
                {
                    sb.Append('\\', backslashes * 2 + 1);
                    sb.Append('"');
                }
                else
                {
                    sb.Append('\\', backslashes);
                    sb.Append(c);
                }
                backslashes = 0;
            }
            sb.Append('\\', backslashes * 2);
            sb.Append('"');
            return sb.ToString();
        }

        public static string FirstMeaningful(string text)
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
                return Fmt.Clip(trimmed, 180);
            }
            return "";
        }

        public static void TryDelete(string path)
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
    }
    /// <summary>
    /// Windows Job Object с флагом KILL_ON_JOB_CLOSE: все внешние процессы (java для ZAP,
    /// nuclei, ffuf, python/sqlmap, k6) завершаются вместе с ZapAudit, даже если приложение
    /// закрыто аварийно или через диспетчер задач. На других ОС и при ошибке — тихо ничего не делает.
    /// </summary>
    public static class ChildProcessJob
    {
        private const int JobObjectExtendedLimitInformation = 9;
        private const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000;

        private static readonly object Sync = new object();
        private static IntPtr _job = IntPtr.Zero;
        private static bool _failed;

        [StructLayout(LayoutKind.Sequential)]
        private struct JOBOBJECT_BASIC_LIMIT_INFORMATION
        {
            public long PerProcessUserTimeLimit;
            public long PerJobUserTimeLimit;
            public uint LimitFlags;
            public UIntPtr MinimumWorkingSetSize;
            public UIntPtr MaximumWorkingSetSize;
            public uint ActiveProcessLimit;
            public UIntPtr Affinity;
            public uint PriorityClass;
            public uint SchedulingClass;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct IO_COUNTERS
        {
            public ulong ReadOperationCount;
            public ulong WriteOperationCount;
            public ulong OtherOperationCount;
            public ulong ReadTransferCount;
            public ulong WriteTransferCount;
            public ulong OtherTransferCount;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        {
            public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
            public IO_COUNTERS IoInfo;
            public UIntPtr ProcessMemoryLimit;
            public UIntPtr JobMemoryLimit;
            public UIntPtr PeakProcessMemoryUsed;
            public UIntPtr PeakJobMemoryUsed;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateJobObject(IntPtr attributes, string name);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetInformationJobObject(IntPtr job, int infoClass,
            ref JOBOBJECT_EXTENDED_LIMIT_INFORMATION info, uint length);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);

        public static void Attach(Process process)
        {
            if (process == null || Environment.OSVersion.Platform != PlatformID.Win32NT)
            {
                return;
            }
            try
            {
                IntPtr job = EnsureJob();
                if (job != IntPtr.Zero)
                {
                    AssignProcessToJobObject(job, process.Handle);
                }
            }
            catch
            {
                // Job Object — страховка от «висящих» процессов, не обязательное условие скана.
            }
        }

        private static IntPtr EnsureJob()
        {
            lock (Sync)
            {
                if (_job != IntPtr.Zero || _failed)
                {
                    return _job;
                }
                IntPtr job = CreateJobObject(IntPtr.Zero, null);
                if (job == IntPtr.Zero)
                {
                    _failed = true;
                    return IntPtr.Zero;
                }
                JOBOBJECT_EXTENDED_LIMIT_INFORMATION info = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
                info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                uint size = (uint)Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION));
                if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, ref info, size))
                {
                    _failed = true;
                    return IntPtr.Zero;
                }
                // Дескриптор намеренно не закрывается: его закроет ОС при выходе ZapAudit,
                // и тогда же завершатся все процессы задания.
                _job = job;
                return _job;
            }
        }
    }
}
