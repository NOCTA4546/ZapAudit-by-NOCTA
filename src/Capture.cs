using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32;

namespace ZapAudit
{
    public sealed class CaptureInterfaceInfo
    {
        public string Id;
        public string Name;

        public CaptureInterfaceInfo(string id, string name)
        {
            Id = id;
            Name = name;
        }
    }

    /// <summary>
    /// Поиск Wireshark/tshark и выбор сетевого интерфейса для записи трафика.
    /// Wireshark не входит в portable-сборку: используется уже установленный
    /// (в том числе в нестандартной папке — путь берётся из реестра).
    /// </summary>
    public static class CaptureLocator
    {
        public static string FindTshark(string preferred)
        {
            string fromPreferred = ResolveExecutable(preferred, "tshark.exe");
            if (fromPreferred != "")
            {
                return fromPreferred;
            }

            string baseDir = AppDomain.CurrentDomain.BaseDirectory;
            string[] local = new string[]
            {
                Path.Combine(baseDir, "tools", "wireshark", "tshark.exe"),
                Path.Combine(baseDir, "tools", "tshark.exe"),
                Path.Combine(baseDir, "wireshark", "tshark.exe"),
                Path.Combine(baseDir, "tshark.exe")
            };
            foreach (string candidate in local)
            {
                if (File.Exists(candidate))
                {
                    return candidate;
                }
            }

            string fromRegistry = FindFromRegistry();
            if (fromRegistry != "")
            {
                return fromRegistry;
            }

            string path = Environment.GetEnvironmentVariable("PATH");
            if (!string.IsNullOrEmpty(path))
            {
                foreach (string part in path.Split(';'))
                {
                    string candidate = ResolveExecutable(part, "tshark.exe");
                    if (candidate != "")
                    {
                        return candidate;
                    }
                }
            }

            string[] common = new string[]
            {
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Wireshark", "tshark.exe"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Wireshark", "tshark.exe"),
                @"C:\Wireshark\tshark.exe",
                @"C:\tools\Wireshark\tshark.exe"
            };
            foreach (string candidate in common)
            {
                if (File.Exists(candidate))
                {
                    return candidate;
                }
            }

            return "";
        }

        public static string FindDumpcap(string tshark)
        {
            return Sibling(tshark, "dumpcap.exe");
        }

        public static string FindCapinfos(string tshark)
        {
            return Sibling(tshark, "capinfos.exe");
        }

        public static string FindWireshark(string tshark)
        {
            return Sibling(tshark, "Wireshark.exe");
        }

        public static string Version(string tshark, CancellationToken token)
        {
            if (string.IsNullOrEmpty(tshark) || !File.Exists(tshark))
            {
                return "";
            }

            ProcessRunResult run = ProcessRunner.Run(tshark, "-v", 20000, token);
            string text = run.StdOut + "\n" + run.StdErr;
            Match match = Regex.Match(text, @"(\d+\.\d+\.\d+)");
            return match.Success ? match.Groups[1].Value : "";
        }

        public static List<CaptureInterfaceInfo> Interfaces(string tshark, CancellationToken token)
        {
            List<CaptureInterfaceInfo> list = new List<CaptureInterfaceInfo>();
            if (string.IsNullOrEmpty(tshark) || !File.Exists(tshark))
            {
                return list;
            }

            ProcessRunResult run = ProcessRunner.Run(tshark, "-D", 20000, token);
            return ParseInterfaces(run.StdOut + "\n" + run.StdErr);
        }

        /// <summary>Разбор вывода `tshark -D`: "1. \Device\NPF_... (Имя)".</summary>
        public static List<CaptureInterfaceInfo> ParseInterfaces(string output)
        {
            List<CaptureInterfaceInfo> list = new List<CaptureInterfaceInfo>();
            if (string.IsNullOrEmpty(output))
            {
                return list;
            }

            Regex pattern = new Regex(@"^\s*\d+\.\s+(\S+)\s+\((.*)\)\s*$", RegexOptions.Multiline);
            foreach (Match match in pattern.Matches(output))
            {
                string id = match.Groups[1].Value.Trim();
                string name = match.Groups[2].Value.Trim();
                if (id.Length == 0)
                {
                    continue;
                }
                list.Add(new CaptureInterfaceInfo(id, name));
            }
            return list;
        }

        /// <summary>
        /// Выбор интерфейса: явный, затем loopback для 127.0.0.1/localhost,
        /// затем адаптер с локальным адресом, через который доступна цель.
        /// </summary>
        public static string SelectInterface(List<CaptureInterfaceInfo> list, string host, string preferred)
        {
            if (list == null || list.Count == 0)
            {
                return "";
            }

            if (!string.IsNullOrEmpty(preferred))
            {
                foreach (CaptureInterfaceInfo item in list)
                {
                    if (Contains(item.Id, preferred) || Contains(item.Name, preferred))
                    {
                        return item.Id;
                    }
                }
            }

            bool loopback = IsLoopbackHost(host);
            if (loopback)
            {
                foreach (CaptureInterfaceInfo item in list)
                {
                    if (Contains(item.Id, "loopback") || Contains(item.Name, "loopback"))
                    {
                        return item.Id;
                    }
                }
            }

            IPAddress local = LocalAddressFor(host);
            if (local != null)
            {
                string adapter = AdapterNameFor(local);
                if (!string.IsNullOrEmpty(adapter))
                {
                    foreach (CaptureInterfaceInfo item in list)
                    {
                        if (Contains(item.Name, adapter) || Contains(item.Id, adapter))
                        {
                            return item.Id;
                        }
                    }
                }
            }

            foreach (CaptureInterfaceInfo item in list)
            {
                if (item.Id.StartsWith(@"\Device\NPF_", StringComparison.OrdinalIgnoreCase) &&
                    !Contains(item.Id, "loopback") && !Contains(item.Name, "loopback"))
                {
                    return item.Id;
                }
            }

            foreach (CaptureInterfaceInfo item in list)
            {
                if (item.Id.StartsWith(@"\Device\NPF_", StringComparison.OrdinalIgnoreCase))
                {
                    return item.Id;
                }
            }

            return list[0].Id;
        }

        /// <summary>BPF-фильтр только по цели: без него запись захватит весь трафик.</summary>
        public static string BuildFilter(string host, int port)
        {
            string clean = CleanHost(host);
            if (clean == "")
            {
                return "";
            }
            if (port > 0)
            {
                return "host " + clean + " and tcp port " + port.ToString();
            }
            return "host " + clean;
        }

        public static string DefaultPath(string host)
        {
            string dir = Path.Combine(Trace.Directory, "captures");
            try
            {
                Directory.CreateDirectory(dir);
            }
            catch { }

            string name = CleanHost(host).Replace(":", "_").Replace("*", "_");
            if (name.Length == 0)
            {
                name = "target";
            }
            return Path.Combine(dir, "zapaudit-" + name + "-" +
                DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".pcapng");
        }

        private static string ResolveExecutable(string value, string fileName)
        {
            if (string.IsNullOrEmpty(value))
            {
                return "";
            }
            try
            {
                string trimmed = value.Trim().Trim('"');
                if (Directory.Exists(trimmed))
                {
                    string inside = Path.Combine(trimmed, fileName);
                    if (File.Exists(inside))
                    {
                        return inside;
                    }
                }
                if (File.Exists(trimmed) &&
                    string.Equals(Path.GetFileName(trimmed), fileName, StringComparison.OrdinalIgnoreCase))
                {
                    return trimmed;
                }
            }
            catch { }
            return "";
        }

        private static string Sibling(string executable, string fileName)
        {
            if (string.IsNullOrEmpty(executable))
            {
                return "";
            }
            try
            {
                string candidate = Path.Combine(Path.GetDirectoryName(executable), fileName);
                if (File.Exists(candidate))
                {
                    return candidate;
                }
            }
            catch { }
            return "";
        }

        private static string FindFromRegistry()
        {
            string[] roots = new string[]
            {
                @"SOFTWARE\Wireshark",
                @"SOFTWARE\WOW6432Node\Wireshark"
            };

            foreach (string root in roots)
            {
                string dir = ReadInstallDir(Registry.LocalMachine, root);
                if (dir != "")
                {
                    return dir;
                }
                dir = ReadInstallDir(Registry.CurrentUser, root);
                if (dir != "")
                {
                    return dir;
                }
            }
            return "";
        }

        private static string ReadInstallDir(RegistryKey hive, string keyName)
        {
            try
            {
                using (RegistryKey key = hive.OpenSubKey(keyName))
                {
                    if (key == null)
                    {
                        return "";
                    }
                    string dir = key.GetValue("InstallDir") as string;
                    if (string.IsNullOrEmpty(dir))
                    {
                        return "";
                    }
                    string exe = Path.Combine(dir, "tshark.exe");
                    return File.Exists(exe) ? exe : "";
                }
            }
            catch
            {
                return "";
            }
        }

        private static bool IsLoopbackHost(string host)
        {
            if (string.IsNullOrEmpty(host))
            {
                return false;
            }
            string clean = host.Trim().ToLowerInvariant();
            if (clean == "localhost" || clean == "::1")
            {
                return true;
            }
            IPAddress address;
            return IPAddress.TryParse(clean, out address) && IPAddress.IsLoopback(address);
        }

        private static IPAddress LocalAddressFor(string host)
        {
            try
            {
                IPAddress target = null;
                if (!IPAddress.TryParse(host, out target))
                {
                    IPAddress[] addresses = Dns.GetHostAddresses(host);
                    foreach (IPAddress address in addresses)
                    {
                        if (address.AddressFamily == AddressFamily.InterNetwork)
                        {
                            target = address;
                            break;
                        }
                    }
                    if (target == null && addresses.Length > 0)
                    {
                        target = addresses[0];
                    }
                }
                if (target == null)
                {
                    return null;
                }

                using (Socket socket = new Socket(target.AddressFamily, SocketType.Dgram, ProtocolType.Udp))
                {
                    socket.Connect(new IPEndPoint(target, 9));
                    IPEndPoint local = socket.LocalEndPoint as IPEndPoint;
                    return local == null ? null : local.Address;
                }
            }
            catch
            {
                return null;
            }
        }

        private static string AdapterNameFor(IPAddress address)
        {
            try
            {
                foreach (NetworkInterface adapter in NetworkInterface.GetAllNetworkInterfaces())
                {
                    foreach (UnicastIPAddressInformation info in adapter.GetIPProperties().UnicastAddresses)
                    {
                        if (info.Address.Equals(address))
                        {
                            return adapter.Name;
                        }
                    }
                }
            }
            catch { }
            return "";
        }

        private static string CleanHost(string host)
        {
            if (string.IsNullOrEmpty(host))
            {
                return "";
            }
            StringBuilder sb = new StringBuilder();
            foreach (char c in host.Trim())
            {
                if (char.IsLetterOrDigit(c) || c == '.' || c == ':' || c == '-' || c == '_')
                {
                    sb.Append(c);
                }
            }
            return sb.ToString();
        }

        private static bool Contains(string value, string needle)
        {
            return !string.IsNullOrEmpty(value) && !string.IsNullOrEmpty(needle) &&
                   value.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0;
        }
    }

    /// <summary>
    /// Запись трафика через dumpcap/tshark. Останавливается вместе со сканом,
    /// файл .pcapng остаётся пригодным для открытия в Wireshark.
    /// </summary>
    public sealed class WiresharkCapture : IDisposable
    {
        private readonly string _tshark;
        private readonly string _interface;
        private readonly string _filter;
        private readonly string _path;
        private readonly StringBuilder _stderr = new StringBuilder();
        private Process _process;

        public WiresharkCapture(string tshark, string captureInterface, string filter, string path)
        {
            _tshark = tshark;
            _interface = captureInterface;
            _filter = filter;
            _path = path;
        }

        public string PathName
        {
            get { return _path; }
        }

        public bool Start(out string error)
        {
            error = "";
            if (string.IsNullOrEmpty(_tshark) || !File.Exists(_tshark))
            {
                error = "tshark.exe не найден";
                return false;
            }
            if (string.IsNullOrEmpty(_interface))
            {
                error = "не выбран сетевой интерфейс";
                return false;
            }

            try
            {
                string directory = Path.GetDirectoryName(Path.GetFullPath(_path));
                if (!string.IsNullOrEmpty(directory) && !Directory.Exists(directory))
                {
                    Directory.CreateDirectory(directory);
                }
            }
            catch (Exception ex)
            {
                error = "не удалось создать папку для pcap: " + ex.Message;
                return false;
            }

            string dumpcap = CaptureLocator.FindDumpcap(_tshark);
            string exe = string.IsNullOrEmpty(dumpcap) ? _tshark : dumpcap;
            StringBuilder args = new StringBuilder();
            args.Append("-i ").Append(ProcessRunner.Quote(_interface));
            if (!string.IsNullOrEmpty(_filter))
            {
                args.Append(" -f ").Append(ProcessRunner.Quote(_filter));
            }
            args.Append(" -w ").Append(ProcessRunner.Quote(_path));
            args.Append(" -q");

            ProcessStartInfo startInfo = new ProcessStartInfo();
            startInfo.FileName = exe;
            startInfo.Arguments = args.ToString();
            startInfo.UseShellExecute = false;
            startInfo.CreateNoWindow = true;
            startInfo.RedirectStandardError = true;
            startInfo.RedirectStandardOutput = true;

            try
            {
                _process = new Process();
                _process.StartInfo = startInfo;
                _process.ErrorDataReceived += delegate(object sender, DataReceivedEventArgs e)
                {
                    if (e.Data != null)
                    {
                        lock (_stderr) { _stderr.AppendLine(e.Data); }
                    }
                };
                _process.OutputDataReceived += delegate { };
                _process.Start();
                ChildProcessJob.Attach(_process);
                _process.BeginErrorReadLine();
                _process.BeginOutputReadLine();
            }
            catch (Exception ex)
            {
                error = "не удалось запустить запись: " + ex.Message;
                Dispose();
                return false;
            }

            Thread.Sleep(700);
            if (_process.HasExited)
            {
                string details;
                lock (_stderr) { details = _stderr.ToString().Trim(); }
                if (details.Length == 0)
                {
                    try { details = "код " + _process.ExitCode; } catch { }
                }
                error = "dumpcap завершился сразу: " + Fmt.Clip(details, 300);
                Dispose();
                return false;
            }

            return true;
        }

        public bool Stop(out int packets, out string error)
        {
            packets = 0;
            error = "";

            if (_process != null)
            {
                try
                {
                    if (!_process.HasExited)
                    {
                        _process.Kill();
                    }
                    _process.WaitForExit(5000);
                }
                catch { }
                try { _process.Dispose(); } catch { }
                _process = null;
            }

            if (string.IsNullOrEmpty(_path) || !File.Exists(_path))
            {
                error = "файл pcap не создан";
                return false;
            }

            try
            {
                FileInfo info = new FileInfo(_path);
                if (info.Length == 0)
                {
                    error = "файл pcap пуст";
                    return false;
                }
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }

            string capinfos = CaptureLocator.FindCapinfos(_tshark);
            if (capinfos != "")
            {
                ProcessRunResult run = ProcessRunner.Run(capinfos,
                    "-c -u " + ProcessRunner.Quote(_path), 20000, CancellationToken.None);
                Match match = Regex.Match(run.StdOut + "\n" + run.StdErr,
                    @"Number of packets:\s+([0-9\.,\s]+)", RegexOptions.IgnoreCase);
                if (match.Success)
                {
                    string number = match.Groups[1].Value.Replace(".", "").Replace(",", "")
                        .Replace(" ", "").Trim();
                    int.TryParse(number, out packets);
                }
            }

            return true;
        }

        public void Dispose()
        {
            int packets;
            string error;
            Stop(out packets, out error);
        }
    }
}
