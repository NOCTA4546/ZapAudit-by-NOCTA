using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Threading;
using System.Windows.Forms;

namespace ZapAudit
{
    /// <summary>
    /// Страница «Трафик»: показывает, как работает Wireshark в ZapAudit —
    /// найденные tshark/dumpcap, версию, фильтр захвата, последний .pcapng
    /// и понятное объяснение, что именно сохраняется.
    /// </summary>
    public partial class MainForm
    {
        private Label _trafficStatus;
        private Label _trafficPaths;
        private TextBox _trafficAbout;
        private TextBox _trafficLast;
        private Button _btnTrafficRefresh;
        private Button _btnTrafficOpen;
        private Button _btnTrafficFolder;
        private int _trafficRequest;

        private void BuildTrafficPage()
        {
            Panel body;
            Panel page = CreatePage("traffic", "Трафик Wireshark",
                "Запись обмена с целью в .pcapng и проверка инструментов захвата.", out body);

            Panel header = HeaderOf("traffic");
            if (header != null)
            {
                LinkLabel back = new LinkLabel();
                back.Text = "← К проверке";
                back.Font = new Font("Segoe UI", 9F);
                back.AutoSize = true;
                back.Anchor = AnchorStyles.Top | AnchorStyles.Right;
                back.LinkClicked += delegate { ShowPage("scan"); };
                header.Controls.Add(back);
                header.Resize += delegate
                {
                    back.Location = new Point(Math.Max(0, header.Width - back.Width), 4);
                };
                back.Location = new Point(Math.Max(0, header.Width - back.Width), 4);
            }

            TableLayoutPanel root = new TableLayoutPanel();
            root.Dock = DockStyle.Fill;
            root.ColumnCount = 1;
            root.RowCount = 3;
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 152));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 146));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            body.Controls.Add(root);

            // Инструменты: что найдено и где лежит.
            Panel tools = Ui.Card();
            tools.Dock = DockStyle.Fill;
            tools.Margin = new Padding(0, 0, 0, 12);
            root.Controls.Add(tools, 0, 0);

            Label toolsTitle = Ui.Label("Инструменты захвата", 10F, FontStyle.Bold, Theme.Text);
            toolsTitle.Location = new Point(18, 12);
            tools.Controls.Add(toolsTitle);

            _btnTrafficRefresh = Ui.Button("Проверить", false, 110, 30);
            _btnTrafficRefresh.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnTrafficRefresh.Click += delegate { RefreshTraffic(true); };
            tools.Controls.Add(_btnTrafficRefresh);

            _trafficStatus = Ui.WrapLabel("Проверка Wireshark…", 8.6F, FontStyle.Regular, Theme.Muted);
            _trafficStatus.Location = new Point(18, 40);
            _trafficStatus.Size = new Size(760, 34);
            _trafficStatus.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            tools.Controls.Add(_trafficStatus);

            _trafficPaths = Ui.WrapLabel("", 8.2F, FontStyle.Regular, Theme.Muted);
            _trafficPaths.Location = new Point(18, 78);
            _trafficPaths.Size = new Size(760, 62);
            _trafficPaths.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            tools.Controls.Add(_trafficPaths);

            tools.Resize += delegate
            {
                _btnTrafficRefresh.Location = new Point(tools.Width - 18 - _btnTrafficRefresh.Width, 10);
                _trafficStatus.Width = Math.Max(300, tools.Width - 36);
                _trafficPaths.Width = Math.Max(300, tools.Width - 36);
            };

            // Объяснение: что делает tshark и что попадает в файл.
            Panel about = Ui.Card();
            about.Dock = DockStyle.Fill;
            about.Margin = new Padding(0, 0, 0, 12);
            root.Controls.Add(about, 0, 1);

            Label aboutTitle = Ui.Label("Как это работает", 10F, FontStyle.Bold, Theme.Text);
            aboutTitle.Location = new Point(18, 10);
            about.Controls.Add(aboutTitle);

            _trafficAbout = Ui.TextBox(
                "ZapAudit не устанавливает Wireshark: используется уже установленный tshark.exe.\r\n" +
                "При галочке «Запись трафика (pcap)» запускается tshark/dumpcap и пишет обмен с целью в .pcapng.\r\n" +
                "Захват ограничен фильтром host <цель> and tcp port <порт> — посторонний трафик не сохраняется.\r\n" +
                "Для 127.0.0.1 используется loopback, для своего домена — активный интерфейс, выбранный автоматически.\r\n" +
                "Файлы лежат в папке данных ZapAudit \\captures; имя: zapaudit-<хост>-<дата>.pcapng.\r\n" +
                "HTTPS не расшифровывается: в файле видны TLS-заголовки и объём, но не содержимое.\r\n" +
                "Если tshark не найден, скан продолжается без записи, модуль wireshark получает статус missing.",
                true, 92);
            _trafficAbout.Location = new Point(18, 34);
            _trafficAbout.Anchor = AnchorStyles.Top | AnchorStyles.Bottom |
                AnchorStyles.Left | AnchorStyles.Right;
            _trafficAbout.ReadOnly = true;
            _trafficAbout.BorderStyle = BorderStyle.None;
            _trafficAbout.BackColor = Theme.Card;
            _trafficAbout.ForeColor = Theme.Text;
            _trafficAbout.Font = new Font("Segoe UI", 8.6F);
            _trafficAbout.ScrollBars = ScrollBars.Vertical;
            about.Controls.Add(_trafficAbout);

            about.Resize += delegate
            {
                _trafficAbout.Width = Math.Max(300, about.Width - 36);
                _trafficAbout.Height = Math.Max(40, about.Height - 46);
            };

            // Последняя запись и действия с файлом.
            Panel last = Ui.Card();
            last.Dock = DockStyle.Fill;
            root.Controls.Add(last, 0, 2);

            Label lastTitle = Ui.Label("Последняя запись", 10F, FontStyle.Bold, Theme.Text);
            lastTitle.Location = new Point(18, 12);
            last.Controls.Add(lastTitle);

            _btnTrafficOpen = Ui.Button("Открыть в Wireshark", true, 170, 30);
            _btnTrafficOpen.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnTrafficOpen.Enabled = false;
            _btnTrafficOpen.Click += delegate { OpenTrafficCapture(); };
            last.Controls.Add(_btnTrafficOpen);

            _btnTrafficFolder = Ui.Button("Папка захватов", false, 140, 30);
            _btnTrafficFolder.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnTrafficFolder.Click += delegate { OpenCaptureFolder(); };
            last.Controls.Add(_btnTrafficFolder);

            _trafficLast = Ui.TextBox("Записей ещё не было. Включите pcap на странице «Проверка» и запустите скан.",
                true, 120);
            _trafficLast.Location = new Point(18, 48);
            _trafficLast.Anchor = AnchorStyles.Top | AnchorStyles.Bottom |
                AnchorStyles.Left | AnchorStyles.Right;
            _trafficLast.ReadOnly = true;
            _trafficLast.BorderStyle = BorderStyle.None;
            _trafficLast.BackColor = Theme.Card;
            _trafficLast.ForeColor = Theme.Text;
            _trafficLast.Font = new Font("Consolas", 9F);
            _trafficLast.ScrollBars = ScrollBars.Vertical;
            last.Controls.Add(_trafficLast);

            last.Resize += delegate
            {
                _btnTrafficOpen.Location = new Point(last.Width - 18 - _btnTrafficOpen.Width, 10);
                _btnTrafficFolder.Location = new Point(
                    _btnTrafficOpen.Left - 8 - _btnTrafficFolder.Width, 10);
                _trafficLast.Width = Math.Max(300, last.Width - 36);
                _trafficLast.Height = Math.Max(50, last.Height - 60);
            };

            page.VisibleChanged += delegate
            {
                if (page.Visible)
                {
                    RefreshTraffic(false);
                    UpdateTrafficLast();
                }
            };

            UpdateTrafficLast();
        }

        /// <summary>Обновляет сведения об инструментах; версия и интерфейсы
        /// проверяются в фоне, чтобы окно не подвешивалось.</summary>
        private void RefreshTraffic(bool deep)
        {
            if (_trafficStatus == null)
            {
                return;
            }

            int request = ++_trafficRequest;
            string tshark = CaptureLocator.FindTshark(_config.TsharkPath);
            if (tshark == "")
            {
                _trafficStatus.ForeColor = Theme.Amber;
                _trafficStatus.Text = "tshark.exe не найден. Wireshark не обязателен: скан и нагрузка " +
                    "работают без записи, модуль wireshark будет missing.";
                _trafficPaths.Text = "Установите Wireshark или укажите путь к tshark.exe в настройках: " +
                    "Настройки → Wireshark.";
                _btnTrafficOpen.Enabled = !string.IsNullOrEmpty(_result == null ? null : _result.PcapPath) &&
                    File.Exists(_result.PcapPath);
                return;
            }

            string dumpcap = CaptureLocator.FindDumpcap(tshark);
            string capinfos = CaptureLocator.FindCapinfos(tshark);
            string wireshark = CaptureLocator.FindWireshark(tshark);
            _trafficStatus.ForeColor = Theme.Muted;
            _trafficStatus.Text = "tshark найден · dumpcap: " + (dumpcap == "" ? "нет" : "есть") +
                " · capinfos: " + (capinfos == "" ? "нет" : "есть") +
                " · Wireshark.exe: " + (wireshark == "" ? "нет" : "есть") +
                (deep ? " · проверка версии…" : "");
            _trafficPaths.Text = "tshark: " + tshark +
                (dumpcap == "" ? "" : "\r\ndumpcap: " + dumpcap) +
                (wireshark == "" ? "" : "\r\nWireshark: " + wireshark);

            string localTshark = tshark;
            ThreadPool.QueueUserWorkItem(delegate
            {
                string version = "";
                string interfaceText = "";
                try
                {
                    version = CaptureLocator.Version(localTshark, CancellationToken.None);
                    System.Collections.Generic.List<CaptureInterfaceInfo> list =
                        CaptureLocator.Interfaces(localTshark, CancellationToken.None);
                    if (list.Count > 0)
                    {
                        interfaceText = " · интерфейсов: " + list.Count +
                            (InterfaceHasLoopback(list) ? " (loopback есть)" : "");
                    }
                }
                catch { }

                try
                {
                    BeginInvoke(new Action(delegate
                    {
                        if (request != _trafficRequest || IsDisposed)
                        {
                            return;
                        }
                        _trafficStatus.ForeColor = Theme.Green;
                        _trafficStatus.Text = "tshark" + (version == "" ? "" : " v" + version) +
                            " · dumpcap: " + (dumpcap == "" ? "нет" : "есть") +
                            " · capinfos: " + (capinfos == "" ? "нет" : "есть") +
                            " · Wireshark.exe: " + (wireshark == "" ? "нет" : "есть") +
                            interfaceText;
                    }));
                }
                catch { }
            });
        }

        private static bool InterfaceHasLoopback(System.Collections.Generic.List<CaptureInterfaceInfo> list)
        {
            foreach (CaptureInterfaceInfo item in list)
            {
                string name = (item.Name == null ? "" : item.Name).ToLowerInvariant();
                if (name.IndexOf("loopback") >= 0 || name.IndexOf("петл") >= 0)
                {
                    return true;
                }
            }
            return false;
        }

        private void UpdateTrafficLast()
        {
            if (_trafficLast == null)
            {
                return;
            }

            string path = _result == null ? "" : _result.PcapPath;
            if (string.IsNullOrEmpty(path))
            {
                _trafficLast.Text = "Записей ещё не было. Включите «Запись трафика (pcap)» на странице " +
                    "«Проверка» и запустите скан.\r\n\r\n" +
                    "Папка для файлов: " + Path.GetDirectoryName(CaptureLocator.DefaultPath("")) + "\r\n" +
                    "Wireshark открывает .pcapng без дополнительных настроек.";
                if (_btnTrafficOpen != null)
                {
                    _btnTrafficOpen.Enabled = false;
                }
                return;
            }

            long size = 0;
            try
            {
                if (File.Exists(path))
                {
                    size = new FileInfo(path).Length;
                }
            }
            catch { }

            _trafficLast.Text = "Файл: " + path + "\r\n" +
                "Пакетов: " + Fmt.Number(_result.PcapPackets) +
                " · размер: " + (size > 0 ? Fmt.Bytes(size) : "нет файла") + "\r\n" +
                "tshark: " + (string.IsNullOrEmpty(_result.PcapVersion) ? "версия не определена" :
                    "v" + _result.PcapVersion) + "\r\n" +
                "Фильтр и статус: " + (string.IsNullOrEmpty(_result.PcapNote) ? "—" : _result.PcapNote) + "\r\n\r\n" +
                "Что дальше: откройте файл в Wireshark и примените фильтр http или tls.handshake, " +
                "чтобы увидеть запросы сканера и ответы цели.";
            if (_btnTrafficOpen != null)
            {
                _btnTrafficOpen.Enabled = File.Exists(path);
            }
        }

        private void OpenTrafficCapture()
        {
            string path = _result == null ? "" : _result.PcapPath;
            if (string.IsNullOrEmpty(path) || !File.Exists(path))
            {
                MessageBox.Show(this, "Файл записи ещё не создан.", "ZapAudit",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            string tshark = CaptureLocator.FindTshark(_config.TsharkPath);
            string wireshark = tshark == "" ? "" : CaptureLocator.FindWireshark(tshark);
            try
            {
                if (wireshark != "")
                {
                    Process.Start(wireshark, "\"" + path + "\"");
                }
                else
                {
                    Process.Start("explorer.exe", "/select,\"" + path + "\"");
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "Не удалось открыть файл: " + ex.Message, "ZapAudit",
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        private void OpenCaptureFolder()
        {
            string path = _result == null ? "" : _result.PcapPath;
            string dir = string.IsNullOrEmpty(path)
                ? Path.Combine(Trace.Directory, "captures")
                : Path.GetDirectoryName(path);
            try
            {
                if (!Directory.Exists(dir))
                {
                    Directory.CreateDirectory(dir);
                }
                Process.Start(dir);
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "Не удалось открыть папку: " + ex.Message, "ZapAudit",
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }
    }
}
