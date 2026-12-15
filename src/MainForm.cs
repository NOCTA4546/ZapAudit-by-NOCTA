using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace ZapAudit
{
    public partial class MainForm : Form
    {
        private readonly Dictionary<string, Panel> _pages = new Dictionary<string, Panel>();
        private readonly Dictionary<string, Button> _navButtons = new Dictionary<string, Button>();

        private Panel _content;
        private string _currentPage = "";
        private AppConfig _config;
        private ScanResult _result;
        private List<Finding> _findings = new List<Finding>();
        private bool _busy;
        private CancellationTokenSource _cts;
        private Thread _worker;

        private TextBox _txtUrl;
        private CheckBox _chkAuthorized;
        private CheckBox _chkActive;
        private CheckBox _chkSubdomains;
        private CheckBox _chkGeo;
        private CheckBox _chkPcap;
        private Button _btnScan;
        private Button _btnStop;
        private ProgressBar _progress;
        private Label _lblStage;
        private Label _lblMessage;
        private Label _statHigh;
        private Label _statMed;
        private Label _statLow;
        private Label _statInfo;
        private TextBox _lblRunSummary;
        private Label _lblZapState;
        private Label _lblWireshark;
        private Label _lblScanHint;
        private TableLayoutPanel _scanRoot;
        private int _wiresharkRequest;
        private Button _btnHtml;
        private Button _btnJson;
        private Button _btnPcap;

        public MainForm()
        {
            Trace.Write("MainForm: ctor start");
            _config = Config.Load();
            Theme.SetMode(string.Equals(_config.ThemeName, "light",
                StringComparison.OrdinalIgnoreCase) ? ThemeMode.Light : ThemeMode.Dark);

            Text = "ZapAudit — проверка безопасности сервиса";
            StartPosition = FormStartPosition.Manual;
            AutoScaleDimensions = new SizeF(96F, 96F);
            AutoScaleMode = AutoScaleMode.Dpi;
            ClientSize = new Size(1120, 700);
            MinimumSize = new Size(1000, 700);
            BackColor = Theme.Bg;
            Font = Theme.Base;
            DoubleBuffered = true;

            try
            {
                Icon = BuildIcon();
            }
            catch
            {
                // Icon is cosmetic.
            }

            BuildShell();
            BuildScanPage();
            BuildBatchPage();
            BuildLoadPage();
            BuildFindingsPage();
            BuildTargetPage();
            BuildCvePage();
            BuildPayloadsPage();
            BuildTrafficPage();
            BuildLogPage();
            BuildSettingsPage();
            Ui.Polish(this);

            ShowPage("scan");

            if (!string.IsNullOrEmpty(_config.LastUrl) && _txtUrl != null)
            {
                _txtUrl.Text = _config.LastUrl;
            }

            UpdateZapState();
            UpdateWiresharkStatus();
            AppendLog("ZapAudit запущен. " + (_config.ZapDirectory == ""
                ? "OWASP ZAP не найден — укажите папку в настройках."
                : "ZAP: " + _config.ZapDirectory));
            Trace.Write("MainForm: ctor done");
        }

        protected override void OnShown(EventArgs e)
        {
            base.OnShown(e);

            try
            {
                Rectangle area = Screen.PrimaryScreen.WorkingArea;
                int maxWidth = Math.Max(MinimumSize.Width, area.Width - 16);
                int maxHeight = Math.Max(MinimumSize.Height, area.Height - 16);

                if (Width > maxWidth || Height > maxHeight)
                {
                    Size = new Size(Math.Min(Width, maxWidth), Math.Min(Height, maxHeight));
                }

                Location = new Point(
                    area.X + Math.Max(0, (area.Width - Width) / 2),
                    area.Y + Math.Max(0, (area.Height - Height) / 2));
            }
            catch
            {
                // Centering is cosmetic.
            }
        }

        private void BuildShell()
        {
            _content = new Panel();
            _content.Dock = DockStyle.Fill;
            _content.BackColor = Theme.Bg;
            _content.Padding = new Padding(30, 18, 30, 18);
            Controls.Add(_content);

            Panel sidebar = new Panel();
            sidebar.Dock = DockStyle.Left;
            sidebar.Width = 228;
            sidebar.BackColor = Theme.Sidebar;
            Controls.Add(sidebar);

            Panel logo = new Panel();
            logo.Location = new Point(20, 22);
            logo.Size = new Size(40, 40);
            logo.BackColor = Theme.Accent;
            Label logoText = Ui.Label("ZA", 11.5F, FontStyle.Bold, Color.White);
            logoText.Location = new Point(7, 9);
            logo.Controls.Add(logoText);
            sidebar.Controls.Add(logo);

            Label title = Ui.Label("ZapAudit", 15F, FontStyle.Bold, Theme.Text);
            title.Location = new Point(70, 24);
            sidebar.Controls.Add(title);

            Label subtitle = Ui.Label("OWASP ZAP · аудит", 8F, FontStyle.Regular, Theme.SidebarText);
            subtitle.Location = new Point(72, 48);
            sidebar.Controls.Add(subtitle);

            BuildThemeLink(sidebar);

            string[,] nav = new string[,]
            {
                { "scan", "Проверка" },
                { "batch", "Список" },
                { "load", "Нагрузка" },
                { "findings", "Находки" },
                { "target", "Цель" },
                { "cve", "CVE" },
                { "payloads", "Payloads" },
                { "log", "Журнал" },
                { "settings", "Настройки" }
            };

            int y = 104;
            for (int i = 0; i < nav.GetLength(0); i++)
            {
                string key = nav[i, 0];
                Button button = new Button();
                button.Text = nav[i, 1];
                button.Tag = key;
                button.Name = "nav-" + key;
                button.Location = new Point(0, y);
                button.Size = new Size(228, 46);
                button.FlatStyle = FlatStyle.Flat;
                button.FlatAppearance.BorderSize = 0;
                button.TextAlign = ContentAlignment.MiddleLeft;
                button.Padding = new Padding(24, 0, 0, 0);
                button.BackColor = Theme.Sidebar;
                button.ForeColor = Theme.SidebarText;
                button.Font = Theme.Nav;
                button.Cursor = Cursors.Hand;
                button.UseVisualStyleBackColor = false;
                button.Click += delegate(object sender, EventArgs e)
                {
                    Button source = (Button)sender;
                    ShowPage(source.Tag.ToString());
                };
                Button captured = button;
                button.MouseEnter += delegate
                {
                    if (_currentPage != captured.Tag.ToString())
                    {
                        captured.BackColor = Theme.SidebarHover;
                    }
                };
                button.MouseLeave += delegate
                {
                    if (_currentPage != captured.Tag.ToString())
                    {
                        captured.BackColor = Theme.Sidebar;
                    }
                };

                sidebar.Controls.Add(button);
                _navButtons[key] = button;
                y += 48;
            }

            Panel bottom = new Panel();
            bottom.Dock = DockStyle.Bottom;
            bottom.Height = 138;
            bottom.BackColor = Theme.Sidebar;
            sidebar.Controls.Add(bottom);

            _lblZapState = Ui.Label("ZAP: проверка…", 8F, FontStyle.Regular, Theme.SidebarText);
            _lblZapState.Location = new Point(20, 14);
            _lblZapState.MaximumSize = new Size(188, 82);
            _lblZapState.AutoSize = false;
            _lblZapState.Size = new Size(188, 82);
            bottom.Controls.Add(_lblZapState);

            Label version = Ui.Label("v" + AppInfo.Version + " · только свои сервисы", 8F, FontStyle.Regular, Theme.Muted);
            version.Location = new Point(20, 104);
            bottom.Controls.Add(version);
        }

        private Panel CreatePage(string key, string title, string subtitle, out Panel body)
        {
            Panel page = new Panel();
            page.Dock = DockStyle.Fill;
            page.Visible = false;
            page.BackColor = Theme.Bg;

            TableLayoutPanel root = new TableLayoutPanel();
            root.Dock = DockStyle.Fill;
            root.ColumnCount = 1;
            root.RowCount = 2;
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 62));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));

            Panel header = new Panel();
            header.Dock = DockStyle.Fill;

            Label titleLabel = Ui.Label(title, 16F, FontStyle.Bold, Theme.Text);
            titleLabel.Location = new Point(0, 0);
            header.Controls.Add(titleLabel);

            Label subtitleLabel = Ui.Label(subtitle, 9.5F, FontStyle.Regular, Theme.Muted);
            subtitleLabel.Location = new Point(0, 32);
            header.Tag = subtitleLabel;
            header.Controls.Add(subtitleLabel);

            body = new Panel();
            body.Dock = DockStyle.Fill;
            body.BackColor = Theme.Bg;

            root.Controls.Add(header, 0, 0);
            root.Controls.Add(body, 0, 1);
            page.Controls.Add(root);

            _pages[key] = page;
            _content.Controls.Add(page);
            return page;
        }

        private Panel HeaderOf(string key)
        {
            if (!_pages.ContainsKey(key))
            {
                return null;
            }

            TableLayoutPanel root = _pages[key].Controls[0] as TableLayoutPanel;
            if (root == null)
            {
                return null;
            }

            return root.GetControlFromPosition(0, 0) as Panel;
        }

        private Label SubtitleOf(string key)
        {
            Panel header = HeaderOf(key);
            return header == null ? null : header.Tag as Label;
        }

        private void ShowPage(string key)
        {
            if (!_pages.ContainsKey(key))
            {
                return;
            }

            _currentPage = key;
            foreach (KeyValuePair<string, Panel> pair in _pages)
            {
                pair.Value.Visible = pair.Key == key;
            }

            foreach (KeyValuePair<string, Button> pair in _navButtons)
            {
                bool selected = pair.Key == key;
                pair.Value.BackColor = selected ? Theme.Accent : Theme.Sidebar;
                pair.Value.ForeColor = selected ? Color.White : Theme.SidebarText;
                pair.Value.Font = selected ? Theme.NavBold : Theme.Nav;
            }

            if (key == "scan")
            {
                FitScanSetup();
            }

            if (key == "log")
            {
                ScrollLogToEnd();
            }
        }

        private void SetBusy(bool busy)
        {
            _busy = busy;
            UseWaitCursor = busy;

            if (_btnScan != null) _btnScan.Enabled = !busy;
            if (_btnStop != null) _btnStop.Enabled = busy;
            if (_txtUrl != null) _txtUrl.Enabled = !busy;
            if (_chkAuthorized != null) _chkAuthorized.Enabled = !busy;
            if (_chkActive != null) _chkActive.Enabled = !busy;
            if (_chkSubdomains != null) _chkSubdomains.Enabled = !busy;
            if (_chkGeo != null) _chkGeo.Enabled = !busy;
            if (_chkPcap != null) _chkPcap.Enabled = !busy;
            if (_btnCve != null) _btnCve.Enabled = !busy;
            if (_btnLoadStart != null) _btnLoadStart.Enabled = !busy;
            if (_btnLoadStop != null) _btnLoadStop.Enabled = busy && _loadBusy;
            if (_loadUrl != null) _loadUrl.Enabled = !busy;
            if (_loadRate != null) _loadRate.Enabled = !busy;
            if (_loadDuration != null) _loadDuration.Enabled = !busy;
            if (_loadK6 != null) _loadK6.Enabled = !busy;
            if (_loadAuthorized != null) _loadAuthorized.Enabled = !busy;
            SetBatchBusy(busy);
        }

        private void BuildScanPage()
        {
            Panel body;
            CreatePage("scan", "Проверка сервиса",
                "Введите адрес своего сервиса — запустим OWASP ZAP.", out body);

            TableLayoutPanel root = new TableLayoutPanel();
            root.Dock = DockStyle.Fill;
            root.ColumnCount = 1;
            root.RowCount = 4;
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 244));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 92));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 108));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            body.Controls.Add(root);
            _scanRoot = root;

            Panel setup = Ui.Card();
            setup.Dock = DockStyle.Fill;
            setup.Margin = new Padding(0, 0, 0, 12);
            root.Controls.Add(setup, 0, 0);

            Label urlLabel = Ui.Label("Адрес сайта или сервиса", 9F, FontStyle.Bold, Theme.Text);
            urlLabel.Location = new Point(18, 14);
            setup.Controls.Add(urlLabel);

            _txtUrl = Ui.TextBox("", false, 0);
            _txtUrl.Location = new Point(18, 38);
            _txtUrl.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            setup.Controls.Add(_txtUrl);

            _btnScan = Ui.Button("Проверить", true, 140, 34);
            _btnScan.Location = new Point(setup.Width - 158, 38);
            _btnScan.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnScan.Click += delegate { StartScan(); };
            setup.Controls.Add(_btnScan);

            _btnStop = Ui.Button("Остановить", false, 120, 34);
            _btnStop.Location = new Point(setup.Width - 292, 38);
            _btnStop.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnStop.Enabled = false;
            _btnStop.Click += delegate { CancelScan(); };
            setup.Controls.Add(_btnStop);

            setup.Resize += delegate
            {
                int width = Math.Max(240, setup.Width - 18 - 300 - 12);
                _txtUrl.Width = width;
                _txtUrl.Height = 30;
                _btnScan.Location = new Point(setup.Width - 18 - _btnScan.Width, 38);
                _btnStop.Location = new Point(_btnScan.Left - 8 - _btnStop.Width, 38);
            };

            _chkAuthorized = new DarkCheckBox();
            _chkAuthorized.Text = "Подтверждаю: это мой сервис или у меня есть письменное разрешение на проверку";
            _chkAuthorized.Font = new Font("Segoe UI", 8.8F);
            _chkAuthorized.ForeColor = Theme.Text;
            _chkAuthorized.AutoSize = true;
            _chkAuthorized.Location = new Point(18, 82);
            setup.Controls.Add(_chkAuthorized);

            _chkActive = new DarkCheckBox();
            _chkActive.Text = "Активный анализ (может изменить данные)";
            _chkActive.Font = new Font("Segoe UI", 8.8F);
            _chkActive.ForeColor = Theme.Amber;
            _chkActive.AutoSize = true;
            _chkActive.Location = new Point(18, 108);
            setup.Controls.Add(_chkActive);

            _chkSubdomains = new DarkCheckBox();
            _chkSubdomains.Text = "Включая поддомены";
            _chkSubdomains.Font = new Font("Segoe UI", 8.8F);
            _chkSubdomains.ForeColor = Theme.Text;
            _chkSubdomains.AutoSize = true;
            _chkSubdomains.Location = new Point(320, 108);
            setup.Controls.Add(_chkSubdomains);

            _chkGeo = new DarkCheckBox();
            _chkGeo.Text = "Геоданные из интернета";
            _chkGeo.Font = new Font("Segoe UI", 8.8F);
            _chkGeo.ForeColor = Theme.Text;
            _chkGeo.AutoSize = true;
            _chkGeo.Checked = _config.InternetEnrichment;
            _chkGeo.Location = new Point(18, 134);
            setup.Controls.Add(_chkGeo);

            _chkPcap = new DarkCheckBox();
            _chkPcap.Text = "Запись трафика (pcap)";
            _chkPcap.Font = new Font("Segoe UI", 8.8F);
            _chkPcap.ForeColor = Theme.Text;
            _chkPcap.AutoSize = true;
            _chkPcap.Checked = _config.PcapEnabled;
            _chkPcap.Location = new Point(300, 134);
            setup.Controls.Add(_chkPcap);

            Label hint = Ui.WrapLabel(
                "Без галочки подтверждения проверка не запускается. Пассивный режим безопасен: ZAP только " +
                "обходит страницы и анализирует ответы. Активный режим отправляет тестовые атаки — включайте его " +
                "только на стенде или с резервной копией. Запись трафика (Wireshark) сохраняет .pcapng с обменом " +
                "только с целью; если Wireshark не установлен, проверка продолжится без записи.",
                8.5F, FontStyle.Regular, Theme.Muted);
            hint.Location = new Point(18, 166);
            hint.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            hint.Size = new Size(760, 50);
            setup.Controls.Add(hint);
            _lblScanHint = hint;

            _lblWireshark = Ui.WrapLabel("Wireshark: выключен.", 8.2F, FontStyle.Regular, Theme.Muted);
            _lblWireshark.Location = new Point(18, 192);
            _lblWireshark.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            _lblWireshark.Size = new Size(760, 40);
            setup.Controls.Add(_lblWireshark);
            _chkPcap.CheckedChanged += delegate { UpdateWiresharkStatus(); };

            setup.Resize += delegate
            {
                hint.Width = Math.Max(300, setup.Width - 36);
                _lblWireshark.Width = Math.Max(300, setup.Width - 36);
                _chkPcap.Left = Math.Max(18 + _chkGeo.Width + 16,
                    setup.Width - 18 - _chkPcap.Width);
                FitScanSetup();
            };

            Panel progressCard = Ui.Card();
            progressCard.Dock = DockStyle.Fill;
            progressCard.Margin = new Padding(0, 0, 0, 12);
            root.Controls.Add(progressCard, 0, 1);

            _lblStage = Ui.Label("Готов к проверке", 9F, FontStyle.Bold, Theme.Text);
            _lblStage.Location = new Point(18, 12);
            progressCard.Controls.Add(_lblStage);

            _lblMessage = Ui.Label("Укажите адрес и подтвердите право на проверку.", 8.5F, FontStyle.Regular, Theme.Muted);
            _lblMessage.Location = new Point(18, 33);
            _lblMessage.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            progressCard.Controls.Add(_lblMessage);

            _progress = new DarkProgressBar();
            _progress.Location = new Point(18, 58);
            _progress.Height = 12;
            _progress.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            _progress.Minimum = 0;
            _progress.Maximum = 100;
            progressCard.Controls.Add(_progress);
            progressCard.Resize += delegate
            {
                _progress.Width = Math.Max(200, progressCard.Width - 36);
                _lblMessage.Width = Math.Max(200, progressCard.Width - 36);
            };

            TableLayoutPanel stats = new TableLayoutPanel();
            stats.Dock = DockStyle.Fill;
            stats.ColumnCount = 4;
            stats.RowCount = 1;
            stats.Margin = new Padding(0, 0, 0, 12);
            for (int i = 0; i < 4; i++)
            {
                stats.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 25));
            }
            root.Controls.Add(stats, 0, 2);

            _statHigh = AddStat(stats, 0, "Высоких", Theme.Red, 4);
            _statMed = AddStat(stats, 1, "Средних", Theme.Amber, 4);
            _statLow = AddStat(stats, 2, "Низких", Theme.Blue, 4);
            _statInfo = AddStat(stats, 3, "Информационных", Theme.Muted, 4);

            Panel status = Ui.Card();
            status.Dock = DockStyle.Fill;
            root.Controls.Add(status, 0, 3);

            Label statusTitle = Ui.Label("Что делает ZapAudit", 10F, FontStyle.Bold, Theme.Text);
            statusTitle.Location = new Point(18, 14);
            status.Controls.Add(statusTitle);

            _btnHtml = Ui.Button("Сохранить HTML", false, 150, 30);
            _btnHtml.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnHtml.Enabled = false;
            _btnHtml.Click += delegate { SaveReport(true); };
            status.Controls.Add(_btnHtml);

            _btnJson = Ui.Button("Сохранить JSON", false, 140, 30);
            _btnJson.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnJson.Enabled = false;
            _btnJson.Click += delegate { SaveReport(false); };
            status.Controls.Add(_btnJson);

            _lblRunSummary = Ui.TextBox(
                "1. Определяет IP-адрес, страну, провайдера и признаки CDN/WAF.\r\n" +
                "2. Проверяет HTTPS, сертификат, заголовки безопасности и cookie.\r\n" +
                "3. Запускает OWASP ZAP: паук обходит страницы, пассивный анализ ищет проблемы в ответах.\r\n" +
                "4. Если включён Nuclei, дополнительно проверяет сервис тысячами шаблонов (CVE, экспозиции, конфигурации).\r\n" +
                "5. Показывает находки с местом, доказательством, сценарием использования и способом исправления.\r\n" +
                "6. Сохраняет отчёт в HTML и JSON.",
                true, 118);
            _lblRunSummary.Location = new Point(18, 40);
            _lblRunSummary.Anchor = AnchorStyles.Top | AnchorStyles.Bottom |
                AnchorStyles.Left | AnchorStyles.Right;
            _lblRunSummary.ReadOnly = true;
            _lblRunSummary.BorderStyle = BorderStyle.None;
            _lblRunSummary.BackColor = Theme.Card;
            _lblRunSummary.ForeColor = Theme.Text;
            _lblRunSummary.Font = new Font("Segoe UI", 9F);
            _lblRunSummary.ScrollBars = ScrollBars.Vertical;
            status.Controls.Add(_lblRunSummary);

            status.Resize += delegate
            {
                _lblRunSummary.Width = Math.Max(260, status.Width - 36);
                _lblRunSummary.Height = Math.Max(26, status.Height - 52);
                _btnJson.Location = new Point(status.Width - 18 - _btnJson.Width, 10);
                _btnHtml.Location = new Point(
                    _btnJson.Left - 8 - _btnHtml.Width, 10);
            };

            Panel pageHeader = HeaderOf("scan");
            if (pageHeader != null)
            {
                _btnPcap = Ui.Button("Открыть pcap", false, 110, 30);
                _btnPcap.Anchor = AnchorStyles.Top | AnchorStyles.Right;
                _btnPcap.Enabled = false;
                _btnPcap.Click += delegate { OpenPcap(); };
                pageHeader.Controls.Add(_btnPcap);

                Button trafficPage = Ui.Button("Трафик", false, 96, 30);
                trafficPage.Anchor = AnchorStyles.Top | AnchorStyles.Right;
                trafficPage.Click += delegate { ShowPage("traffic"); };
                pageHeader.Controls.Add(trafficPage);

                Label scanSubtitle = SubtitleOf("scan");
                pageHeader.Resize += delegate
                {
                    _btnPcap.Location = new Point(pageHeader.Width - _btnPcap.Width, 10);
                    trafficPage.Location = new Point(_btnPcap.Left - 8 - trafficPage.Width, 10);

                    if (scanSubtitle != null)
                    {
                        scanSubtitle.MaximumSize =
                            new Size(Math.Max(240, trafficPage.Left - 20), 0);
                        int need = scanSubtitle.GetPreferredSize(
                            new Size(scanSubtitle.MaximumSize.Width, 0)).Height;
                        scanSubtitle.Visible = need <= pageHeader.ClientSize.Height - 34;
                    }
                };
            }

            AcceptButton = _btnScan;
        }

        private Label AddStat(TableLayoutPanel table, int column, string caption, Color color,
            int columns = 4)
        {
            Panel card = Ui.Card();
            card.Dock = DockStyle.Fill;
            card.Margin = new Padding(column == 0 ? 0 : 5, 0,
                column == columns - 1 ? 0 : 5, 0);
            table.Controls.Add(card, column, 0);

            Label captionLabel = Ui.Label(caption, 8.5F, FontStyle.Regular, Theme.Muted);
            captionLabel.Location = new Point(16, 12);
            card.Controls.Add(captionLabel);

            Label value = Ui.Label("—", 22F, FontStyle.Bold, color);
            value.Location = new Point(14, 36);
            card.Controls.Add(value);

            return value;
        }

        private void StartScan()
        {
            if (_busy)
            {
                return;
            }

            string normalized;
            string error;
            if (!UrlTools.TryNormalize(_txtUrl.Text, out normalized, out error))
            {
                MessageBox.Show(this, error, "ZapAudit", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                _txtUrl.Focus();
                return;
            }

            if (!_chkAuthorized.Checked)
            {
                MessageBox.Show(this,
                    "Подтвердите, что это ваш сервис или у вас есть письменное разрешение на проверку.\r\n\r\n" +
                    "Проверка чужих сайтов без разрешения может быть незаконной.",
                    "Нужно подтверждение", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                _chkAuthorized.Focus();
                return;
            }

            bool active = _chkActive.Checked;
            if (active)
            {
                DialogResult answer = MessageBox.Show(this,
                    "Активный анализ отправляет тестовые атаки: SQL-инъекции, XSS, обход каталогов и другие.\r\n\r\n" +
                    "Это может изменить данные, вызвать ошибки и нагрузку. Запускайте только на стенде, " +
                    "копии или сервисе, где есть резервная копия и согласование.\r\n\r\nПродолжить?",
                    "Активный анализ", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2);
                if (answer != DialogResult.Yes)
                {
                    return;
                }
            }

            _config.LastUrl = normalized;
            _config.InternetEnrichment = _chkGeo.Checked;
            Config.Save(_config);

            ScanOptions options = BuildScanOptions(normalized, active, _chkPcap.Checked,
                _chkSubdomains.Checked, _chkGeo.Checked);

            _config.PcapEnabled = _chkPcap.Checked;

            ResetResults();
            _busy = true;
            SetBusy(true);
            _lblStage.Text = "Запуск";
            _lblMessage.Text = "Подготовка проверки…";
            _progress.Value = 0;
            if (_chkPcap.Checked && _lblWireshark != null)
            {
                _lblWireshark.Text = "Wireshark: запись начнётся с первым запросом…";
                _lblWireshark.ForeColor = Theme.Muted;
            }
            AppendLog("--- Новая проверка: " + normalized + " (" + (active ? "активный" : "пассивный") + " режим) ---");

            _cts = new CancellationTokenSource();
            CancellationToken token = _cts.Token;

            Progress<AuditProgress> progress = new Progress<AuditProgress>(OnProgress);
            _worker = new Thread(delegate()
            {
                ScanResult result = null;
                try
                {
                    AuditEngine engine = new AuditEngine();
                    result = engine.Run(options, progress, token, AppendLog);
                }
                catch (OperationCanceledException)
                {
                    result = new ScanResult();
                    result.InputUrl = normalized;
                    result.Started = DateTime.Now;
                    result.Finished = DateTime.Now;
                    result.Error = "Проверка отменена пользователем.";
                }
                catch (Exception ex)
                {
                    result = new ScanResult();
                    result.InputUrl = normalized;
                    result.Started = DateTime.Now;
                    result.Finished = DateTime.Now;
                    result.Error = ex.Message;
                    Trace.Write("Scan failed: " + ex);
                }

                try
                {
                    BeginInvoke(new Action<ScanResult>(OnScanDone), result);
                }
                catch
                {
                    // Form closed while the scan was running.
                }
            });
            _worker.IsBackground = true;
            _worker.Start();
        }

        private void CancelScan()
        {
            if (!_busy || _cts == null)
            {
                return;
            }

            _btnStop.Enabled = false;
            _lblStage.Text = "Остановка";
            _lblMessage.Text = "Останавливаем ZAP и завершаем проверку…";
            AppendLog("Запрошена остановка проверки.");
            _cts.Cancel();
        }

        private void OnProgress(AuditProgress value)
        {
            if (value == null || IsDisposed)
            {
                return;
            }

            _lblStage.Text = value.Stage + " · " + value.Percent + "%";
            _lblMessage.Text = value.Message;
            _progress.Value = Math.Max(0, Math.Min(100, value.Percent));
        }

        private void OnScanDone(ScanResult result)
        {
            _busy = false;
            SetBusy(false);
            _result = result;

            if (result == null)
            {
                _lblStage.Text = "Ошибка";
                _lblMessage.Text = "Проверка не вернула результат.";
                return;
            }

            int high = result.Count(Risk.High);
            int medium = result.Count(Risk.Medium);
            int low = result.Count(Risk.Low);
            int info = result.Count(Risk.Info);

            _statHigh.Text = high.ToString();
            _statMed.Text = medium.ToString();
            _statLow.Text = low.ToString();
            _statInfo.Text = info.ToString();

            _progress.Value = 100;
            if (!string.IsNullOrEmpty(result.Error) && result.Findings.Count == 0)
            {
                _lblStage.Text = "Проверка не завершена";
                _lblMessage.Text = result.Error;
            }
            else
            {
                _lblStage.Text = "Проверка завершена";
                _lblMessage.Text = "Находок: " + result.Findings.Count +
                    " · страниц: " + result.PagesFound +
                    " · время: " + Fmt.Duration(result.Finished - result.Started) +
                    (string.IsNullOrEmpty(result.Error) ? "" : " · замечание: " + Fmt.Clip(result.Error, 120));
            }

            _lblRunSummary.Text = BuildRunSummary(result);
            _btnHtml.Enabled = true;
            _btnJson.Enabled = true;
            if (_btnPcap != null)
            {
                _btnPcap.Enabled = !string.IsNullOrEmpty(result.PcapPath) && File.Exists(result.PcapPath);
            }
            UpdateTrafficLast();

            if (!string.IsNullOrEmpty(result.PcapPath))
            {
                AppendLog("Запись трафика: " + result.PcapPath + " · пакетов " + result.PcapPackets +
                    (string.IsNullOrEmpty(result.PcapNote) ? "" : " · " + result.PcapNote));
            }
            else if (!string.IsNullOrEmpty(result.PcapNote))
            {
                AppendLog("Wireshark: " + result.PcapNote);
            }

            if (_lblWireshark != null)
            {
                bool disabled = !string.IsNullOrEmpty(result.PcapNote) &&
                    result.PcapNote.IndexOf("отключ", StringComparison.OrdinalIgnoreCase) >= 0;
                if (!string.IsNullOrEmpty(result.PcapPath))
                {
                    _lblWireshark.Text = "Wireshark: записано " + result.PcapPackets + " пакетов" +
                        (string.IsNullOrEmpty(result.PcapVersion) ? "" : " · tshark v" + result.PcapVersion) +
                        " · " + result.PcapPath +
                        (string.IsNullOrEmpty(result.PcapNote) ? "" : " · " + result.PcapNote);
                    _lblWireshark.ForeColor = Theme.Green;
                }
                else if (!string.IsNullOrEmpty(result.PcapNote))
                {
                    _lblWireshark.Text = "Wireshark: " + result.PcapNote;
                    _lblWireshark.ForeColor = disabled ? Theme.Muted : Theme.Amber;
                }
                FitScanSetup();
            }

            if (result.Target != null)
            {
                LoadTarget(result.Target);
            }

            _findings = result.Findings;
            FillFindings();

            if (result.Target != null)
            {
                AppendLog("Цель: HTTP " + result.Target.StatusCode + " · " + result.Target.FinalUrl);
            }

            if (result.Findings.Count > 0)
            {
                ShowPage("findings");
            }
        }

        private string BuildRunSummary(ScanResult result)
        {
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("Проверка: " + Fmt.Date(result.Started) + " · " +
                          (result.ActiveScan ? "активный режим" : "пассивный режим"));
            if (result.Target != null)
            {
                sb.AppendLine("Адрес: " + result.Target.FinalUrl + " · HTTP " + result.Target.StatusCode);
                if (result.Target.Addresses.Count > 0)
                {
                    IpDetails ip = result.Target.Addresses[0];
                    sb.Append("IP: " + ip.Address);
                    if (!string.IsNullOrEmpty(ip.Country))
                    {
                        sb.Append(" · " + ip.Country + (string.IsNullOrEmpty(ip.City) ? "" : ", " + ip.City));
                    }
                    if (!string.IsNullOrEmpty(ip.Org))
                    {
                        sb.Append(" · " + ip.Org);
                    }
                    if (ip.IsCdn)
                    {
                        sb.Append(" · CDN/WAF");
                    }
                    sb.AppendLine();
                }
            }
            sb.AppendLine("ZAP: " + (string.IsNullOrEmpty(result.ZapVersion) ? "не запускался" : result.ZapVersion) +
                          " · страниц: " + result.PagesFound);
            if (!string.IsNullOrEmpty(result.NucleiVersion) || !string.IsNullOrEmpty(result.NucleiNote))
            {
                string nuclei = "Nuclei: ";
                if (!string.IsNullOrEmpty(result.NucleiVersion))
                {
                    nuclei += "v" + result.NucleiVersion;
                    if (result.NucleiTemplateCount > 0)
                    {
                        nuclei += " · шаблонов: " + result.NucleiTemplateCount;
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
                sb.AppendLine(nuclei);
            }
            if (!string.IsNullOrEmpty(result.PcapPath))
            {
                sb.AppendLine("Wireshark: " + result.PcapPath + " · пакетов " + result.PcapPackets +
                              (string.IsNullOrEmpty(result.PcapNote) ? "" : " · " + result.PcapNote));
            }
            else if (!string.IsNullOrEmpty(result.PcapNote))
            {
                sb.AppendLine("Wireshark: " + result.PcapNote);
            }
            if (!string.IsNullOrEmpty(result.XssNote))
            {
                sb.AppendLine("Пассивный XSS: " + result.XssNote);
            }
            if (result.ProbeRequests > 0 || !string.IsNullOrEmpty(result.PayloadsNote) ||
                result.PayloadsEntries > 0)
            {
                string payloads = "PayloadsAllTheThings: ";
                if (result.PayloadsEntries > 0)
                {
                    payloads += "записей " + Fmt.Number(result.PayloadsEntries) +
                        " · категорий " + Fmt.Number(result.PayloadsCategories);
                }
                else
                {
                    payloads += string.IsNullOrEmpty(result.PayloadsNote)
                        ? "библиотека не загружена" : result.PayloadsNote;
                }
                if (result.ProbeRequests > 0)
                {
                    payloads += " · проб: " + Fmt.Number(result.ProbeRequests) +
                        " запросов, URL " + Fmt.Number(result.ProbeUrls);
                }
                sb.AppendLine(payloads);
            }
            if (result.Modules.Count > 0)
            {
                sb.Append("Модули: ");
                for (int i = 0; i < result.Modules.Count; i++)
                {
                    ModuleState module = result.Modules[i];
                    if (i > 0)
                    {
                        sb.Append(" · ");
                    }
                    sb.Append(module.Name).Append("=").Append(module.Status);
                    if (ModuleStatus.IsProblem(module.Status))
                    {
                        sb.Append("!");
                    }
                }
                sb.AppendLine();
            }
            sb.AppendLine("Находки: высоких " + result.Count(Risk.High) + ", средних " + result.Count(Risk.Medium) +
                          ", низких " + result.Count(Risk.Low) + ", инфо " + result.Count(Risk.Info) + ".");
            if (!string.IsNullOrEmpty(result.Error))
            {
                sb.AppendLine("Замечание: " + Fmt.Clip(result.Error, 300));
            }
            else if (result.Findings.Count == 0)
            {
                sb.AppendLine("Находок нет. Это не гарантия отсутствия уязвимостей: проверялись только доступные без входа страницы.");
            }
            sb.Append("Откройте раздел «Находки», чтобы увидеть подробности и рекомендации.");
            return sb.ToString();
        }

        private void ResetResults()
        {
            _result = null;
            _findings = new List<Finding>();
            _statHigh.Text = "—";
            _statMed.Text = "—";
            _statLow.Text = "—";
            _statInfo.Text = "—";
            _btnHtml.Enabled = false;
            _btnJson.Enabled = false;
            if (_btnPcap != null) _btnPcap.Enabled = false;
            if (_listFindings != null)
            {
                _listFindings.Items.Clear();
                _details.Text = "Выберите проверку, чтобы увидеть находки.";
            }
            ClearTarget();
        }

        private void SaveReport(bool html)
        {
            if (_result == null)
            {
                return;
            }

            string host = UrlTools.HostOf(_result.InputUrl).Replace(":", "_");
            SaveFileDialog dialog = new SaveFileDialog();
            dialog.Filter = html ? "HTML отчёт (*.html)|*.html" : "JSON отчёт (*.json)|*.json";
            dialog.FileName = "zap-audit-" + host + "-" + DateTime.Now.ToString("yyyyMMdd-HHmm") +
                (html ? ".html" : ".json");
            dialog.InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);

            if (dialog.ShowDialog(this) != DialogResult.OK)
            {
                return;
            }

            try
            {
                if (html)
                {
                    Report.SaveHtml(_result, dialog.FileName);
                }
                else
                {
                    Report.SaveJson(_result, dialog.FileName);
                }

                AppendLog("Отчёт сохранён: " + dialog.FileName);

                if (MessageBox.Show(this, "Отчёт сохранён:\r\n" + dialog.FileName + "\r\n\r\nОткрыть его?",
                    "ZapAudit", MessageBoxButtons.YesNo, MessageBoxIcon.Information) == DialogResult.Yes)
                {
                    Process.Start(dialog.FileName);
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "Не удалось сохранить отчёт:\r\n" + ex.Message,
                    "ZapAudit", MessageBoxButtons.OK, MessageBoxIcon.Error);
                AppendLog("Ошибка сохранения отчёта: " + ex.Message);
            }
        }

        private void OpenPcap()
        {
            if (_result == null || string.IsNullOrEmpty(_result.PcapPath) || !File.Exists(_result.PcapPath))
            {
                return;
            }

            try
            {
                Process.Start("explorer.exe", "/select,\"" + _result.PcapPath + "\"");
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "Не удалось открыть папку с записью:\r\n" + ex.Message,
                    "ZapAudit", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        /// <summary>
        /// Показывает, что именно делает Wireshark: найден ли tshark, какая версия,
        /// есть ли dumpcap и по какому фильтру будет записан трафик. Проверка
        /// версии идёт в фоне, чтобы не подвешивать окно.
        /// </summary>
        private readonly HashSet<Control> _queuedLayouts = new HashSet<Control>();

        /// <summary>
        /// Просит пересчитать раскладку после завершения текущего прохода:
        /// внутри Resize/Layout вызов PerformLayout игнорируется.
        /// </summary>
        private void QueuePerformLayout(Control control)
        {
            if (control == null)
            {
                return;
            }
            if (!control.IsHandleCreated)
            {
                control.PerformLayout();
                return;
            }
            if (!_queuedLayouts.Add(control))
            {
                return;
            }
            try
            {
                control.BeginInvoke(new Action(delegate
                {
                    _queuedLayouts.Remove(control);
                    if (!control.IsDisposed)
                    {
                        control.PerformLayout();
                    }
                }));
            }
            catch
            {
                _queuedLayouts.Remove(control);
            }
        }

        /// <summary>
        /// Подгоняет высоту пояснения и строки Wireshark под фактический текст:
        /// при узком окне строки переносятся, карточка не обрезает их.
        /// </summary>
        private void FitScanSetup()
        {
            if (_lblScanHint == null || _lblWireshark == null || _scanRoot == null)
            {
                return;
            }

            int hintWidth = Math.Max(200, _lblScanHint.Width);
            int hintHeight = Math.Max(40,
                _lblScanHint.GetPreferredSize(new Size(hintWidth, 0)).Height);
            if (_lblScanHint.Height != hintHeight)
            {
                _lblScanHint.Height = hintHeight;
            }

            int statusTop = _lblScanHint.Bottom + 6;
            if (_lblWireshark.Top != statusTop)
            {
                _lblWireshark.Location = new Point(_lblWireshark.Left, statusTop);
            }
            int statusWidth = Math.Max(200, _lblWireshark.Width);
            int statusHeight = Math.Max(38,
                _lblWireshark.GetPreferredSize(new Size(statusWidth, 0)).Height);
            if (_lblWireshark.Height != statusHeight)
            {
                _lblWireshark.Height = statusHeight;
            }

            float need = Math.Max(244, _lblWireshark.Bottom + 16);
            if (Math.Abs(_scanRoot.RowStyles[0].Height - need) > 0.5f)
            {
                _scanRoot.RowStyles[0].Height = need;
                QueuePerformLayout(_scanRoot);
            }
        }

        private void UpdateWiresharkStatus()
        {
            if (_lblWireshark == null)
            {
                return;
            }

            int request = ++_wiresharkRequest;
            if (_chkPcap == null || !_chkPcap.Checked)
            {
                _lblWireshark.ForeColor = Theme.Muted;
                _lblWireshark.Text = "Wireshark выключен: включите «Запись трафика (pcap)», " +
                    "чтобы сохранить обмен с целью в .pcapng.";
                FitScanSetup();
                return;
            }

            string tshark = CaptureLocator.FindTshark(_config.TsharkPath);
            if (tshark == "")
            {
                _lblWireshark.ForeColor = Theme.Amber;
                _lblWireshark.Text = "Wireshark не найден: укажите tshark.exe в настройках или " +
                    "положите portable-сборку рядом. Скан продолжится без записи.";
                FitScanSetup();
                return;
            }

            string host = "";
            int port = 0;
            try
            {
                Uri uri = new Uri(_txtUrl.Text.Trim());
                host = uri.Host;
                port = uri.Port;
            }
            catch { }
            string filter = CaptureLocator.BuildFilter(host, port);
            _lblWireshark.ForeColor = Theme.Muted;
            _lblWireshark.Text = "Wireshark: tshark найден" +
                (filter == "" ? "" : " · фильтр: " + filter) + " · проверка версии…";
            FitScanSetup();

            string localTshark = tshark;
            ThreadPool.QueueUserWorkItem(delegate
            {
                string version = "";
                try
                {
                    version = CaptureLocator.Version(localTshark, CancellationToken.None);
                }
                catch { }
                string dumpcap = CaptureLocator.FindDumpcap(localTshark);
                try
                {
                    BeginInvoke(new Action(delegate
                    {
                        if (request != _wiresharkRequest || _chkPcap == null || !_chkPcap.Checked)
                        {
                            return;
                        }
                        string text = "Wireshark: tshark";
                        text += version == "" ? "" : " v" + version;
                        text += " · dumpcap: " + (dumpcap == "" ? "нет" : "есть");
                        text += " · интерфейс: " + (host == "127.0.0.1" || host == "localhost"
                            ? "loopback" : "выбирается автоматически");
                        if (filter != "")
                        {
                            text += " · фильтр: " + filter;
                        }
                        _lblWireshark.Text = text + ". Папка захватов: " +
                            Path.GetDirectoryName(CaptureLocator.DefaultPath(host));
                        _lblWireshark.ForeColor = version == "" ? Theme.Amber : Theme.Green;
                        FitScanSetup();
                    }));
                }
                catch { }
            });
        }

        private void UpdateZapState()
        {
            if (_lblZapState == null)
            {
                return;
            }

            string dir = _config.ZapDirectory;
            string nuclei = NucleiLocator.FindExecutable(_config.NucleiPath);
            string nucleiText = _config.NucleiEnabled
                ? (nuclei == "" ? "Nuclei: не найден" : "Nuclei: есть")
                : "Nuclei: выключен";
            string tshark = CaptureLocator.FindTshark(_config.TsharkPath);
            string wiresharkText = _config.PcapEnabled
                ? (tshark == "" ? "Wireshark: не найден" : "Wireshark: есть")
                : "Wireshark: выключен";
            if (string.IsNullOrEmpty(dir))
            {
                _lblZapState.Text = "ZAP не найден.\r\nУкажите папку в настройках.\r\n" + nucleiText + "\r\n" + wiresharkText;
                _lblZapState.ForeColor = Theme.Amber;
            }
            else
            {
                DirectoryInfo info = new DirectoryInfo(dir);
                _lblZapState.Text = "OWASP ZAP\r\n" + info.Name + "\r\n" + nucleiText + "\r\n" + wiresharkText;
                _lblZapState.ForeColor = Theme.Green;
            }
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (_busy)
            {
                DialogResult answer = MessageBox.Show(this,
                    "Проверка ещё выполняется. Остановить ZAP и закрыть программу?",
                    "ZapAudit", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2);
                if (answer != DialogResult.Yes)
                {
                    e.Cancel = true;
                    return;
                }

                try
                {
                    if (_cts != null)
                    {
                        _cts.Cancel();
                    }
                }
                catch { }

                try
                {
                    if (_worker != null && !_worker.Join(8000))
                    {
                        Trace.Write("Worker did not stop in 8s; leaving ZAP to exit.");
                    }
                }
                catch { }
            }

            Trace.Write("MainForm: closing");
            base.OnFormClosing(e);
        }

        private static Icon BuildIcon()
        {
            Bitmap bitmap = new Bitmap(32, 32);
            using (Graphics g = Graphics.FromImage(bitmap))
            {
                g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
                g.Clear(Color.Transparent);
                using (SolidBrush brush = new SolidBrush(Theme.Accent))
                {
                    g.FillEllipse(brush, 1, 1, 30, 30);
                }
                using (Pen pen = new Pen(Color.White, 3F))
                {
                    g.DrawEllipse(pen, 9, 9, 14, 14);
                    g.DrawLine(pen, 16, 16, 24, 24);
                }
            }

            IntPtr handle = bitmap.GetHicon();
            return Icon.FromHandle(handle);
        }
    }
}
