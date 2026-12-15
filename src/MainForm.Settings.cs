using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Windows.Forms;

namespace ZapAudit
{
    public partial class MainForm
    {
        private TextBox _setZapDir;
        private TextBox _setJava;
        private NumericUpDown _setPort;
        private NumericUpDown _setTimeout;
        private CheckBox _setGeo;
        private CheckBox _setXss;
        private Button _btnSaveSettings;
        private Button _btnTestZap;
        private Label _settingsStatus;
        private bool _zapTesting;

        private CheckBox _setNucleiEnabled;
        private TextBox _setNucleiPath;
        private Button _btnTestNuclei;
        private Button _btnBrowseNuclei;
        private Label _nucleiHint;
        private Panel _settingsDivider;
        private bool _nucleiTesting;

        private CheckBox _setFfufEnabled;
        private TextBox _setFfufPath;
        private Button _btnBrowseFfuf;
        private TextBox _setFfufWordlist;
        private Button _btnBrowseWordlist;
        private CheckBox _setSqlmapEnabled;
        private TextBox _setSqlmapPython;
        private Button _btnBrowseSqlmapPython;
        private NumericUpDown _setSqlmapTimeout;

        private CheckBox _setPcapEnabled;
        private TextBox _setTsharkPath;
        private Button _btnBrowseTshark;
        private Button _btnTestWireshark;
        private Label _wiresharkHint;
        private bool _wiresharkTesting;

        private void BuildSettingsPage()
        {
            Panel body;
            CreatePage("settings", "Настройки",
                "Где установлены ZAP, Nuclei, ffuf и sqlmap, как их запускать и сколько времени давать проверкам.", out body);
            body.AutoScroll = true;

            Panel card = Ui.Card();
            card.Dock = DockStyle.Top;
            card.Height = 1100;
            body.Controls.Add(card);

            // ---- OWASP ZAP (левая колонка) ----
            Label zapTitle = Ui.Label("OWASP ZAP", 10F, FontStyle.Bold, Theme.Text);
            zapTitle.Location = new Point(18, 16);
            card.Controls.Add(zapTitle);

            Label zapLabel = Ui.Label("Папка установки (в ней лежит zap-*.jar)", 8.8F, FontStyle.Bold, Theme.Muted);
            zapLabel.Location = new Point(18, 44);
            card.Controls.Add(zapLabel);

            _setZapDir = Ui.TextBox("", false, 0);
            _setZapDir.Location = new Point(18, 64);
            _setZapDir.Height = 26;
            card.Controls.Add(_setZapDir);

            Button browse = Ui.Button("Обзор…", false, 96, 28);
            browse.Click += delegate { BrowseZap(); };
            card.Controls.Add(browse);

            Label javaLabel = Ui.Label("Путь к java.exe (можно оставить java.exe из PATH)", 8.8F, FontStyle.Bold, Theme.Muted);
            javaLabel.Location = new Point(18, 104);
            card.Controls.Add(javaLabel);

            _setJava = Ui.TextBox("", false, 0);
            _setJava.Location = new Point(18, 124);
            _setJava.Height = 26;
            card.Controls.Add(_setJava);

            Button browseJava = Ui.Button("Обзор…", false, 96, 28);
            browseJava.Click += delegate { BrowseJava(); };
            card.Controls.Add(browseJava);

            Label portLabel = Ui.Label("Порт ZAP", 8.8F, FontStyle.Bold, Theme.Muted);
            portLabel.Location = new Point(18, 164);
            card.Controls.Add(portLabel);

            Label timeoutLabel = Ui.Label("Активный анализ, мин", 8.8F, FontStyle.Bold, Theme.Muted);
            timeoutLabel.Location = new Point(130, 164);
            card.Controls.Add(timeoutLabel);

            _setPort = new DarkNumericBox();
            _setPort.Minimum = 1024;
            _setPort.Maximum = 65000;
            _setPort.Font = new Font("Segoe UI", 9.5F);
            _setPort.Location = new Point(18, 186);
            _setPort.Width = 90;
            card.Controls.Add(_setPort);

            _setTimeout = new DarkNumericBox();
            _setTimeout.Minimum = 3;
            _setTimeout.Maximum = 60;
            _setTimeout.Font = new Font("Segoe UI", 9.5F);
            _setTimeout.Location = new Point(130, 186);
            _setTimeout.Width = 76;
            card.Controls.Add(_setTimeout);

            _setGeo = new DarkCheckBox();
            _setGeo.Text = "Геоданные и CVE из интернета";
            _setGeo.Font = new Font("Segoe UI", 8.8F);
            _setGeo.AutoSize = true;
            _setGeo.Location = new Point(18, 226);
            card.Controls.Add(_setGeo);

            _setXss = new DarkCheckBox();
            _setXss.Text = "Пассивный XSS";
            _setXss.Font = new Font("Segoe UI", 8.8F);
            _setXss.AutoSize = true;
            _setXss.Location = new Point(268, 226);
            card.Controls.Add(_setXss);

            _btnSaveSettings = Ui.Button("Сохранить", true, 122, 34);
            _btnSaveSettings.Location = new Point(18, 260);
            _btnSaveSettings.Click += delegate { SaveSettings(); };
            card.Controls.Add(_btnSaveSettings);

            _btnTestZap = Ui.Button("Проверить ZAP", false, 148, 34);
            _btnTestZap.Location = new Point(148, 260);
            _btnTestZap.Click += delegate { TestZap(); };
            card.Controls.Add(_btnTestZap);

            LinkLabel download = new LinkLabel();
            download.Text = "Скачать OWASP ZAP";
            download.Font = new Font("Segoe UI", 9F);
            download.AutoSize = true;
            download.LinkColor = Theme.Accent;
            download.Location = new Point(18, 308);
            download.LinkClicked += delegate { OpenExternal("https://www.zaproxy.org/download/"); };
            card.Controls.Add(download);

            Label runNote = Ui.WrapLabel(
                "ZapAudit запускает headless ZAP на localhost с временным сеансом. Обычный ZAP должен быть " +
                "закрыт. Сканируется только домен из адреса.",
                8.5F, FontStyle.Regular, Theme.Muted);
            runNote.Location = new Point(18, 334);
            runNote.Height = 84;
            card.Controls.Add(runNote);

            // ---- Nuclei (правая колонка) ----
            _settingsDivider = new Panel();
            _settingsDivider.BackColor = Theme.Border;
            _settingsDivider.Location = new Point(420, 18);
            card.Controls.Add(_settingsDivider);

            Label nucleiTitle = Ui.Label("Nuclei — дополнительный сканер", 10F, FontStyle.Bold, Theme.Text);
            nucleiTitle.Location = new Point(438, 16);
            card.Controls.Add(nucleiTitle);

            _setNucleiEnabled = new DarkCheckBox();
            _setNucleiEnabled.Text = "Запускать Nuclei после ZAP";
            _setNucleiEnabled.Font = new Font("Segoe UI", 8.8F);
            _setNucleiEnabled.AutoSize = true;
            _setNucleiEnabled.Location = new Point(438, 44);
            card.Controls.Add(_setNucleiEnabled);

            Label nucleiPathLabel = Ui.Label("nuclei.exe (пусто — автопоиск)", 8.8F, FontStyle.Bold, Theme.Muted);
            nucleiPathLabel.Location = new Point(438, 74);
            card.Controls.Add(nucleiPathLabel);

            _setNucleiPath = Ui.TextBox("", false, 0);
            _setNucleiPath.Location = new Point(438, 94);
            _setNucleiPath.Height = 26;
            card.Controls.Add(_setNucleiPath);

            _btnBrowseNuclei = Ui.Button("Обзор…", false, 96, 28);
            _btnBrowseNuclei.Click += delegate { BrowseNuclei(); };
            card.Controls.Add(_btnBrowseNuclei);

            _btnTestNuclei = Ui.Button("Проверить Nuclei", false, 164, 34);
            _btnTestNuclei.Location = new Point(438, 136);
            _btnTestNuclei.Click += delegate { TestNuclei(); };
            card.Controls.Add(_btnTestNuclei);

            LinkLabel downloadNuclei = new LinkLabel();
            downloadNuclei.Text = "Скачать Nuclei";
            downloadNuclei.Font = new Font("Segoe UI", 9F);
            downloadNuclei.AutoSize = true;
            downloadNuclei.LinkColor = Theme.Accent;
            downloadNuclei.Location = new Point(438, 180);
            downloadNuclei.LinkClicked += delegate { OpenExternal("https://github.com/projectdiscovery/nuclei/releases"); };
            card.Controls.Add(downloadNuclei);

            _nucleiHint = Ui.WrapLabel(
                "Nuclei проверяет сервис открытыми YAML-шаблонами: CVE, открытые панели, конфиги, " +
                "утечки и ошибки настройки. Первый запуск скачает шаблоны (около 50 МБ). " +
                "Проверки идут только по адресу цели.",
                8.5F, FontStyle.Regular, Theme.Muted);
            _nucleiHint.Location = new Point(438, 208);
            _nucleiHint.Height = 110;
            card.Controls.Add(_nucleiHint);

            // ---- Ffuf и sqlmap (нижний блок) ----
            Panel extraDivider = new Panel();
            extraDivider.BackColor = Theme.Border;
            extraDivider.Location = new Point(18, 500);
            extraDivider.Height = 1;
            card.Controls.Add(extraDivider);

            Label extraTitle = Ui.Label("Ffuf и sqlmap — дополнительные движки", 10F, FontStyle.Bold, Theme.Text);
            extraTitle.Location = new Point(18, 514);
            card.Controls.Add(extraTitle);

            _setFfufEnabled = new DarkCheckBox();
            _setFfufEnabled.Text = "Искать скрытые пути (ffuf)";
            _setFfufEnabled.Font = new Font("Segoe UI", 8.8F);
            _setFfufEnabled.AutoSize = true;
            _setFfufEnabled.Location = new Point(18, 544);
            card.Controls.Add(_setFfufEnabled);

            Label ffufPathLabel = Ui.Label("ffuf.exe (пусто — автопоиск)", 8.8F, FontStyle.Bold, Theme.Muted);
            ffufPathLabel.Location = new Point(18, 570);
            card.Controls.Add(ffufPathLabel);

            _setFfufPath = Ui.TextBox("", false, 0);
            _setFfufPath.Location = new Point(18, 588);
            _setFfufPath.Height = 26;
            card.Controls.Add(_setFfufPath);

            _btnBrowseFfuf = Ui.Button("Обзор…", false, 78, 24);
            _btnBrowseFfuf.Location = new Point(198, 564);
            _btnBrowseFfuf.Click += delegate { BrowseFfuf(); };
            card.Controls.Add(_btnBrowseFfuf);

            Label wordlistLabel = Ui.Label("Словарь путей (txt, по одному на строку)", 8.8F, FontStyle.Bold, Theme.Muted);
            wordlistLabel.Location = new Point(18, 622);
            card.Controls.Add(wordlistLabel);

            _setFfufWordlist = Ui.TextBox("", false, 0);
            _setFfufWordlist.Location = new Point(18, 640);
            _setFfufWordlist.Height = 26;
            card.Controls.Add(_setFfufWordlist);

            _btnBrowseWordlist = Ui.Button("Обзор…", false, 78, 24);
            _btnBrowseWordlist.Location = new Point(198, 616);
            _btnBrowseWordlist.Click += delegate { BrowseWordlist(); };
            card.Controls.Add(_btnBrowseWordlist);

            _setSqlmapEnabled = new DarkCheckBox();
            _setSqlmapEnabled.Text = "SQL-инъекции (sqlmap, обнаружение)";
            _setSqlmapEnabled.Font = new Font("Segoe UI", 8.8F);
            _setSqlmapEnabled.AutoSize = true;
            _setSqlmapEnabled.Location = new Point(438, 544);
            card.Controls.Add(_setSqlmapEnabled);

            Label sqlmapLabel = Ui.Label("Python для sqlmap (пусто — tools\\python)", 8.8F, FontStyle.Bold, Theme.Muted);
            sqlmapLabel.Location = new Point(438, 570);
            card.Controls.Add(sqlmapLabel);

            _setSqlmapPython = Ui.TextBox("", false, 0);
            _setSqlmapPython.Location = new Point(438, 588);
            _setSqlmapPython.Height = 26;
            card.Controls.Add(_setSqlmapPython);

            _btnBrowseSqlmapPython = Ui.Button("Обзор…", false, 78, 24);
            _btnBrowseSqlmapPython.Location = new Point(618, 564);
            _btnBrowseSqlmapPython.Click += delegate { BrowseSqlmapPython(); };
            card.Controls.Add(_btnBrowseSqlmapPython);

            Label sqlmapTimeoutLabel = Ui.Label("Лимит sqlmap на URL, мин", 8.8F, FontStyle.Bold, Theme.Muted);
            sqlmapTimeoutLabel.Location = new Point(438, 622);
            card.Controls.Add(sqlmapTimeoutLabel);

            _setSqlmapTimeout = new DarkNumericBox();
            _setSqlmapTimeout.Minimum = 2;
            _setSqlmapTimeout.Maximum = 30;
            _setSqlmapTimeout.Font = new Font("Segoe UI", 9.5F);
            _setSqlmapTimeout.Location = new Point(438, 640);
            _setSqlmapTimeout.Width = 80;
            card.Controls.Add(_setSqlmapTimeout);

            Label engineHint = Ui.WrapLabel(
                "ffuf ищет только скрытые пути по вашему словарю с малой скоростью. sqlmap проверяет " +
                "URL с параметрами в режиме обнаружения: level=1, risk=1, boolean/error, без дампа " +
                "данных, чтения файлов и команд. Оба движка выключены по умолчанию и не мешают " +
                "основной проверке, если падают или не установлены.",
                8.5F, FontStyle.Regular, Theme.Muted);
            engineHint.Location = new Point(18, 682);
            engineHint.Height = 64;
            card.Controls.Add(engineHint);

            // ---- Wireshark: запись трафика ----
            Panel wiresharkDivider = new Panel();
            wiresharkDivider.BackColor = Theme.Border;
            wiresharkDivider.Location = new Point(18, 850);
            wiresharkDivider.Height = 1;
            card.Controls.Add(wiresharkDivider);

            Label wiresharkTitle = Ui.Label("Wireshark — запись трафика проверки", 10F, FontStyle.Bold, Theme.Text);
            wiresharkTitle.Location = new Point(18, 864);
            card.Controls.Add(wiresharkTitle);

            _setPcapEnabled = new DarkCheckBox();
            _setPcapEnabled.Text = "Записывать трафик в .pcapng";
            _setPcapEnabled.Font = new Font("Segoe UI", 8.8F);
            _setPcapEnabled.AutoSize = true;
            _setPcapEnabled.Location = new Point(18, 892);
            card.Controls.Add(_setPcapEnabled);

            Label tsharkLabel = Ui.Label("tshark.exe (пусто — автопоиск)", 8.8F, FontStyle.Bold, Theme.Muted);
            tsharkLabel.Location = new Point(18, 918);
            card.Controls.Add(tsharkLabel);

            _setTsharkPath = Ui.TextBox("", false, 0);
            _setTsharkPath.Location = new Point(18, 938);
            _setTsharkPath.Height = 26;
            card.Controls.Add(_setTsharkPath);

            _btnBrowseTshark = Ui.Button("Обзор…", false, 78, 24);
            _btnBrowseTshark.Location = new Point(198, 914);
            _btnBrowseTshark.Click += delegate { BrowseTshark(); };
            card.Controls.Add(_btnBrowseTshark);

            _btnTestWireshark = Ui.Button("Проверить Wireshark", false, 186, 34);
            _btnTestWireshark.Location = new Point(438, 892);
            _btnTestWireshark.Click += delegate { TestWireshark(); };
            card.Controls.Add(_btnTestWireshark);

            _wiresharkHint = Ui.WrapLabel(
                "Wireshark не входит в сборку и не устанавливается: ZapAudit использует уже " +
                "установленный tshark/dumpcap. Запись идёт только по адресу цели и сохраняется " +
                "в %LOCALAPPDATA%\\ZapAudit\\captures. Файл можно открыть в Wireshark после проверки.",
                8.5F, FontStyle.Regular, Theme.Muted);
            _wiresharkHint.Location = new Point(438, 934);
            _wiresharkHint.Height = 88;
            card.Controls.Add(_wiresharkHint);

            _settingsStatus = Ui.WrapLabel("", 9F, FontStyle.Regular, Theme.Muted);
            _settingsStatus.Location = new Point(18, 1036);
            _settingsStatus.Height = 56;
            card.Controls.Add(_settingsStatus);

            EventHandler layout = delegate
            {
                int half = Math.Max(300, card.Width / 2);
                int leftWidth = half - 36;
                int rightX = half + 18;
                int rightWidth = card.Width - rightX - 18;
                int zapBoxWidth = Math.Max(120, leftWidth - 108);
                int javaBoxWidth = Math.Max(120, leftWidth - 102);
                int nucleiBoxWidth = Math.Max(120, rightWidth - 104);

                _setZapDir.Width = zapBoxWidth;
                _setJava.Width = javaBoxWidth;
                _setNucleiPath.Width = nucleiBoxWidth;

                browse.Location = new Point(18 + zapBoxWidth + 8, 62);
                browseJava.Location = new Point(18 + javaBoxWidth + 8, 122);
                _btnBrowseNuclei.Location = new Point(rightX + nucleiBoxWidth + 8, 92);

                _settingsDivider.Location = new Point(half, 18);
                _settingsDivider.Size = new Size(1, 482);

                nucleiTitle.Left = rightX;
                _setNucleiEnabled.Left = rightX;
                nucleiPathLabel.Left = rightX;
                _setNucleiPath.Left = rightX;
                _btnTestNuclei.Left = rightX;
                downloadNuclei.Left = rightX;
                _nucleiHint.Left = rightX;
                _nucleiHint.Width = Math.Max(180, rightWidth);
                nucleiPathLabel.Width = Math.Max(180, rightWidth);

                int fullWidth = Math.Max(320, card.Width - 36);
                int columnWidth = Math.Max(150, (card.Width - 54) / 2);
                int rightColumn = 18 + columnWidth + 18;
                int leftEdge = 18 + columnWidth;

                extraDivider.Width = fullWidth;
                extraTitle.Width = fullWidth;
                engineHint.Width = fullWidth;
                engineHint.Height = Math.Max(48, engineHint.GetPreferredSize(new Size(fullWidth, 0)).Height);

                wiresharkDivider.Width = fullWidth;
                wiresharkTitle.Width = fullWidth;
                tsharkLabel.Width = Math.Max(180, columnWidth);
                _setTsharkPath.Width = Math.Max(120, columnWidth);
                _btnBrowseTshark.Location = new Point(leftEdge - _btnBrowseTshark.Width, 914);
                _btnTestWireshark.Left = rightColumn;
                _wiresharkHint.Left = rightColumn;
                _wiresharkHint.Width = Math.Max(180, columnWidth);
                _wiresharkHint.Height = Math.Max(60,
                    _wiresharkHint.GetPreferredSize(new Size(Math.Max(180, columnWidth), 0)).Height);
                _settingsStatus.Top = _wiresharkHint.Top + _wiresharkHint.Height + 12;

                _btnBrowseFfuf.Location = new Point(leftEdge - _btnBrowseFfuf.Width, 564);
                _setFfufPath.Width = Math.Max(120, columnWidth);
                _btnBrowseWordlist.Location = new Point(leftEdge - _btnBrowseWordlist.Width, 616);
                _setFfufWordlist.Width = Math.Max(120, columnWidth);
                wordlistLabel.Width = Math.Max(180, columnWidth);

                _setSqlmapEnabled.Left = rightColumn;
                sqlmapLabel.Left = rightColumn;
                sqlmapLabel.Width = Math.Max(180, columnWidth);
                _setSqlmapPython.Left = rightColumn;
                _setSqlmapPython.Width = Math.Max(120, columnWidth);
                _btnBrowseSqlmapPython.Location = new Point(
                    rightColumn + columnWidth - _btnBrowseSqlmapPython.Width, 564);
                sqlmapTimeoutLabel.Left = rightColumn;
                _setSqlmapTimeout.Left = rightColumn;

                runNote.Width = Math.Max(180, leftWidth);
                _settingsStatus.Width = Math.Max(300, card.Width - 36);
            };
            card.Resize += layout;

            _setZapDir.Text = _config.ZapDirectory;
            _setJava.Text = _config.JavaPath;
            _setPort.Value = _config.ZapPort;
            _setTimeout.Value = _config.ActiveTimeoutMinutes;
            _setGeo.Checked = _config.InternetEnrichment;
            _setXss.Checked = _config.PassiveXss;

            string nucleiExe = NucleiLocator.FindExecutable(_config.NucleiPath);
            _setNucleiPath.Text = nucleiExe == "" ? _config.NucleiPath : nucleiExe;
            _setNucleiEnabled.Checked = _config.NucleiEnabled;

            _setFfufEnabled.Checked = _config.FfufEnabled;
            string ffufExe = FfufLocator.FindExecutable(_config.FfufPath);
            _setFfufPath.Text = ffufExe == "" ? _config.FfufPath : ffufExe;
            string wordlist = FfufLocator.FindWordlist(_config.FfufWordlist);
            _setFfufWordlist.Text = wordlist == "" ? _config.FfufWordlist : wordlist;

            _setSqlmapEnabled.Checked = _config.SqlmapEnabled;
            string sqlmapPython = SqlmapLocator.FindPython(_config.SqlmapPython);
            _setSqlmapPython.Text = sqlmapPython == "" ? _config.SqlmapPython : sqlmapPython;
            _setSqlmapTimeout.Value = Math.Max(2, Math.Min(30, _config.SqlmapTimeoutMinutes));

            _setPcapEnabled.Checked = _config.PcapEnabled;
            string tsharkExe = CaptureLocator.FindTshark(_config.TsharkPath);
            _setTsharkPath.Text = tsharkExe == "" ? _config.TsharkPath : tsharkExe;
        }

        private void BrowseZap()
        {
            FolderBrowserDialog dialog = new FolderBrowserDialog();
            dialog.Description = "Выберите папку установки OWASP ZAP (там лежит zap-*.jar)";
            if (dialog.ShowDialog(this) == DialogResult.OK)
            {
                _setZapDir.Text = dialog.SelectedPath;
            }
        }

        private void BrowseJava()
        {
            OpenFileDialog dialog = new OpenFileDialog();
            dialog.Title = "Выберите java.exe";
            dialog.Filter = "java.exe|java.exe|Программы (*.exe)|*.exe";
            if (dialog.ShowDialog(this) == DialogResult.OK)
            {
                _setJava.Text = dialog.FileName;
            }
        }

        private void BrowseNuclei()
        {
            OpenFileDialog dialog = new OpenFileDialog();
            dialog.Title = "Выберите nuclei.exe";
            dialog.Filter = "nuclei.exe|nuclei.exe|Программы (*.exe)|*.exe";
            if (dialog.ShowDialog(this) == DialogResult.OK)
            {
                _setNucleiPath.Text = dialog.FileName;
            }
        }

        private void BrowseFfuf()
        {
            OpenFileDialog dialog = new OpenFileDialog();
            dialog.Title = "Выберите ffuf.exe";
            dialog.Filter = "ffuf.exe|ffuf.exe|Программы (*.exe)|*.exe";
            if (dialog.ShowDialog(this) == DialogResult.OK)
            {
                _setFfufPath.Text = dialog.FileName;
            }
        }

        private void BrowseWordlist()
        {
            OpenFileDialog dialog = new OpenFileDialog();
            dialog.Title = "Выберите словарь путей (txt)";
            dialog.Filter = "Текстовые файлы (*.txt)|*.txt|Все файлы (*.*)|*.*";
            if (dialog.ShowDialog(this) == DialogResult.OK)
            {
                _setFfufWordlist.Text = dialog.FileName;
            }
        }

        private void BrowseSqlmapPython()
        {
            OpenFileDialog dialog = new OpenFileDialog();
            dialog.Title = "Выберите python.exe для sqlmap";
            dialog.Filter = "python.exe|python.exe|Программы (*.exe)|*.exe";
            if (dialog.ShowDialog(this) == DialogResult.OK)
            {
                _setSqlmapPython.Text = dialog.FileName;
            }
        }

        private void BrowseTshark()
        {
            OpenFileDialog dialog = new OpenFileDialog();
            dialog.Title = "Выберите tshark.exe";
            dialog.Filter = "tshark.exe|tshark.exe|Программы (*.exe)|*.exe";
            if (dialog.ShowDialog(this) == DialogResult.OK)
            {
                _setTsharkPath.Text = dialog.FileName;
            }
        }

        private void FindZap()
        {
            string dir = ZapLocator.FindDirectory(_setZapDir.Text);
            if (dir == "")
            {
                MessageBox.Show(this,
                    "ZAP не найден в стандартных папках. Укажите папку вручную: в ней должен быть zap-*.jar.",
                    "ZapAudit", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            _setZapDir.Text = dir;
            _settingsStatus.Text = "Найден ZAP: " + dir;
            _settingsStatus.ForeColor = Theme.Green;
        }

        private void SaveSettings()
        {
            string dir = _setZapDir.Text.Trim();
            if (dir != "" && !ZapLocator.IsValidDirectory(dir))
            {
                MessageBox.Show(this,
                    "В указанной папке нет zap-*.jar. Выберите папку установки OWASP ZAP.",
                    "ZapAudit", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            string nucleiPath = _setNucleiPath.Text.Trim();
            if (nucleiPath != "" && NucleiLocator.FindExecutable(nucleiPath) == "")
            {
                MessageBox.Show(this,
                    "nuclei.exe не найден по указанному пути. Очистите поле для автопоиска " +
                    "или выберите существующий nuclei.exe.",
                    "ZapAudit", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            string ffufPath = _setFfufPath.Text.Trim();
            if (ffufPath != "" && FfufLocator.FindExecutable(ffufPath) == "")
            {
                MessageBox.Show(this,
                    "ffuf.exe не найден по указанному пути. Очистите поле для автопоиска " +
                    "или выберите существующий ffuf.exe.",
                    "ZapAudit", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            string wordlist = _setFfufWordlist.Text.Trim();
            if (wordlist != "" && !File.Exists(wordlist))
            {
                MessageBox.Show(this,
                    "Файл словаря не найден. Выберите существующий txt-файл или очистите поле.",
                    "ZapAudit", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            string sqlmapPython = _setSqlmapPython.Text.Trim();
            if (sqlmapPython != "" && SqlmapLocator.FindPython(sqlmapPython) == "")
            {
                MessageBox.Show(this,
                    "python.exe для sqlmap не найден по указанному пути. Очистите поле для автопоиска " +
                    "или выберите существующий python.exe.",
                    "ZapAudit", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            string tsharkPath = _setTsharkPath.Text.Trim();
            if (tsharkPath != "" && CaptureLocator.FindTshark(tsharkPath) == "")
            {
                MessageBox.Show(this,
                    "tshark.exe не найден по указанному пути. Очистите поле для автопоиска " +
                    "или выберите существующий tshark.exe.",
                    "ZapAudit", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            _config.ZapDirectory = dir;
            _config.JavaPath = string.IsNullOrEmpty(_setJava.Text.Trim()) ? "java.exe" : _setJava.Text.Trim();
            _config.ZapPort = (int)_setPort.Value;
            _config.ActiveTimeoutMinutes = (int)_setTimeout.Value;
            _config.InternetEnrichment = _setGeo.Checked;
            _config.PassiveXss = _setXss.Checked;
            _config.NucleiEnabled = _setNucleiEnabled.Checked;
            _config.NucleiPath = nucleiPath == "" ? "" : NucleiLocator.FindExecutable(nucleiPath);
            _config.FfufEnabled = _setFfufEnabled.Checked;
            _config.FfufPath = ffufPath == "" ? "" : FfufLocator.FindExecutable(ffufPath);
            _config.FfufWordlist = wordlist == "" ? "" : wordlist;
            _config.SqlmapEnabled = _setSqlmapEnabled.Checked;
            _config.SqlmapPython = sqlmapPython == "" ? "" : SqlmapLocator.FindPython(sqlmapPython);
            _config.SqlmapScript = "";
            _config.SqlmapTimeoutMinutes = (int)_setSqlmapTimeout.Value;
            _config.PcapEnabled = _setPcapEnabled.Checked;
            _config.TsharkPath = tsharkPath == "" ? "" : CaptureLocator.FindTshark(tsharkPath);
            Config.Save(_config);
            UpdateZapState();

            _settingsStatus.Text = "Сохранено. " + (dir == ""
                ? "ZAP не задан — проверка не запустится, пока не укажете папку. "
                : "ZAP: " + dir + ". ") +
                (_config.NucleiEnabled
                    ? (_config.NucleiPath == "" ? "Nuclei: включён, exe не найден." : "Nuclei: " + _config.NucleiPath)
                    : "Nuclei: выключен.") +
                (_config.FfufEnabled
                    ? " Ffuf: " + (_config.FfufPath == "" ? "включён, exe не найден." : "включён.")
                    : " Ffuf: выключен.") +
                (_config.SqlmapEnabled
                    ? " sqlmap: " + (_config.SqlmapPython == "" ? "включён, python не найден." : "включён.")
                    : " sqlmap: выключен.") +
                (_config.PcapEnabled
                    ? " Wireshark: " + (_config.TsharkPath == "" ? "включён, tshark не найден." : "включён.")
                    : " Wireshark: выключен.");
            _settingsStatus.ForeColor = dir == "" ? Theme.Amber
                : (_config.NucleiEnabled && _config.NucleiPath == "" ? Theme.Amber
                : (_config.PcapEnabled && _config.TsharkPath == "" ? Theme.Amber : Theme.Green));
            AppendLog("Настройки сохранены. ZAP: " + (dir == "" ? "не задан" : dir) +
                ". Nuclei: " + (_config.NucleiEnabled
                    ? (_config.NucleiPath == "" ? "не найден" : _config.NucleiPath)
                    : "выключен") +
                ". Ffuf: " + (_config.FfufEnabled ? "включён" : "выключен") +
                ". sqlmap: " + (_config.SqlmapEnabled ? "включён" : "выключен") +
                ". Wireshark: " + (_config.PcapEnabled
                    ? (_config.TsharkPath == "" ? "включён, tshark не найден" : "включён")
                    : "выключен"));
        }

        private void TestZap()
        {
            if (_zapTesting || _busy)
            {
                return;
            }

            string dir = _setZapDir.Text.Trim();
            if (dir == "" || !ZapLocator.IsValidDirectory(dir))
            {
                MessageBox.Show(this,
                    "Сначала укажите папку OWASP ZAP с файлом zap-*.jar.",
                    "ZapAudit", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            _zapTesting = true;
            _btnTestZap.Enabled = false;
            _btnSaveSettings.Enabled = false;
            _settingsStatus.ForeColor = Theme.Muted;
            _settingsStatus.Text = "Запуск ZAP для проверки…";

            AppConfig config = new AppConfig();
            config.ZapDirectory = dir;
            config.JavaPath = string.IsNullOrEmpty(_setJava.Text.Trim()) ? "java.exe" : _setJava.Text.Trim();
            config.ZapPort = (int)_setPort.Value;

            Progress<AuditProgress> progress = new Progress<AuditProgress>(delegate(AuditProgress value)
            {
                if (value != null)
                {
                    _settingsStatus.Text = value.Stage + " · " + value.Message;
                }
            });

            System.Threading.Thread worker = new System.Threading.Thread(delegate()
            {
                string message;
                bool ok = false;
                try
                {
                    using (ZapManager manager = new ZapManager())
                    {
                        manager.Start(config, progress);
                        message = "ZAP " + manager.Version + " запущен и отвечает на порту " + manager.Port + ".";
                        manager.Stop();
                        ok = true;
                    }
                }
                catch (Exception ex)
                {
                    message = "Ошибка: " + ex.Message;
                    Trace.Write("ZAP test failed: " + ex);
                }

                try
                {
                    BeginInvoke(new Action<bool, string>(OnZapTested), ok, message);
                }
                catch { }
            });
            worker.IsBackground = true;
            worker.Start();
        }

        private void OnZapTested(bool ok, string message)
        {
            _zapTesting = false;
            _btnTestZap.Enabled = true;
            _btnSaveSettings.Enabled = true;
            _settingsStatus.Text = message;
            _settingsStatus.ForeColor = ok ? Theme.Green : Theme.Red;
            AppendLog("Проверка ZAP: " + message);
        }

        private void TestNuclei()
        {
            if (_nucleiTesting || _busy)
            {
                return;
            }

            string exe = NucleiLocator.FindExecutable(_setNucleiPath.Text.Trim());
            if (exe == "")
            {
                MessageBox.Show(this,
                    "nuclei.exe не найден. Укажите путь или положите файл в папку tools рядом с ZapAudit.exe.",
                    "ZapAudit", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            _setNucleiPath.Text = exe;
            _nucleiTesting = true;
            _btnTestNuclei.Enabled = false;
            _btnSaveSettings.Enabled = false;
            _settingsStatus.ForeColor = Theme.Muted;
            _settingsStatus.Text = "Проверка Nuclei… При первом запуске скачиваются шаблоны, это может занять пару минут.";

            System.Threading.Thread worker = new System.Threading.Thread(delegate()
            {
                string message;
                bool ok = false;
                try
                {
                    string version = NucleiScanner.Check(exe, System.Threading.CancellationToken.None,
                        delegate(string line) { Trace.Write("Nuclei check: " + line); });
                    string templates = NucleiLocator.FindTemplates(exe);
                    message = "Nuclei " + (string.IsNullOrEmpty(version) ? "готов" : "v" + version) +
                        " · шаблонов: " + NucleiLocator.CountTemplates(templates) + ".";
                    ok = true;
                }
                catch (Exception ex)
                {
                    message = "Ошибка Nuclei: " + ex.Message;
                    Trace.Write("Nuclei test failed: " + ex);
                }

                try
                {
                    BeginInvoke(new Action<bool, string>(OnNucleiTested), ok, message);
                }
                catch { }
            });
            worker.IsBackground = true;
            worker.Start();
        }

        private void OnNucleiTested(bool ok, string message)
        {
            _nucleiTesting = false;
            _btnTestNuclei.Enabled = true;
            _btnSaveSettings.Enabled = true;
            _settingsStatus.Text = message;
            _settingsStatus.ForeColor = ok ? Theme.Green : Theme.Red;
            AppendLog("Проверка Nuclei: " + message);
        }

        private void TestWireshark()
        {
            if (_wiresharkTesting || _busy)
            {
                return;
            }

            string exe = CaptureLocator.FindTshark(_setTsharkPath.Text.Trim());
            if (exe == "")
            {
                MessageBox.Show(this,
                    "tshark.exe не найден. Укажите путь, установите Wireshark или положите tshark.exe " +
                    "в папку tools рядом с ZapAudit.exe.",
                    "ZapAudit", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            _setTsharkPath.Text = exe;
            _wiresharkTesting = true;
            _btnTestWireshark.Enabled = false;
            _btnSaveSettings.Enabled = false;
            _settingsStatus.ForeColor = Theme.Muted;
            _settingsStatus.Text = "Проверка Wireshark…";

            System.Threading.Thread worker = new System.Threading.Thread(delegate()
            {
                string message;
                bool ok = false;
                try
                {
                    string version = CaptureLocator.Version(exe, System.Threading.CancellationToken.None);
                    List<CaptureInterfaceInfo> interfaces = CaptureLocator.Interfaces(
                        exe, System.Threading.CancellationToken.None);
                    bool loopback = false;
                    foreach (CaptureInterfaceInfo item in interfaces)
                    {
                        if (item.Id.IndexOf("loopback", StringComparison.OrdinalIgnoreCase) >= 0 ||
                            item.Name.IndexOf("loopback", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            loopback = true;
                        }
                    }
                    message = "Wireshark " + (string.IsNullOrEmpty(version) ? "готов" : "v" + version) +
                        " · интерфейсов: " + interfaces.Count +
                        " · loopback: " + (loopback ? "есть" : "нет") + ".";
                    ok = interfaces.Count > 0;
                }
                catch (Exception ex)
                {
                    message = "Ошибка Wireshark: " + ex.Message;
                    Trace.Write("Wireshark test failed: " + ex);
                }

                try
                {
                    BeginInvoke(new Action<bool, string>(OnWiresharkTested), ok, message);
                }
                catch { }
            });
            worker.IsBackground = true;
            worker.Start();
        }

        private void OnWiresharkTested(bool ok, string message)
        {
            _wiresharkTesting = false;
            _btnTestWireshark.Enabled = true;
            _btnSaveSettings.Enabled = true;
            _settingsStatus.Text = message;
            _settingsStatus.ForeColor = ok ? Theme.Green : Theme.Red;
            AppendLog("Проверка Wireshark: " + message);
        }
    }
}
