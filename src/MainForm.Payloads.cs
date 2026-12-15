using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Threading;
using System.Windows.Forms;

namespace ZapAudit
{
    public sealed partial class MainForm
    {
        private TextBox _payloadSearch;
        private ComboBox _payloadCategory;
        private Label _payloadStats;
        private DataGridView _payloadGrid;
        private TextBox _payloadPreview;
        private Button _btnPayloadReload;
        private Button _btnPayloadFolder;
        private Button _btnPayloadCopy;
        private CheckBox _chkPayloadInScan;
        private TextBox _probeUrl;
        private CheckBox _probeXss;
        private CheckBox _probeSsti;
        private CheckBox _probeRedirect;
        private CheckBox _probeCrlf;
        private CheckBox _probeTraversal;
        private CheckBox _probeSqli;
        private NumericUpDown _probeLimit;
        private Button _btnRunProbes;
        private Label _lblProbeStatus;
        private ListView _probeResults;
        private PayloadLibrary _payloadLibrary;
        private PayloadEntry _currentPayload;
        private bool _payloadsLoading;
        private bool _probesRunning;

        private void BuildPayloadsPage()
        {
            Panel body;
            Panel page = CreatePage("payloads", "PayloadsAllTheThings",
                "Полная библиотека payload'ов: поиск, категории и безопасные пробы на своём стенде.", out body);

            TableLayoutPanel root = new TableLayoutPanel();
            root.Dock = DockStyle.Fill;
            root.ColumnCount = 1;
            root.RowCount = 3;
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 64));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 55));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 45));
            body.Controls.Add(root);

            Panel toolbar = new Panel();
            toolbar.Dock = DockStyle.Fill;
            root.Controls.Add(toolbar, 0, 0);

            _payloadSearch = Ui.TextBox("", false, 0);
            _payloadSearch.Location = new Point(0, 6);
            _payloadSearch.Width = 250;
            _payloadSearch.Height = 28;
            _payloadSearch.TextChanged += delegate { ApplyPayloadFilter(); };
            toolbar.Controls.Add(_payloadSearch);

            _payloadCategory = new ComboBox();
            _payloadCategory.DropDownStyle = ComboBoxStyle.DropDownList;
            _payloadCategory.Font = new Font("Segoe UI", 9F);
            _payloadCategory.Location = new Point(258, 6);
            _payloadCategory.Width = 170;
            _payloadCategory.Height = 28;
            _payloadCategory.SelectedIndexChanged += delegate { ApplyPayloadFilter(); };
            toolbar.Controls.Add(_payloadCategory);

            _btnPayloadReload = Ui.Button("Обновить", false, 80, 28);
            _btnPayloadReload.Location = new Point(436, 6);
            _btnPayloadReload.Click += delegate { LoadPayloadLibrary(true); };
            toolbar.Controls.Add(_btnPayloadReload);

            _btnPayloadFolder = Ui.Button("Папка…", false, 76, 28);
            _btnPayloadFolder.Location = new Point(524, 6);
            _btnPayloadFolder.Click += delegate { BrowsePayloadsFolder(); };
            toolbar.Controls.Add(_btnPayloadFolder);

            _payloadStats = Ui.Label("Библиотека ещё не загружена.", 8F, FontStyle.Regular, Theme.Muted);
            _payloadStats.Location = new Point(0, 38);
            _payloadStats.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            toolbar.Controls.Add(_payloadStats);

            Label payloadHint = Ui.WrapLabel(
                "Локально: поиск и копирование payload'ов. В сеть уходят только безопасные пробы " +
                "(XSS, SSTI, redirect, CRLF, traversal, SQL error) и только после подтверждения. " +
                "RCE, загрузка файлов, десериализация и остальные категории — только просмотр.",
                8.2F, FontStyle.Regular, Theme.Muted);
            payloadHint.Location = new Point(0, 62);
            payloadHint.Size = new Size(760, 24);
            payloadHint.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            toolbar.Controls.Add(payloadHint);

            Action layoutToolbar = delegate
            {
                _payloadStats.Width = Math.Max(120, toolbar.Width - 2);
                payloadHint.Width = Math.Max(300, toolbar.Width - 2);
                int hintHeight = Math.Max(24,
                    payloadHint.GetPreferredSize(new Size(payloadHint.Width, 0)).Height);
                if (payloadHint.Height != hintHeight)
                {
                    payloadHint.Height = hintHeight;
                }
                float rowHeight = Math.Max(64, payloadHint.Bottom + 8);
                if (Math.Abs(root.RowStyles[0].Height - rowHeight) > 0.5f)
                {
                    root.RowStyles[0].Height = rowHeight;
                    QueuePerformLayout(root);
                }
            };
            toolbar.Resize += delegate { layoutToolbar(); };

            Panel library = Ui.Card();
            library.Dock = DockStyle.Fill;
            library.Margin = new Padding(0, 0, 0, 10);
            root.Controls.Add(library, 0, 1);
            
            Label libraryTitle = Ui.Label("Библиотека", 9F, FontStyle.Bold, Theme.Text);
            libraryTitle.Location = new Point(18, 10);
            library.Controls.Add(libraryTitle);

            LinkLabel payloadHelp = new LinkLabel();
            payloadHelp.Text = "Как это работает?";
            payloadHelp.Font = new Font("Segoe UI", 8.2F);
            payloadHelp.AutoSize = true;
            payloadHelp.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            payloadHelp.Location = new Point(900, 10);
            payloadHelp.LinkClicked += delegate { ShowPayloadHelp(); };
            library.Controls.Add(payloadHelp);
            library.Resize += delegate
            {
                payloadHelp.Left = Math.Max(92, library.Width - 18 - payloadHelp.Width);
            };

            _payloadGrid = Ui.Grid();
            _payloadGrid.Location = new Point(18, 34);
            _payloadGrid.Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
            _payloadGrid.Columns.Add("Category", "Категория");
            _payloadGrid.Columns.Add("Name", "Раздел");
            _payloadGrid.Columns.Add("Payload", "Payload");
            _payloadGrid.Columns.Add("Source", "Файл");
            _payloadGrid.Columns[0].FillWeight = 70;
            _payloadGrid.Columns[1].FillWeight = 70;
            _payloadGrid.Columns[2].FillWeight = 240;
            _payloadGrid.Columns[3].FillWeight = 80;
            _payloadGrid.SelectionChanged += delegate { ShowPayloadPreview(); };
            _payloadGrid.CellDoubleClick += delegate { CopyCurrentPayload(); };
            library.Controls.Add(_payloadGrid);

            _payloadPreview = Ui.TextBox("", true, 90);
            _payloadPreview.Location = new Point(18, 34);
            _payloadPreview.ReadOnly = true;
            _payloadPreview.Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
            _payloadPreview.Font = new Font("Consolas", 9F);
            library.Controls.Add(_payloadPreview);

            _btnPayloadCopy = Ui.Button("Копировать payload", false, 150, 26);
            _btnPayloadCopy.Location = new Point(18, 34);
            _btnPayloadCopy.Click += delegate { CopyCurrentPayload(); };
            library.Controls.Add(_btnPayloadCopy);

            Action layoutLibrary = delegate
            {
                int previewWidth = Math.Max(180, Math.Min(340, library.Width / 3));
                int gridWidth = Math.Max(220, library.Width - 36 - previewWidth - 12);
                _payloadGrid.Width = gridWidth;
                _payloadGrid.Height = Math.Max(80, library.Height - 56);
                _btnPayloadCopy.Left = 18 + gridWidth + 12;
                _btnPayloadCopy.Top = Math.Max(34, library.Height - 38);
                _payloadPreview.Left = _btnPayloadCopy.Left;
                _payloadPreview.Top = 34;
                _payloadPreview.Width = Math.Max(160, library.Width - _payloadPreview.Left - 18);
                _payloadPreview.Height = Math.Max(60, library.Height - 80);
            };
            library.Resize += delegate { layoutLibrary(); };

            Panel probes = Ui.Card();
            probes.Dock = DockStyle.Fill;
            root.Controls.Add(probes, 0, 2);

            Label probeTitle = Ui.Label("Безопасные пробы по библиотеке", 9F, FontStyle.Bold, Theme.Text);
            probeTitle.Location = new Point(18, 10);
            probes.Controls.Add(probeTitle);

            _chkPayloadInScan = new DarkCheckBox();
            _chkPayloadInScan.Text = "Запускать в основном скане";
            _chkPayloadInScan.Font = new Font("Segoe UI", 8.5F);
            _chkPayloadInScan.AutoSize = true;
            _chkPayloadInScan.Checked = _config.PayloadProbesEnabled;
            _chkPayloadInScan.Location = new Point(230, 8);
            _chkPayloadInScan.CheckedChanged += delegate
            {
                _config.PayloadProbesEnabled = _chkPayloadInScan.Checked;
                Config.Save(_config);
                AppendLog("PayloadsAllTheThings: пробы " +
                    (_chkPayloadInScan.Checked ? "включены" : "отключены") + " в основном скане");
            };
            probes.Controls.Add(_chkPayloadInScan);

            _probeUrl = Ui.TextBox("", false, 0);
            _probeUrl.Location = new Point(18, 38);
            _probeUrl.Height = 26;
            _probeUrl.Text = _config.LastUrl;
            probes.Controls.Add(_probeUrl);

            _probeXss = ProbeCheck("XSS", 18, 76, true);
            _probeSsti = ProbeCheck("SSTI", 120, 76, true);
            _probeRedirect = ProbeCheck("Redirect", 222, 76, true);
            _probeCrlf = ProbeCheck("CRLF", 340, 76, true);
            _probeTraversal = ProbeCheck("Traversal", 440, 76, true);
            _probeSqli = ProbeCheck("SQL error", 560, 76, true);

            Label limitLabel = Ui.Label("Payload'ов:", 8.5F, FontStyle.Regular, Theme.Muted);
            limitLabel.Location = new Point(18, 108);
            probes.Controls.Add(limitLabel);

            _probeLimit = new DarkNumericBox();
            _probeLimit.Minimum = 1;
            _probeLimit.Maximum = 5;
            _probeLimit.Value = Math.Max(1, Math.Min(5, _config.ProbePayloadLimit));
            _probeLimit.Location = new Point(96, 106);
            _probeLimit.Width = 52;
            probes.Controls.Add(_probeLimit);

            _btnRunProbes = Ui.Button("Запустить пробы", true, 150, 28);
            _btnRunProbes.Location = new Point(164, 104);
            _btnRunProbes.Click += delegate { RunProbes(); };
            probes.Controls.Add(_btnRunProbes);

            _lblProbeStatus = Ui.WrapLabel("Только безопасные категории · до " +
                Math.Max(1, Math.Min(5, _config.ProbePayloadLimit)) +
                " payload'ов на параметр · без дампа данных.",
                8.2F, FontStyle.Regular, Theme.Muted);
            _lblProbeStatus.Location = new Point(326, 106);
            _lblProbeStatus.Size = new Size(340, 36);
            _lblProbeStatus.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            probes.Controls.Add(_lblProbeStatus);

            _probeResults = new DarkListView();
            _probeResults.View = View.Details;
            _probeResults.FullRowSelect = true;
            _probeResults.GridLines = false;
            _probeResults.Font = new Font("Segoe UI", 8.5F);
            _probeResults.Location = new Point(18, 146);
            _probeResults.Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
            _probeResults.Columns.Add("Риск", 60);
            _probeResults.Columns.Add("Находка", 260);
            _probeResults.Columns.Add("Параметр", 90);
            _probeResults.Columns.Add("Доказательство", 380);
            _probeResults.SelectedIndexChanged += delegate { ShowProbeDetails(); };
            probes.Controls.Add(_probeResults);

            Action layoutProbes = delegate
            {
                _probeUrl.Width = Math.Max(240, probes.Width - 300);
                _lblProbeStatus.Width = Math.Max(160, probes.Width - 344);
                _probeResults.Width = Math.Max(220, probes.Width - 36);
                _probeResults.Height = Math.Max(36, probes.Height - 158);
                _probeResults.Columns[3].Width = Math.Max(180,
                    _probeResults.ClientSize.Width - 60 - 260 - 90 - 2);
            };
            probes.Resize += delegate { layoutProbes(); };

            page.VisibleChanged += delegate
            {
                if (page.Visible)
                {
                    layoutToolbar();
                    layoutLibrary();
                    layoutProbes();
                    LoadPayloadLibrary(false);
                }
            };
        }

        private void ShowPayloadHelp()
        {
            string library = "Библиотека ещё не загружена.";
            if (_payloadLibrary != null && _payloadLibrary.Stats.Entries > 0)
            {
                library = "Источник: " + _payloadLibrary.Stats.Root + "\r\n" +
                    "Загружено: " + Fmt.Number(_payloadLibrary.Stats.Entries) + " записей, " +
                    Fmt.Number(_payloadLibrary.Stats.Categories) + " категорий, " +
                    Fmt.Number(_payloadLibrary.Stats.Files) + " файлов.";
            }

            int limit = _probeLimit == null ? 2 : (int)_probeLimit.Value;
            string text =
                "БИБЛИОТЕКА\r\n" + library + "\r\n\r\n" +
                "Поиск и предпросмотр работают локально: файлы читаются из папки " +
                "PayloadsAllTheThings-master, ничего не отправляется в интернет. " +
                "Источник: github.com/swisskyrepo/PayloadsAllTheThings (ветка master).\r\n\r\n" +
                "БЕЗОПАСНЫЕ ПРОБЫ\r\n" +
                "1. Укажите адрес страницы с параметром, например /search?q=test.\r\n" +
                "2. Для каждого параметра берётся до " + limit + " payload'ов из выбранных категорий.\r\n" +
                "3. Отправляется обычный GET с payload в параметре; ответ сравнивается с базовым.\r\n" +
                "4. Признаки: XSS — отражение без экранирования, SSTI — вычисленное выражение, " +
                "redirect — переход на чужой хост, CRLF — внедрённые заголовки, traversal — маркер " +
                "файла, SQL error — текст ошибки СУБД.\r\n" +
                "5. Ограничения: до 120 запросов, до 8 URL, таймаут " + _config.ProbeTimeoutSeconds +
                " с. Только обнаружение, без дампа данных и выполнения команд.\r\n\r\n" +
                "ЧТО БЕРЁТСЯ ИЗ БИБЛИОТЕКИ\r\n" +
                "Пробуются безопасные payload'ы трёх категорий: XSS Injection, Open Redirect, " +
                "Directory Traversal. SSTI, CRLF и SQL error используют встроенный набор " +
                "(арифметика, маркер заголовка, текст ошибки) — код и файлы не выполняются.\r\n\r\n" +
                "ТОЛЬКО ПРОСМОТР\r\n" +
                "RCE, Command Injection, Upload Insecure Files, Deserialization, LDAP/XXE и остальные " +
                "категории не отправляются — их можно только просматривать и копировать.\r\n\r\n" +
                "Результат: таблица «Риск · Находка · Параметр · Доказательство», статус под кнопкой " +
                "показывает число URL, запросов и находок.";

            MessageBox.Show(this, text, "PayloadsAllTheThings — как это работает",
                MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        private CheckBox ProbeCheck(string text, int x, int y, bool defaultValue)
        {
            CheckBox check = new DarkCheckBox();
            check.Text = text;
            check.Font = new Font("Segoe UI", 8.5F);
            check.ForeColor = Theme.Text;
            check.AutoSize = true;
            check.Checked = defaultValue;
            check.Location = new Point(x, y);
            return check;
        }

        private void LoadPayloadLibrary(bool force)
        {
            if (_payloadsLoading || (!force && _payloadLibrary != null))
            {
                return;
            }
            _payloadsLoading = true;
            _btnPayloadReload.Enabled = false;
            _payloadStats.Text = "Загрузка библиотеки…";
            try
            {
                Cursor previous = Cursor;
                Cursor = Cursors.WaitCursor;
                try
                {
                    PayloadLibrary library = PayloadLibrary.Load(_config.PayloadsPath, 60000);
                    _payloadLibrary = library;
                    if (library.Stats.Entries == 0)
                    {
                        _payloadStats.Text = library.Stats.Error;
                        _payloadStats.ForeColor = Theme.Red;
                        _payloadGrid.Rows.Clear();
                        _payloadCategory.Items.Clear();
                        _payloadCategory.Items.Add("Все категории");
                        _payloadCategory.SelectedIndex = 0;
                        return;
                    }

                    _payloadStats.ForeColor = Theme.Muted;
                    _payloadStats.Text = "master · " + Fmt.Number(library.Stats.Entries) +
                        " записей · " + Fmt.Number(library.Stats.Categories) +
                        " категорий · " + Fmt.Number(library.Stats.Files) + " файлов";
                    _payloadCategory.Items.Clear();
                    _payloadCategory.Items.Add("Все категории");
                    foreach (string category in library.Categories)
                    {
                        _payloadCategory.Items.Add(category);
                    }
                    if (_payloadCategory.Items.Count > 0)
                    {
                        _payloadCategory.SelectedIndex = 0;
                    }
                    ApplyPayloadFilter();
                    AppendLog("PayloadsAllTheThings: загружено " + library.Stats.Entries +
                        " записей, категорий " + library.Stats.Categories);
                }
                finally
                {
                    Cursor = previous;
                }
            }
            catch (Exception ex)
            {
                _payloadStats.Text = "Ошибка библиотеки: " + ex.Message;
                _payloadStats.ForeColor = Theme.Red;
                AppendLog("PayloadsAllTheThings: ошибка загрузки: " + ex.Message);
            }
            finally
            {
                _payloadsLoading = false;
                _btnPayloadReload.Enabled = true;
            }
        }

        private void ApplyPayloadFilter()
        {
            if (_payloadLibrary == null || _payloadGrid == null)
            {
                return;
            }
            string term = _payloadSearch == null ? "" : _payloadSearch.Text.Trim();
            string category = _payloadCategory == null || _payloadCategory.SelectedIndex <= 0
                ? ""
                : (_payloadCategory.SelectedItem == null ? "" : _payloadCategory.SelectedItem.ToString());
            List<PayloadEntry> entries = _payloadLibrary.Search(term, category, 500);

            _payloadGrid.SuspendLayout();
            _payloadGrid.Rows.Clear();
            foreach (PayloadEntry entry in entries)
            {
                int index = _payloadGrid.Rows.Add(entry.Category, entry.Name,
                    Fmt.Clip(entry.Payload, 220), entry.Source + ":" + entry.Line);
                _payloadGrid.Rows[index].Tag = entry;
            }
            _payloadGrid.ResumeLayout();

            _payloadStats.Text = "Найдено " + entries.Count + " из " +
                _payloadLibrary.Stats.Entries + " · категорий " +
                _payloadLibrary.Stats.Categories;
            _payloadStats.ForeColor = Theme.Muted;
        }

        private void ShowPayloadPreview()
        {
            if (_payloadGrid == null || _payloadGrid.SelectedRows.Count == 0)
            {
                return;
            }
            PayloadEntry entry = _payloadGrid.SelectedRows[0].Tag as PayloadEntry;
            _currentPayload = entry;
            if (entry == null)
            {
                _payloadPreview.Text = "";
                return;
            }
            _payloadPreview.Text =
                "Категория: " + entry.Category + "\r\n" +
                "Раздел: " + entry.Name + "\r\n" +
                "Файл: " + entry.Source + ":" + entry.Line + "\r\n\r\n" +
                entry.Payload;
        }

        private void CopyCurrentPayload()
        {
            if (_currentPayload == null)
            {
                return;
            }
            try
            {
                Clipboard.SetText(_currentPayload.Payload);
                _payloadStats.Text = "Payload скопирован в буфер обмена.";
                _payloadStats.ForeColor = Theme.Green;
            }
            catch (Exception ex)
            {
                _payloadStats.Text = "Не удалось скопировать: " + ex.Message;
                _payloadStats.ForeColor = Theme.Red;
            }
        }

        private void BrowsePayloadsFolder()
        {
            using (FolderBrowserDialog dialog = new FolderBrowserDialog())
            {
                dialog.Description = "Папка PayloadsAllTheThings (с категориями XSS Injection, SQL Injection и др.)";
                dialog.SelectedPath = _payloadLibrary != null && Directory.Exists(_payloadLibrary.Root)
                    ? _payloadLibrary.Root
                    : (_config.PayloadsPath == "" ? "" : _config.PayloadsPath);
                if (dialog.ShowDialog(this) == DialogResult.OK)
                {
                    string root = PayloadLibraryLocator.NormalizeRoot(dialog.SelectedPath);
                    if (root == "")
                    {
                        MessageBox.Show(this,
                            "В выбранной папке не найдена библиотека PayloadsAllTheThings. " +
                            "Нужна папка с категориями XSS Injection, SQL Injection и другими.",
                            "ZapAudit", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        return;
                    }
                    _config.PayloadsPath = root;
                    Config.Save(_config);
                    _payloadLibrary = null;
                    LoadPayloadLibrary(true);
                }
            }
        }

        private void RunProbes()
        {
            if (_probesRunning)
            {
                return;
            }
            string normalized;
            string error;
            string input = _probeUrl.Text.Trim();
            if (input == "")
            {
                input = _txtUrl.Text.Trim();
            }
            if (!UrlTools.TryNormalize(input, out normalized, out error))
            {
                MessageBox.Show(this, error, "ZapAudit", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                _probeUrl.Focus();
                return;
            }
            if (_payloadLibrary == null)
            {
                LoadPayloadLibrary(false);
            }
            if (_payloadLibrary == null || _payloadLibrary.Stats.Entries == 0)
            {
                MessageBox.Show(this, "Библиотека PayloadsAllTheThings не загружена.",
                    "ZapAudit", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            // Пробы — активные запросы с тестовыми атаками. Как и скан, они требуют
            // явного подтверждения права на проверку (инвариант 6 в README).
            DialogResult consent = MessageBox.Show(this,
                "Пробы отправят на " + normalized + " тестовые запросы (XSS, SSTI, redirect, CRLF, traversal, SQL).\n\n" +
                "Подтверждаете, что это ваш сервис или у вас есть письменное разрешение на проверку?",
                "Подтверждение права на проверку", MessageBoxButtons.YesNo, MessageBoxIcon.Warning,
                MessageBoxDefaultButton.Button2);
            if (consent != DialogResult.Yes)
            {
                AppendLog("Пробы не запущены: нет подтверждения права на проверку.");
                return;
            }

            ProbeOptions options = new ProbeOptions();
            options.Xss = _probeXss.Checked;
            options.Ssti = _probeSsti.Checked;
            options.Redirect = _probeRedirect.Checked;
            options.Crlf = _probeCrlf.Checked;
            options.Traversal = _probeTraversal.Checked;
            options.Sqli = _probeSqli.Checked;
            options.MaxPayloads = (int)_probeLimit.Value;
            options.TimeoutSeconds = _config.ProbeTimeoutSeconds;
            options.MaxRequests = 120;
            options.MaxUrls = 8;

            _config.ProbePayloadLimit = (int)_probeLimit.Value;
            _config.LastUrl = normalized;
            Config.Save(_config);

            _probesRunning = true;
            _btnRunProbes.Enabled = false;
            _lblProbeStatus.Text = "Пробы выполняются…";
            _lblProbeStatus.ForeColor = Theme.Text;
            _probeResults.Items.Clear();
            _probeUrl.Text = normalized;
            AppendLog("--- Безопасные пробы PayloadsAllTheThings: " + normalized + " ---");

            PayloadLibrary library = _payloadLibrary;
            Thread worker = new Thread(delegate()
            {
                ProbeRunResult run = null;
                try
                {
                    run = PayloadProbeEngine.Run(normalized, null, library, options,
                        CancellationToken.None, AppendLog);
                }
                catch (Exception ex)
                {
                    run = new ProbeRunResult();
                    run.Error = ex.Message;
                }
                try
                {
                    BeginInvoke(new Action<ProbeRunResult>(OnProbesDone), run);
                }
                catch { }
            });
            worker.IsBackground = true;
            worker.Start();
        }

        private void OnProbesDone(ProbeRunResult run)
        {
            _probesRunning = false;
            _btnRunProbes.Enabled = true;
            if (run == null)
            {
                _lblProbeStatus.Text = "Пробы не вернули результат.";
                _lblProbeStatus.ForeColor = Theme.Red;
                return;
            }

            foreach (Finding finding in run.Findings)
            {
                ListViewItem item = new ListViewItem(finding.RiskShort);
                item.SubItems.Add(finding.Title);
                item.SubItems.Add(finding.Param == null ? "" : finding.Param);
                item.SubItems.Add(Fmt.Clip(finding.Evidence, 160));
                item.Tag = finding;
                item.ForeColor = Theme.RiskColor(finding.Risk);
                _probeResults.Items.Add(item);
            }

            _lblProbeStatus.Text = run.Note == null ? "Готово." : run.Note;
            _lblProbeStatus.ForeColor = run.Findings.Count > 0 ? Theme.Green : Theme.Muted;

            if (run.Findings.Count == 0)
            {
                AppendLog("Payloads: находок нет. " + (run.Note == null ? "" : run.Note));
                return;
            }

            if (_result == null)
            {
                _result = new ScanResult();
                _result.InputUrl = _probeUrl.Text;
                _result.Started = DateTime.Now;
                _result.PayloadsEntries = _payloadLibrary.Stats.Entries;
                _result.PayloadsCategories = _payloadLibrary.Stats.Categories;
                _result.PayloadsVersion = "master";
                _result.ProbeRequests = run.Requests;
                _result.ProbeUrls = run.Urls;
                _result.ProbeNote = run.Note;
                _result.Findings = run.Findings;
            }
            else
            {
                _result.Findings = KnowledgeBase.AddSecondary(_result.Findings, run.Findings);
                _result.ProbeRequests += run.Requests;
                _result.ProbeUrls = Math.Max(_result.ProbeUrls, run.Urls);
                _result.ProbeNote = run.Note;
            }
            _result.Finished = DateTime.Now;
            AppendLog("Payloads: находок " + run.Findings.Count +
                ", всего " + _result.Findings.Count);
            OnScanDone(_result);
        }

        private void ShowProbeDetails()
        {
            if (_probeResults.SelectedItems.Count == 0)
            {
                return;
            }
            Finding finding = _probeResults.SelectedItems[0].Tag as Finding;
            if (finding == null)
            {
                return;
            }
            _payloadPreview.Text =
                "[" + finding.RiskShort + "] " + finding.Title + "\r\n" +
                "URL: " + finding.Url + "\r\n" +
                "Параметр: " + finding.Param + "\r\n" +
                "Источник: " + finding.Source + "\r\n\r\n" +
                finding.Description + "\r\n\r\n" +
                "Доказательство: " + finding.Evidence + "\r\n\r\n" +
                "Исправление: " + finding.Fix;
        }
    }
}
