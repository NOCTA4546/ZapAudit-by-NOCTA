using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace ZapAudit
{
    public partial class MainForm
    {
        private TextBox _batchPath;
        private DarkCheckBox _batchAuthorized;
        private DarkCheckBox _batchActive;
        private Button _btnBatchFile;
        private Button _btnBatchPaste;
        private Button _btnBatchStart;
        private Button _btnBatchStop;
        private Button _btnBatchHtml;
        private Button _btnBatchJson;
        private Button _btnBatchFindings;
        private Button _btnBatchTarget;
        private Button _btnBatchOpen;
        private DarkProgressBar _batchProgress;
        private DataGridView _batchGrid;
        private ComboBox _batchFilter;
        private Label _batchDetails;
        private Label _batchStatTotal;
        private Label _batchStatHigh;
        private Label _batchStatMed;
        private Label _batchStatLow;
        private Label _batchStatInfo;
        private Label _batchStatError;

        private List<BatchItem> _batchItems = new List<BatchItem>();
        private BatchResult _batchResult;
        private string _batchSource = "";
        private string _batchFormat = "";
        private readonly Font _batchRiskFont = new Font("Segoe UI Semibold", 9F);

        private void BuildBatchPage()
        {
            Panel body;
            CreatePage("batch", "Список сайтов",
                "Загрузите Excel, TXT, CSV или Word — проверим адреса по очереди и сгруппируем по риску.",
                out body);

            TableLayoutPanel root = new TableLayoutPanel();
            root.Dock = DockStyle.Fill;
            root.ColumnCount = 1;
            root.RowCount = 4;
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 180));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 96));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 108));
            body.Controls.Add(root);

            BuildBatchSetup(root);
            BuildBatchStats(root);
            BuildBatchGrid(root);
            BuildBatchDetails(root);
        }

        private void BuildBatchSetup(TableLayoutPanel root)
        {
            Panel setup = Ui.Card();
            setup.Dock = DockStyle.Fill;
            setup.Margin = new Padding(0, 0, 0, 12);
            root.Controls.Add(setup, 0, 0);

            Label fileLabel = Ui.Label("Файл со списком сайтов", 9F, FontStyle.Bold, Theme.Text);
            fileLabel.Location = new Point(18, 10);
            setup.Controls.Add(fileLabel);

            _batchPath = Ui.TextBox("", false, 0);
            _batchPath.Location = new Point(18, 32);
            _batchPath.Height = 30;
            _batchPath.ReadOnly = true;
            _batchPath.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            setup.Controls.Add(_batchPath);

            _btnBatchFile = Ui.Button("Выбрать файл…", false, 132, 30);
            _btnBatchFile.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnBatchFile.Click += delegate { BrowseBatchFile(); };
            setup.Controls.Add(_btnBatchFile);

            _btnBatchPaste = Ui.Button("Вставить список", false, 132, 30);
            _btnBatchPaste.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnBatchPaste.Click += delegate { PasteBatchList(); };
            setup.Controls.Add(_btnBatchPaste);

            _batchAuthorized = new DarkCheckBox();
            _batchAuthorized.Text = "Подтверждаю: это мои сервисы или есть разрешение";
            _batchAuthorized.Font = new Font("Segoe UI", 8.8F);
            _batchAuthorized.ForeColor = Theme.Text;
            _batchAuthorized.AutoSize = true;
            _batchAuthorized.Location = new Point(18, 70);
            setup.Controls.Add(_batchAuthorized);

            _batchActive = new DarkCheckBox();
            _batchActive.Text = "Активный анализ (может изменить данные)";
            _batchActive.Font = new Font("Segoe UI", 8.8F);
            _batchActive.ForeColor = Theme.Amber;
            _batchActive.AutoSize = true;
            _batchActive.Location = new Point(18, 96);
            setup.Controls.Add(_batchActive);

            _btnBatchStart = Ui.Button("Запустить", true, 130, 34);
            _btnBatchStart.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnBatchStart.Click += delegate { StartBatch(); };
            setup.Controls.Add(_btnBatchStart);

            _btnBatchStop = Ui.Button("Остановить", false, 118, 34);
            _btnBatchStop.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnBatchStop.Enabled = false;
            _btnBatchStop.Click += delegate { CancelBatch(); };
            setup.Controls.Add(_btnBatchStop);

            Label hint = Ui.Label(
                "Excel (.xlsx/.xls), Word (.docx/.doc), TXT/CSV/TSV. Домен edo.adm.uz станет https://edo.adm.uz/.",
                8.4F, FontStyle.Regular, Theme.Muted);
            hint.Location = new Point(18, 122);
            hint.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            hint.AutoSize = false;
            hint.Height = 18;
            setup.Controls.Add(hint);

            _batchProgress = new DarkProgressBar();
            _batchProgress.Location = new Point(18, 150);
            _batchProgress.Height = 8;
            _batchProgress.Minimum = 0;
            _batchProgress.Maximum = 100;
            _batchProgress.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            setup.Controls.Add(_batchProgress);

            setup.Resize += delegate
            {
                int right = setup.Width - 18;
                _btnBatchPaste.Location = new Point(right - _btnBatchPaste.Width, 32);
                _btnBatchFile.Location = new Point(_btnBatchPaste.Left - 8 - _btnBatchFile.Width, 32);
                _batchPath.Width = Math.Max(180, _btnBatchFile.Left - 18 - 8);

                _btnBatchStop.Location = new Point(right - _btnBatchStop.Width, 72);
                _btnBatchStart.Location = new Point(_btnBatchStop.Left - 8 - _btnBatchStart.Width, 72);

                hint.Width = Math.Max(200, setup.Width - 36);
                _batchProgress.Width = Math.Max(200, setup.Width - 36);
            };
        }

        private void BuildBatchStats(TableLayoutPanel root)
        {
            TableLayoutPanel stats = new TableLayoutPanel();
            stats.Dock = DockStyle.Fill;
            stats.ColumnCount = 6;
            stats.RowCount = 1;
            stats.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            stats.Margin = new Padding(0, 0, 0, 12);
            for (int i = 0; i < 6; i++)
            {
                stats.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f / 6f));
            }
            root.Controls.Add(stats, 0, 1);

            _batchStatTotal = AddStat(stats, 0, "Сайтов", Theme.Text, 6);
            _batchStatHigh = AddStat(stats, 1, "Высокий", Theme.Red, 6);
            _batchStatMed = AddStat(stats, 2, "Средний", Theme.Amber, 6);
            _batchStatLow = AddStat(stats, 3, "Низкий", Theme.Blue, 6);
            _batchStatInfo = AddStat(stats, 4, "Инфо/чисто", Theme.Muted, 6);
            _batchStatError = AddStat(stats, 5, "Ошибки", Theme.Amber, 6);
        }

        private void BuildBatchGrid(TableLayoutPanel root)
        {
            Panel card = Ui.Card();
            card.Dock = DockStyle.Fill;
            card.Margin = new Padding(0, 0, 0, 12);
            card.Padding = new Padding(14, 10, 14, 12);
            root.Controls.Add(card, 0, 2);

            Label title = Ui.Label("Результаты по сайтам · сначала высокий риск", 9.5F,
                FontStyle.Bold, Theme.Text);
            title.Location = new Point(16, 10);
            card.Controls.Add(title);

            _batchFilter = new ComboBox();
            _batchFilter.DropDownStyle = ComboBoxStyle.DropDownList;
            _batchFilter.Font = new Font("Segoe UI", 9F);
            _batchFilter.Width = 178;
            _batchFilter.Height = 24;
            _batchFilter.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _batchFilter.Items.AddRange(new object[]
            {
                "Все сайты", "Высокий риск", "Средний риск", "Низкий риск",
                "Инфо / без находок", "Ошибки"
            });
            _batchFilter.SelectedIndex = 0;
            _batchFilter.SelectedIndexChanged += delegate { FillBatchGrid(); };
            card.Controls.Add(_batchFilter);

            _batchGrid = Ui.Grid();
            _batchGrid.Location = new Point(16, 38);
            _batchGrid.Anchor = AnchorStyles.Top | AnchorStyles.Bottom |
                AnchorStyles.Left | AnchorStyles.Right;
            _batchGrid.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.None;
            _batchGrid.RowTemplate.Height = 26;
            _batchGrid.MultiSelect = false;

            _batchGrid.Columns.Add("risk", "Риск");
            _batchGrid.Columns.Add("url", "Сайт");
            _batchGrid.Columns.Add("findings", "Находок");
            _batchGrid.Columns.Add("counts", "H / M / L / I");
            _batchGrid.Columns.Add("time", "Время");
            _batchGrid.Columns.Add("status", "Статус");

            _batchGrid.Columns["risk"].Width = 76;
            _batchGrid.Columns["findings"].Width = 66;
            _batchGrid.Columns["counts"].Width = 96;
            _batchGrid.Columns["time"].Width = 70;
            _batchGrid.Columns["status"].Width = 146;
            _batchGrid.Columns["url"].AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill;
            foreach (DataGridViewColumn column in _batchGrid.Columns)
            {
                column.SortMode = DataGridViewColumnSortMode.NotSortable;
            }

            _batchGrid.SelectionChanged += delegate { ShowBatchItem(); };
            _batchGrid.CellDoubleClick += delegate { ShowBatchFindings(); };
            card.Controls.Add(_batchGrid);

            card.Resize += delegate
            {
                _batchGrid.Width = Math.Max(300, card.Width - 32);
                _batchGrid.Height = Math.Max(80, card.Height - 48);
                _batchFilter.Location = new Point(card.Width - 14 - _batchFilter.Width, 6);
            };
        }

        private void BuildBatchDetails(TableLayoutPanel root)
        {
            Panel card = Ui.Card();
            card.Dock = DockStyle.Fill;
            card.Padding = new Padding(18, 10, 18, 10);
            root.Controls.Add(card, 0, 3);

            _batchDetails = Ui.WrapLabel(
                "Загрузите файл или вставьте список — адреса появятся в таблице. " +
                "Проверка запускается только после подтверждения.",
                9F, FontStyle.Regular, Theme.Muted);
            _batchDetails.Location = new Point(18, 10);
            _batchDetails.Height = 76;
            _batchDetails.Anchor = AnchorStyles.Top | AnchorStyles.Left |
                AnchorStyles.Right | AnchorStyles.Bottom;
            card.Controls.Add(_batchDetails);

            _btnBatchFindings = Ui.Button("Находки", false, 116, 30);
            _btnBatchFindings.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnBatchFindings.Enabled = false;
            _btnBatchFindings.Click += delegate { ShowBatchFindings(); };
            card.Controls.Add(_btnBatchFindings);

            _btnBatchTarget = Ui.Button("Цель", false, 78, 30);
            _btnBatchTarget.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnBatchTarget.Enabled = false;
            _btnBatchTarget.Click += delegate { ShowBatchTarget(); };
            card.Controls.Add(_btnBatchTarget);

            _btnBatchHtml = Ui.Button("HTML", false, 78, 30);
            _btnBatchHtml.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnBatchHtml.Enabled = false;
            _btnBatchHtml.Click += delegate { SaveBatchReport(true); };
            card.Controls.Add(_btnBatchHtml);

            _btnBatchJson = Ui.Button("JSON", false, 78, 30);
            _btnBatchJson.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnBatchJson.Enabled = false;
            _btnBatchJson.Click += delegate { SaveBatchReport(false); };
            card.Controls.Add(_btnBatchJson);

            _btnBatchOpen = Ui.Button("Сайт", false, 78, 30);
            _btnBatchOpen.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnBatchOpen.Enabled = false;
            _btnBatchOpen.Click += delegate
            {
                BatchItem item = SelectedBatchItem();
                if (item != null)
                {
                    OpenExternal(item.Url);
                }
            };
            card.Controls.Add(_btnBatchOpen);

            card.Resize += delegate
            {
                int right = card.Width - 18;
                _btnBatchJson.Location = new Point(right - _btnBatchJson.Width, 10);
                _btnBatchHtml.Location = new Point(_btnBatchJson.Left - 8 - _btnBatchHtml.Width, 10);
                _btnBatchTarget.Location = new Point(_btnBatchHtml.Left - 8 - _btnBatchTarget.Width, 10);
                _btnBatchFindings.Location = new Point(_btnBatchTarget.Left - 8 - _btnBatchFindings.Width, 10);
                _btnBatchOpen.Location = new Point(_btnBatchFindings.Left - 8 - _btnBatchOpen.Width, 10);

                _batchDetails.Width = Math.Max(160, _btnBatchOpen.Left - 18 - 8);
                _batchDetails.Height = Math.Max(40, card.Height - 20);
            };
        }

        private void SetBatchBusy(bool busy)
        {
            if (_btnBatchStart != null) _btnBatchStart.Enabled = !busy;
            if (_btnBatchStop != null) _btnBatchStop.Enabled = busy;
            if (_btnBatchFile != null) _btnBatchFile.Enabled = !busy;
            if (_btnBatchPaste != null) _btnBatchPaste.Enabled = !busy;
            if (_batchAuthorized != null) _batchAuthorized.Enabled = !busy;
            if (_batchActive != null) _batchActive.Enabled = !busy;
            if (_batchFilter != null) _batchFilter.Enabled = !busy;
            if (_batchGrid != null) _batchGrid.Enabled = true;
        }

        private void BrowseBatchFile()
        {
            OpenFileDialog dialog = new OpenFileDialog();
            dialog.Title = "Список сайтов";
            dialog.Filter =
                "Списки сайтов (*.xlsx;*.xls;*.docx;*.doc;*.txt;*.csv)|*.xlsx;*.xls;*.docx;*.doc;*.txt;*.csv|" +
                "Excel (*.xlsx;*.xls)|*.xlsx;*.xls|" +
                "Word (*.docx;*.doc)|*.docx;*.doc|" +
                "Текст (*.txt;*.csv;*.tsv)|*.txt;*.csv;*.tsv|" +
                "Все файлы (*.*)|*.*";
            if (!string.IsNullOrEmpty(_config.LastBatchFile) && File.Exists(_config.LastBatchFile))
            {
                dialog.InitialDirectory = Path.GetDirectoryName(_config.LastBatchFile);
            }

            if (dialog.ShowDialog(this) != DialogResult.OK)
            {
                return;
            }

            LoadBatchFile(dialog.FileName);
        }

        private void PasteBatchList()
        {
            using (BatchTextDialog dialog = new BatchTextDialog())
            {
                if (dialog.ShowDialog(this) != DialogResult.OK)
                {
                    return;
                }
                ApplyBatchParsed(BatchParser.ParseText(dialog.Value), "Вставленный список", true);
            }
        }

        private void LoadBatchFile(string path)
        {
            Cursor previous = Cursor;
            Cursor = Cursors.WaitCursor;
            try
            {
                BatchParseResult parsed = BatchParser.ParseFile(path);
                ApplyBatchParsed(parsed, path, false);
                if (parsed.Entries.Count > 0)
                {
                    _config.LastBatchFile = path;
                    Config.Save(_config);
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "Не удалось прочитать список:\r\n" + ex.Message,
                    "ZapAudit", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                AppendLog("Список: ошибка чтения " + path + " — " + ex.Message);
            }
            finally
            {
                Cursor = previous;
            }
        }

        private void ApplyBatchParsed(BatchParseResult parsed, string source, bool pasted)
        {
            if (parsed == null || parsed.Entries.Count == 0)
            {
                string text = parsed == null || string.IsNullOrEmpty(parsed.Note)
                    ? "В файле не найдено адресов сайтов."
                    : parsed.Note;
                if (parsed != null && parsed.Rejected.Count > 0)
                {
                    text += "\r\n\r\nПримеры пропущенных строк:\r\n" +
                        string.Join("\r\n", parsed.Rejected.ToArray());
                }
                MessageBox.Show(this, text, "ZapAudit", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            _batchSource = source;
            _batchFormat = parsed.Format;
            _batchPath.Text = pasted ? "Вставленный список · " + parsed.Entries.Count + " адрес(ов)" : source;

            _batchResult = null;
            _batchItems = new List<BatchItem>();
            for (int i = 0; i < parsed.Entries.Count; i++)
            {
                BatchEntry entry = parsed.Entries[i];
                BatchItem item = new BatchItem();
                item.Input = entry.Input;
                item.Url = entry.Url;
                item.Source = entry.Source;
                item.Order = i;
                item.Status = "pending";
                _batchItems.Add(item);
            }

            _batchProgress.Value = 0;
            _batchDetails.ForeColor = Theme.Muted;
            _batchDetails.Text = parsed.Note + ". Подтвердите право на проверку и нажмите «Запустить».";
            _btnBatchHtml.Enabled = false;
            _btnBatchJson.Enabled = false;
            _btnBatchFindings.Enabled = false;
            _btnBatchTarget.Enabled = false;
            _btnBatchOpen.Enabled = false;

            FillBatchGrid();
            UpdateBatchStats();
            AppendLog("Список сайтов: " + source + " · " + parsed.Note);
        }

        private ScanOptions BuildScanOptions(string url, bool active, bool pcap,
            bool includeSubdomains, bool internetEnrichment)
        {
            ScanOptions options = new ScanOptions();
            options.Url = url;
            options.Active = active;
            options.IncludeSubdomains = includeSubdomains;
            options.InternetEnrichment = internetEnrichment;
            options.TimeoutMinutes = _config.ActiveTimeoutMinutes;
            options.ZapDirectory = _config.ZapDirectory;
            options.JavaPath = _config.JavaPath;
            options.ZapPort = _config.ZapPort;
            options.NucleiEnabled = _config.NucleiEnabled;
            options.NucleiPath = _config.NucleiPath;
            options.NucleiTimeoutMinutes = _config.NucleiTimeoutMinutes;
            options.FfufEnabled = _config.FfufEnabled;
            options.FfufPath = _config.FfufPath;
            options.FfufWordlist = _config.FfufWordlist;
            options.SqlmapEnabled = _config.SqlmapEnabled;
            options.SqlmapPython = _config.SqlmapPython;
            options.SqlmapScript = _config.SqlmapScript;
            options.SqlmapTimeoutMinutes = _config.SqlmapTimeoutMinutes;
            options.PayloadProbesEnabled = _config.PayloadProbesEnabled;
            options.PayloadsPath = _config.PayloadsPath;
            options.ProbePayloadLimit = _config.ProbePayloadLimit;
            options.ProbeTimeoutSeconds = _config.ProbeTimeoutSeconds;
            options.PcapEnabled = pcap;
            options.TsharkPath = _config.TsharkPath;
            options.CaptureInterface = _config.CaptureInterface;
            options.PassiveXss = _config.PassiveXss;
            return options;
        }

        private void StartBatch()
        {
            if (_busy)
            {
                return;
            }
            if (_batchItems.Count == 0)
            {
                MessageBox.Show(this, "Сначала загрузите файл со списком сайтов или вставьте список.",
                    "ZapAudit", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            if (!_batchAuthorized.Checked)
            {
                MessageBox.Show(this,
                    "Подтвердите, что это ваши сервисы или у вас есть письменное разрешение на проверку.\r\n\r\n" +
                    "Проверка чужих сайтов без разрешения может быть незаконной.",
                    "Нужно подтверждение", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                _batchAuthorized.Focus();
                return;
            }

            bool active = _batchActive.Checked;
            if (active)
            {
                DialogResult answer = MessageBox.Show(this,
                    "Активный анализ отправляет тестовые атаки: SQL-инъекции, XSS, обход каталогов и другие.\r\n\r\n" +
                    "Это может изменить данные, вызвать ошибки и нагрузку. Запускайте только на стенде, " +
                    "копии или сервисе, где есть резервная копия и согласование.\r\n\r\nПродолжить?",
                    "Активный анализ", MessageBoxButtons.YesNo, MessageBoxIcon.Warning,
                    MessageBoxDefaultButton.Button2);
                if (answer != DialogResult.Yes)
                {
                    return;
                }
            }

            List<BatchEntry> entries = new List<BatchEntry>();
            foreach (BatchItem item in _batchItems)
            {
                BatchEntry entry = new BatchEntry();
                entry.Input = item.Input;
                entry.Url = item.Url;
                entry.Source = item.Source;
                entries.Add(entry);
            }

            foreach (BatchItem item in _batchItems)
            {
                item.Result = null;
                item.Error = "";
                item.Status = "pending";
                item.Started = DateTime.MinValue;
                item.Finished = DateTime.MinValue;
            }

            ScanOptions template = BuildScanOptions("", active, false,
                false, _config.InternetEnrichment);
            // Для списка pcap отключён: иначе каждый сайт писал бы отдельный файл.
            template.PcapEnabled = false;
            template.PcapPath = "";

            _busy = true;
            SetBusy(true);
            _batchResult = null;
            _batchProgress.Value = 0;
            _batchDetails.ForeColor = Theme.Text;
            _batchDetails.Text = "Запуск пакетной проверки…";
            _btnBatchHtml.Enabled = false;
            _btnBatchJson.Enabled = false;
            FillBatchGrid();
            UpdateBatchStats();
            AppendLog("--- Пакетная проверка: " + entries.Count + " сайтов " +
                      (active ? "(активный режим)" : "(пассивный режим)") + " ---");

            _cts = new CancellationTokenSource();
            CancellationToken token = _cts.Token;
            Progress<BatchProgress> progress = new Progress<BatchProgress>(OnBatchProgress);
            string source = _batchSource;
            string format = _batchFormat;

            _worker = new Thread(delegate()
            {
                BatchResult batch = null;
                try
                {
                    batch = BatchRunner.Run(entries, template, source, progress, token, AppendLog);
                    batch.Format = format;
                }
                catch (OperationCanceledException)
                {
                    batch = new BatchResult();
                    batch.Source = source;
                    batch.Format = format;
                    batch.Started = DateTime.Now;
                    batch.Finished = DateTime.Now;
                    batch.Error = "Проверка отменена пользователем.";
                }
                catch (Exception ex)
                {
                    batch = new BatchResult();
                    batch.Source = source;
                    batch.Format = format;
                    batch.Started = DateTime.Now;
                    batch.Finished = DateTime.Now;
                    batch.Error = ex.Message;
                    Trace.Write("Batch failed: " + ex);
                }

                try
                {
                    BeginInvoke(new Action<BatchResult>(OnBatchDone), batch);
                }
                catch
                {
                    // Окно закрыли во время проверки.
                }
            });
            _worker.IsBackground = true;
            _worker.Start();
        }

        private void CancelBatch()
        {
            if (!_busy || _cts == null)
            {
                return;
            }
            _btnBatchStop.Enabled = false;
            _batchDetails.Text = "Остановка: завершаем текущий сайт и прекращаем пакет…";
            AppendLog("Запрошена остановка пакетной проверки.");
            _cts.Cancel();
        }

        private void OnBatchProgress(BatchProgress value)
        {
            if (value == null || IsDisposed || !_busy)
            {
                // Запоздавшие сообщения после завершения не должны перетирать итог.
                return;
            }

            if (value.Index >= 0 && value.Index < _batchItems.Count)
            {
                BatchItem item = _batchItems[value.Index];
                if (value.Done)
                {
                    if (value.Message != null &&
                        value.Message.StartsWith("ошибка", StringComparison.OrdinalIgnoreCase))
                    {
                        item.Status = "error";
                        item.Error = value.Message;
                    }
                    else if (value.Message != null &&
                             value.Message.StartsWith("отменено", StringComparison.OrdinalIgnoreCase))
                    {
                        item.Status = "cancelled";
                    }
                    else
                    {
                        item.Status = "ok";
                    }
                    FillBatchGrid();
                    UpdateBatchStats();
                }
                else
                {
                    item.Status = "running";
                    UpdateBatchRow(item);
                }
            }

            _batchProgress.Value = Math.Max(0, Math.Min(100, value.Percent));
            _batchDetails.ForeColor = Theme.Text;
            _batchDetails.Text = "Сайт " + (value.Index + 1) + " из " + value.Total + ": " + value.Url +
                "\r\n" + value.Stage + " · " + value.Message;
        }

        private void OnBatchDone(BatchResult batch)
        {
            _busy = false;
            SetBusy(false);

            if (batch == null)
            {
                _batchDetails.ForeColor = Theme.Amber;
                _batchDetails.Text = "Пакетная проверка не вернула результат.";
                return;
            }

            _batchResult = batch;
            _batchItems = batch.Items;
            if (string.IsNullOrEmpty(_batchFormat))
            {
                _batchFormat = batch.Format;
            }

            if (!string.IsNullOrEmpty(batch.Error))
            {
                _batchProgress.Value = Math.Max(0, _batchProgress.Value);
            }
            else
            {
                _batchProgress.Value = 100;
            }

            FillBatchGrid();
            UpdateBatchStats();

            int high = batch.CountSites(Risk.High);
            int medium = batch.CountSites(Risk.Medium);
            int low = batch.CountSites(Risk.Low);
            int info = batch.CountSites(Risk.Info);
            int errors = batch.CountErrors();

            _batchDetails.ForeColor = high > 0 ? Theme.Red : (errors > 0 ? Theme.Amber : Theme.Muted);
            _batchDetails.Text =
                "Готово: сайтов " + batch.Items.Count +
                " · высокий " + high + ", средний " + medium + ", низкий " + low + ", инфо " + info +
                (errors > 0 ? ", ошибок " + errors : "") +
                " · находок " + batch.TotalFindings +
                " · время " + Fmt.Duration(batch.Finished - batch.Started) +
                (string.IsNullOrEmpty(batch.Error) ? "" : "\r\n" + batch.Error);

            _btnBatchHtml.Enabled = true;
            _btnBatchJson.Enabled = true;

            AppendLog("Пакет завершён: сайтов " + batch.Items.Count +
                      ", высокий " + high + ", средний " + medium + ", низкий " + low +
                      ", инфо " + info + ", ошибок " + errors +
                      (string.IsNullOrEmpty(batch.Error) ? "" : " · " + batch.Error));
            foreach (BatchItem item in batch.SortedItems())
            {
                if (item.Status == "ok" && item.FindingsCount > 0)
                {
                    AppendLog("  [" + item.RiskShort + "] " + item.Url + " · находок " + item.FindingsCount);
                }
                else if (item.Failed)
                {
                    AppendLog("  [ERR] " + item.Url + " · " + Fmt.Clip(item.Error, 160));
                }
            }

            // Выделяем первый сайт высокого риска — его видно сразу.
            BatchItem first = null;
            foreach (BatchItem item in batch.SortedItems())
            {
                if (item.Status == "ok" && item.MaxRisk == Risk.High)
                {
                    first = item;
                    break;
                }
            }
            SelectBatchItem(first);
            ShowPage("batch");
        }

        private void UpdateBatchStats()
        {
            if (_batchStatTotal == null)
            {
                return;
            }

            int total = _batchItems.Count;
            int high = 0;
            int medium = 0;
            int low = 0;
            int info = 0;
            int errors = 0;

            foreach (BatchItem item in _batchItems)
            {
                if (item.Failed)
                {
                    errors++;
                    continue;
                }
                if (item.Status != "ok")
                {
                    continue;
                }
                switch (item.MaxRisk)
                {
                    case Risk.High: high++; break;
                    case Risk.Medium: medium++; break;
                    case Risk.Low: low++; break;
                    default: info++; break;
                }
            }

            _batchStatTotal.Text = total.ToString();
            _batchStatHigh.Text = high.ToString();
            _batchStatMed.Text = medium.ToString();
            _batchStatLow.Text = low.ToString();
            _batchStatInfo.Text = info.ToString();
            _batchStatError.Text = errors.ToString();
        }

        private void FillBatchGrid()
        {
            if (_batchGrid == null)
            {
                return;
            }

            string selectedUrl = "";
            BatchItem selected = SelectedBatchItem();
            if (selected != null)
            {
                selectedUrl = selected.Url;
            }

            List<BatchItem> items = new List<BatchItem>(_batchItems);
            items.Sort(delegate(BatchItem a, BatchItem b)
            {
                bool aPending = a.Status == "pending" || a.Status == "running";
                bool bPending = b.Status == "pending" || b.Status == "running";
                if (aPending && bPending)
                {
                    return a.Order.CompareTo(b.Order);
                }
                int risk = ((int)b.MaxRisk).CompareTo((int)a.MaxRisk);
                if (risk != 0)
                {
                    return risk;
                }
                int findings = b.FindingsCount.CompareTo(a.FindingsCount);
                if (findings != 0)
                {
                    return findings;
                }
                return a.Order.CompareTo(b.Order);
            });

            int filter = _batchFilter == null ? 0 : _batchFilter.SelectedIndex;

            _batchGrid.SuspendLayout();
            _batchGrid.Rows.Clear();
            foreach (BatchItem item in items)
            {
                if (!MatchesBatchFilter(item, filter))
                {
                    continue;
                }

                int index = _batchGrid.Rows.Add(
                    item.Done ? item.RiskShort : "—",
                    item.Url,
                    item.FindingsCount.ToString(),
                    item.Count(Risk.High) + " / " + item.Count(Risk.Medium) + " / " +
                        item.Count(Risk.Low) + " / " + item.Count(Risk.Info),
                    item.Done ? Fmt.DurationShort(item.Finished - item.Started) : "—",
                    BatchStatusText(item));
                DataGridViewRow row = _batchGrid.Rows[index];
                row.Tag = item;
                if (item.Done)
                {
                    row.Cells[4].ToolTipText = Fmt.Duration(item.Finished - item.Started);
                }
                row.Cells[5].ToolTipText = BatchStatusText(item);
                ApplyBatchRowStyle(row, item);
            }
            _batchGrid.ResumeLayout();

            if (selectedUrl != "")
            {
                SelectBatchItemUrl(selectedUrl);
            }
        }

        private static bool MatchesBatchFilter(BatchItem item, int filter)
        {
            switch (filter)
            {
                case 1: return item.Status == "ok" && item.MaxRisk == Risk.High;
                case 2: return item.Status == "ok" && item.MaxRisk == Risk.Medium;
                case 3: return item.Status == "ok" && item.MaxRisk == Risk.Low;
                case 4: return item.Status == "ok" && item.MaxRisk == Risk.Info;
                case 5: return item.Failed;
                default: return true;
            }
        }

        private void ApplyBatchRowStyle(DataGridViewRow row, BatchItem item)
        {
            Color back = Theme.Card;
            Color color = Theme.Muted;

            if (item.Failed)
            {
                back = Theme.WarnBg;
                color = Theme.Amber;
            }
            else if (item.Status == "ok")
            {
                color = Theme.RiskColor(item.MaxRisk);
                switch (item.MaxRisk)
                {
                    case Risk.High: back = Theme.DangerBg; break;
                    case Risk.Medium: back = Theme.WarnBg; break;
                    case Risk.Low: back = Theme.InfoBg; break;
                    default: back = Theme.Card; break;
                }
            }

            row.DefaultCellStyle.BackColor = back;
            row.DefaultCellStyle.SelectionBackColor = Theme.AccentSoft;
            row.Cells[0].Style.ForeColor = color;
            row.Cells[0].Style.Font = _batchRiskFont;
            row.Cells[0].Style.BackColor = back;
            row.Cells[1].Style.ForeColor = Theme.Text;
            row.Cells[1].Style.BackColor = back;
        }

        private static string BatchStatusText(BatchItem item)
        {
            switch (item.Status)
            {
                case "pending":
                    return "ожидает";
                case "running":
                    return "проверяется…";
                case "cancelled":
                    return "отменено";
                case "error":
                    return "ошибка: " + Fmt.Clip(item.Error, 90);
                default:
                    if (item.Result != null && !string.IsNullOrEmpty(item.Result.Error))
                    {
                        return "готово · " + Fmt.Clip(item.Result.Error, 70);
                    }
                    return item.FindingsCount == 0 ? "готово · находок нет" : "готово";
            }
        }

        private void UpdateBatchRow(BatchItem item)
        {
            if (_batchGrid == null || item == null)
            {
                return;
            }
            foreach (DataGridViewRow row in _batchGrid.Rows)
            {
                if (row.Tag == item)
                {
                    row.Cells["status"].Value = BatchStatusText(item);
                    ApplyBatchRowStyle(row, item);
                    return;
                }
            }
        }

        private BatchItem SelectedBatchItem()
        {
            if (_batchGrid == null || _batchGrid.SelectedRows.Count == 0)
            {
                return null;
            }
            return _batchGrid.SelectedRows[0].Tag as BatchItem;
        }

        private void SelectBatchItem(BatchItem item)
        {
            if (item == null || _batchGrid == null)
            {
                return;
            }
            SelectBatchItemUrl(item.Url);
        }

        private void SelectBatchItemUrl(string url)
        {
            if (_batchGrid == null)
            {
                return;
            }
            foreach (DataGridViewRow row in _batchGrid.Rows)
            {
                BatchItem item = row.Tag as BatchItem;
                if (item != null && string.Equals(item.Url, url, StringComparison.OrdinalIgnoreCase))
                {
                    row.Selected = true;
                    if (row.Index >= 0)
                    {
                        _batchGrid.CurrentCell = row.Cells[0];
                    }
                    return;
                }
            }
        }

        private void ShowBatchItem()
        {
            BatchItem item = SelectedBatchItem();
            if (item == null)
            {
                _batchDetails.ForeColor = Theme.Muted;
                _batchDetails.Text = "Выберите сайт в таблице, чтобы увидеть подробности.";
                _btnBatchFindings.Enabled = false;
                _btnBatchTarget.Enabled = false;
                _btnBatchOpen.Enabled = false;
                return;
            }

            StringBuilder sb = new StringBuilder();
            sb.AppendLine(item.Url);
            if (!string.IsNullOrEmpty(item.Source))
            {
                sb.Append("Источник: ").Append(item.Source).AppendLine();
            }

            if (item.Status == "pending")
            {
                sb.Append("Ещё не проверялся.");
            }
            else if (item.Status == "running")
            {
                sb.Append("Проверяется сейчас…");
            }
            else if (item.Status == "cancelled")
            {
                sb.Append("Проверка отменена.");
            }
            else if (item.Status == "error")
            {
                sb.Append("Ошибка: ").Append(Fmt.Clip(item.Error, 300));
            }
            else
            {
                sb.Append("Риск: ").Append(RiskText(item.MaxRisk))
                  .Append(" · находок ").Append(item.FindingsCount)
                  .Append(" (").Append(item.Count(Risk.High)).Append("/")
                  .Append(item.Count(Risk.Medium)).Append("/")
                  .Append(item.Count(Risk.Low)).Append("/")
                  .Append(item.Count(Risk.Info)).Append(")");
                if (item.Result != null && item.Result.Target != null)
                {
                    sb.Append(" · HTTP ").Append(item.Result.Target.StatusCode);
                }
                sb.AppendLine();
                sb.Append("Время: ").Append(Fmt.Duration(item.Finished - item.Started))
                  .Append(item.Result != null && item.Result.ActiveScan
                      ? " · активный режим" : " · пассивный режим");
                if (item.Result != null && !string.IsNullOrEmpty(item.Result.Error))
                {
                    sb.AppendLine().Append("Замечание: ").Append(Fmt.Clip(item.Result.Error, 220));
                }
            }

            _batchDetails.ForeColor = item.Failed ? Theme.Amber
                : (item.Status == "ok" ? Theme.RiskColor(item.MaxRisk) : Theme.Text);
            _batchDetails.Text = sb.ToString().TrimEnd();
            _btnBatchFindings.Enabled = item.Result != null;
            _btnBatchTarget.Enabled = item.Result != null && item.Result.Target != null;
            _btnBatchOpen.Enabled = !string.IsNullOrEmpty(item.Url);
        }

        private static string RiskText(Risk risk)
        {
            switch (risk)
            {
                case Risk.High: return "высокий";
                case Risk.Medium: return "средний";
                case Risk.Low: return "низкий";
                default: return "информация";
            }
        }

        private void ShowBatchFindings()
        {
            BatchItem item = SelectedBatchItem();
            if (item == null || item.Result == null)
            {
                return;
            }

            _result = item.Result;
            _findings = item.Result.Findings;
            if (item.Result.Target != null)
            {
                LoadTarget(item.Result.Target);
            }
            FillFindings();
            ShowPage("findings");
        }

        private void ShowBatchTarget()
        {
            BatchItem item = SelectedBatchItem();
            if (item == null || item.Result == null || item.Result.Target == null)
            {
                return;
            }

            _result = item.Result;
            _findings = item.Result.Findings;
            LoadTarget(item.Result.Target);
            ShowPage("target");
        }

        private void SaveBatchReport(bool html)
        {
            if (_batchResult == null)
            {
                return;
            }

            SaveFileDialog dialog = new SaveFileDialog();
            dialog.Filter = html ? "HTML отчёт (*.html)|*.html" : "JSON отчёт (*.json)|*.json";
            dialog.FileName = "zap-audit-list-" + DateTime.Now.ToString("yyyyMMdd-HHmm") +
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
                    BatchReport.SaveHtml(_batchResult, dialog.FileName);
                }
                else
                {
                    BatchReport.SaveJson(_batchResult, dialog.FileName);
                }
                AppendLog("Отчёт по списку сохранён: " + dialog.FileName);

                if (MessageBox.Show(this, "Отчёт сохранён:\r\n" + dialog.FileName +
                    "\r\n\r\nОткрыть его?", "ZapAudit", MessageBoxButtons.YesNo,
                    MessageBoxIcon.Information) == DialogResult.Yes)
                {
                    Process.Start(dialog.FileName);
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "Не удалось сохранить отчёт:\r\n" + ex.Message,
                    "ZapAudit", MessageBoxButtons.OK, MessageBoxIcon.Error);
                AppendLog("Ошибка сохранения отчёта по списку: " + ex.Message);
            }
        }

        private void RefreshBatchTheme()
        {
            if (_batchGrid != null && _batchItems != null)
            {
                FillBatchGrid();
            }
        }
    }

    /// <summary>Диалог вставки списка адресов: обычный многострочный текст.</summary>
    internal sealed class BatchTextDialog : Form
    {
        private readonly TextBox _text;

        public string Value
        {
            get { return _text.Text; }
        }

        public BatchTextDialog()
        {
            Text = "Вставить список сайтов";
            ClientSize = new Size(640, 440);
            StartPosition = FormStartPosition.CenterParent;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            ShowInTaskbar = false;
            BackColor = Theme.Bg;
            Font = Theme.Base;
            AutoScaleDimensions = new SizeF(96F, 96F);
            AutoScaleMode = AutoScaleMode.Dpi;

            Label hint = Ui.Label(
                "Адреса по одному в строке, через запятую или точку с запятой. " +
                "Домены вида edo.adm.uz нормализуются автоматически.",
                9F, FontStyle.Regular, Theme.Muted);
            hint.Location = new Point(16, 14);
            hint.AutoSize = false;
            hint.Width = ClientSize.Width - 32;
            hint.Height = 34;
            Controls.Add(hint);

            _text = Ui.TextBox("", true, 320);
            _text.Location = new Point(16, 52);
            _text.Width = ClientSize.Width - 32;
            _text.Height = 320;
            _text.Anchor = AnchorStyles.Top | AnchorStyles.Left |
                AnchorStyles.Right | AnchorStyles.Bottom;
            _text.ScrollBars = ScrollBars.Vertical;
            Controls.Add(_text);

            Button ok = Ui.Button("Добавить", true, 120, 32);
            ok.Location = new Point(ClientSize.Width - 16 - 120, ClientSize.Height - 46);
            ok.Anchor = AnchorStyles.Bottom | AnchorStyles.Right;
            ok.DialogResult = DialogResult.OK;
            Controls.Add(ok);

            Button cancel = Ui.Button("Отмена", false, 110, 32);
            cancel.Location = new Point(ok.Left - 8 - 110, ClientSize.Height - 46);
            cancel.Anchor = AnchorStyles.Bottom | AnchorStyles.Right;
            cancel.DialogResult = DialogResult.Cancel;
            Controls.Add(cancel);

            AcceptButton = ok;
            CancelButton = cancel;

            Ui.Polish(this);
            Ui.DarkScrollbars(_text);
        }
    }
}
