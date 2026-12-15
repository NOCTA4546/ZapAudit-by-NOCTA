using System;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace ZapAudit
{
    public partial class MainForm
    {
        private TextBox _loadUrl;
        private NumericUpDown _loadRate;
        private NumericUpDown _loadDuration;
        private TextBox _loadK6;
        private CheckBox _loadAuthorized;
        private Button _btnLoadStart;
        private Button _btnLoadStop;
        private Button _btnLoadJson;
        private ProgressBar _loadProgress;
        private Label _loadStage;
        private Label _loadMessage;
        private Label _loadStatus;
        private Label _loadRps;
        private Label _loadRequests;
        private Label _loadFailed;
        private Label _loadP95;
        private TextBox _loadResult;
        private Label _loadWhat;
        private LoadTestResult _loadLast;
        private bool _loadBusy;
        private CancellationTokenSource _loadCts;

        private void BuildLoadPage()
        {
            Panel body;
            CreatePage("load", "Нагрузка",
                "Управляемая проверка своего сервиса через k6: один адрес и один источник трафика.", out body);

            TableLayoutPanel root = new TableLayoutPanel();
            root.Dock = DockStyle.Fill;
            root.ColumnCount = 1;
            root.RowCount = 4;
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 244));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 78));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 90));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            body.Controls.Add(root);

            Panel setup = Ui.Card();
            setup.Dock = DockStyle.Fill;
            setup.Margin = new Padding(0, 0, 0, 12);
            root.Controls.Add(setup, 0, 0);

            Label urlLabel = Ui.Label("Адрес для нагрузки", 9F, FontStyle.Bold, Theme.Text);
            urlLabel.Location = new Point(18, 14);
            setup.Controls.Add(urlLabel);

            _loadUrl = Ui.TextBox("", false, 0);
            _loadUrl.Location = new Point(18, 36);
            _loadUrl.Height = 28;
            setup.Controls.Add(_loadUrl);

            _btnLoadStart = Ui.Button("Запустить", true, 130, 34);
            _btnLoadStart.Location = new Point(setup.Width - 158, 36);
            _btnLoadStart.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnLoadStart.Click += delegate { StartLoadTest(); };
            setup.Controls.Add(_btnLoadStart);

            _btnLoadStop = Ui.Button("Остановить", false, 120, 34);
            _btnLoadStop.Location = new Point(setup.Width - 286, 36);
            _btnLoadStop.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnLoadStop.Enabled = false;
            _btnLoadStop.Click += delegate { CancelLoadTest(); };
            setup.Controls.Add(_btnLoadStop);

            Label rateLabel = Ui.Label("Запросов в секунду", 8.8F, FontStyle.Bold, Theme.Muted);
            rateLabel.Location = new Point(18, 78);
            setup.Controls.Add(rateLabel);

            _loadRate = new DarkNumericBox();
            _loadRate.Minimum = 1;
            _loadRate.Maximum = LoadTestRunner.MaxRate;
            _loadRate.Value = Math.Max(1, Math.Min(LoadTestRunner.MaxRate, _config.LoadRate));
            _loadRate.Font = new Font("Segoe UI", 9.5F);
            _loadRate.Location = new Point(18, 100);
            _loadRate.Width = 90;
            setup.Controls.Add(_loadRate);

            Label durationLabel = Ui.Label("Длительность, сек", 8.8F, FontStyle.Bold, Theme.Muted);
            durationLabel.Location = new Point(150, 78);
            setup.Controls.Add(durationLabel);

            _loadDuration = new DarkNumericBox();
            _loadDuration.Minimum = 10;
            _loadDuration.Maximum = LoadTestRunner.MaxDurationSeconds;
            _loadDuration.Value = Math.Max(10, Math.Min(LoadTestRunner.MaxDurationSeconds,
                _config.LoadDurationSeconds));
            _loadDuration.Font = new Font("Segoe UI", 9.5F);
            _loadDuration.Location = new Point(150, 100);
            _loadDuration.Width = 90;
            setup.Controls.Add(_loadDuration);

            Label k6Label = Ui.Label("k6.exe (пусто — автопоиск)", 8.8F, FontStyle.Bold, Theme.Muted);
            k6Label.Location = new Point(300, 78);
            setup.Controls.Add(k6Label);

            _loadK6 = Ui.TextBox("", false, 0);
            _loadK6.Location = new Point(300, 100);
            _loadK6.Height = 28;
            setup.Controls.Add(_loadK6);

            Button browseK6 = Ui.Button("Обзор…", false, 90, 28);
            browseK6.Click += delegate { BrowseK6(); };
            setup.Controls.Add(browseK6);

            _loadAuthorized = new DarkCheckBox();
            _loadAuthorized.Text = "Подтверждаю: это мой сервис или есть письменное разрешение";
            _loadAuthorized.Font = new Font("Segoe UI", 8.8F);
            _loadAuthorized.ForeColor = Theme.Text;
            _loadAuthorized.AutoSize = true;
            _loadAuthorized.Location = new Point(18, 134);
            setup.Controls.Add(_loadAuthorized);

            Label warning = Ui.WrapLabel(
                "Нагрузка идёт с одного IP. Это не DDoS-инструмент: без смены IP, прокси и обхода " +
                "блокировок. Для нескольких регионов используйте Grafana Cloud k6.",
                8.5F, FontStyle.Regular, Theme.Muted);
            warning.Location = new Point(18, 152);
            warning.Height = 34;
            setup.Controls.Add(warning);

            _loadWhat = Ui.WrapLabel("", 8.4F, FontStyle.Regular, Theme.Muted);
            _loadWhat.Location = new Point(18, 188);
            _loadWhat.Size = new Size(760, 42);
            _loadWhat.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            setup.Controls.Add(_loadWhat);

            setup.Resize += delegate
            {
                int width = setup.Width;
                int urlWidth = Math.Max(160, width - 18 - 130 - 8 - 120 - 8 - 18);
                _loadUrl.Width = urlWidth;
                _btnLoadStart.Location = new Point(width - 18 - _btnLoadStart.Width, 36);
                _btnLoadStop.Location = new Point(_btnLoadStart.Left - 8 - _btnLoadStop.Width, 36);

                int k6Width = Math.Max(100, width - 300 - 18 - 90 - 8 - 18);
                _loadK6.Width = k6Width;
                browseK6.Location = new Point(300 + k6Width + 8, 98);
                warning.Width = Math.Max(300, width - 36);
                _loadWhat.Width = Math.Max(300, width - 36);
                int warnHeight = Math.Max(34,
                    warning.GetPreferredSize(new Size(warning.Width, 0)).Height);
                if (warning.Height != warnHeight)
                {
                    warning.Height = warnHeight;
                }
                int whatTop = warning.Bottom + 2;
                if (_loadWhat.Top != whatTop)
                {
                    _loadWhat.Location = new Point(_loadWhat.Left, whatTop);
                }
                int whatHeight = Math.Max(42,
                    _loadWhat.GetPreferredSize(new Size(_loadWhat.Width, 0)).Height);
                if (_loadWhat.Height != whatHeight)
                {
                    _loadWhat.Height = whatHeight;
                }
                float rowNeed = Math.Max(244, _loadWhat.Bottom + 16);
                if (Math.Abs(root.RowStyles[0].Height - rowNeed) > 0.5f)
                {
                    root.RowStyles[0].Height = rowNeed;
                    QueuePerformLayout(root);
                }
            };

            Panel progressCard = Ui.Card();
            progressCard.Dock = DockStyle.Fill;
            progressCard.Margin = new Padding(0, 0, 0, 12);
            root.Controls.Add(progressCard, 0, 1);

            _loadStage = Ui.Label("Готов к запуску", 9F, FontStyle.Bold, Theme.Text);
            _loadStage.Location = new Point(18, 10);
            progressCard.Controls.Add(_loadStage);

            _loadMessage = Ui.Label("Укажите адрес, скорость и длительность.", 8.5F,
                FontStyle.Regular, Theme.Muted);
            _loadMessage.Location = new Point(18, 30);
            _loadMessage.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            progressCard.Controls.Add(_loadMessage);

            _loadProgress = new DarkProgressBar();
            _loadProgress.Location = new Point(18, 56);
            _loadProgress.Height = 12;
            _loadProgress.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            _loadProgress.Minimum = 0;
            _loadProgress.Maximum = 100;
            progressCard.Controls.Add(_loadProgress);

            progressCard.Resize += delegate
            {
                _loadProgress.Width = Math.Max(200, progressCard.Width - 36);
                _loadMessage.Width = Math.Max(200, progressCard.Width - 36);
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

            _loadRps = AddStat(stats, 0, "Запросов/с", Theme.Accent);
            _loadRequests = AddStat(stats, 1, "Всего запросов", Theme.Text);
            _loadFailed = AddStat(stats, 2, "Ошибок", Theme.Red);
            _loadP95 = AddStat(stats, 3, "p95, мс", Theme.Amber);

            Panel resultCard = Ui.Card();
            resultCard.Dock = DockStyle.Fill;
            root.Controls.Add(resultCard, 0, 3);

            Label resultTitle = Ui.Label("Результат", 10F, FontStyle.Bold, Theme.Text);
            resultTitle.Location = new Point(18, 12);
            resultCard.Controls.Add(resultTitle);

            _btnLoadJson = Ui.Button("Сохранить JSON", false, 150, 30);
            _btnLoadJson.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnLoadJson.Enabled = false;
            _btnLoadJson.Click += delegate { SaveLoadJson(); };
            resultCard.Controls.Add(_btnLoadJson);

            _loadStatus = Ui.WrapLabel("", 8.8F, FontStyle.Regular, Theme.Muted);
            _loadStatus.Location = new Point(18, 36);
            _loadStatus.Height = 22;
            _loadStatus.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            resultCard.Controls.Add(_loadStatus);

            _loadResult = Ui.TextBox("Здесь появятся метрики после запуска.", true, 120);
            _loadResult.Location = new Point(18, 56);
            _loadResult.Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
            _loadResult.ReadOnly = true;
            _loadResult.BackColor = Theme.Card;
            _loadResult.BorderStyle = BorderStyle.None;
            _loadResult.ScrollBars = ScrollBars.Vertical;
            _loadResult.Font = new Font("Consolas", 9F);
            resultCard.Controls.Add(_loadResult);

            resultCard.Resize += delegate
            {
                _btnLoadJson.Location = new Point(resultCard.Width - 18 - _btnLoadJson.Width, 10);
                _loadStatus.Width = Math.Max(200, resultCard.Width - 36);
                _loadResult.Width = Math.Max(200, resultCard.Width - 36);
                _loadResult.Height = Math.Max(22, resultCard.Height - 72);
            };

            _loadUrl.Text = _config.LastUrl;
            string k6 = K6Locator.FindExecutable(_config.K6Path);
            _loadK6.Text = k6 == "" ? _config.K6Path : k6;
            UpdateLoadWhat(_loadUrl.Text, (int)_loadRate.Value, (int)_loadDuration.Value);
        }

        /// <summary>Коротко и явно объясняет, какой именно трафик создаёт k6.</summary>
        private void UpdateLoadWhat(string url, int rate, int duration)
        {
            if (_loadWhat == null)
            {
                return;
            }
            string target = string.IsNullOrEmpty(url) ? "адрес из поля выше" : url;
            _loadWhat.Text = "Что отправляется: HTTP GET " + target +
                " · " + rate + " запросов/с в течение " + duration + " с (около " +
                Fmt.Number((long)rate * duration) + " запросов) · до 5 редиректов · таймаут 10 с · " +
                "User-Agent k6. Источник один — этот компьютер, без прокси, смены IP и обхода блокировок. " +
                "Данные на сервере не изменяются.";
        }

        private void BrowseK6()
        {
            OpenFileDialog dialog = new OpenFileDialog();
            dialog.Title = "Выберите k6.exe";
            dialog.Filter = "k6.exe|k6.exe|Программы (*.exe)|*.exe";
            if (dialog.ShowDialog(this) == DialogResult.OK)
            {
                _loadK6.Text = dialog.FileName;
            }
        }

        private void StartLoadTest()
        {
            if (_busy || _loadBusy)
            {
                return;
            }

            string normalized;
            string error;
            if (!UrlTools.TryNormalize(_loadUrl.Text, out normalized, out error))
            {
                MessageBox.Show(this, error, "ZapAudit", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                _loadUrl.Focus();
                return;
            }

            if (!_loadAuthorized.Checked)
            {
                MessageBox.Show(this,
                    "Подтвердите, что это ваш сервис или у вас есть письменное разрешение.\r\n\r\n" +
                    "Нагрузка на чужой сервис без разрешения может быть незаконной.",
                    "Нужно подтверждение", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                _loadAuthorized.Focus();
                return;
            }

            string exe = K6Locator.FindExecutable(_loadK6.Text.Trim());
            if (exe == "")
            {
                MessageBox.Show(this,
                    "k6.exe не найден. Положите его в tools\\k6.exe рядом с ZapAudit.exe " +
                    "или выберите файл вручную.",
                    "ZapAudit", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            int rate = (int)_loadRate.Value;
            int duration = (int)_loadDuration.Value;
            long total = (long)rate * duration;
            UpdateLoadWhat(normalized, rate, duration);

            DialogResult answer = MessageBox.Show(this,
                "Будет отправлено примерно " + Fmt.Number(total) + " запросов:\r\n" +
                rate + " запросов/с в течение " + duration + " секунд.\r\n\r\n" +
                "Источник — один компьютер, без смены IP и прокси. Убедитесь, что у сервера есть " +
                "резервная копия и вы можете его перезапустить.\r\n\r\nЗапустить?",
                "Нагрузочная проверка", MessageBoxButtons.YesNo, MessageBoxIcon.Warning,
                MessageBoxDefaultButton.Button2);
            if (answer != DialogResult.Yes)
            {
                return;
            }

            _config.K6Path = exe;
            _config.LoadRate = rate;
            _config.LoadDurationSeconds = duration;
            _config.LastUrl = normalized;
            Config.Save(_config);

            _loadLast = null;
            _btnLoadJson.Enabled = false;
            _loadRps.Text = "-";
            _loadRequests.Text = "-";
            _loadFailed.Text = "-";
            _loadP95.Text = "-";
            _loadResult.Text = "";
            _loadStatus.Text = "Нагрузка выполняется. Не закрывайте приложение.";
            _loadStatus.ForeColor = Theme.Muted;
            _loadProgress.Value = 0;

            _loadBusy = true;
            SetBusy(true);
            _loadStage.Text = "Запуск";
            _loadMessage.Text = "Проверка k6 и подготовка сценария…";
            AppendLog("--- Нагрузка: " + normalized + " · " + rate + "/с · " + duration + " с · один источник ---");

            _loadCts = new CancellationTokenSource();
            CancellationToken token = _loadCts.Token;

            Progress<LoadTestProgress> progress = new Progress<LoadTestProgress>(OnLoadProgress);
            Thread worker = new Thread(delegate()
            {
                LoadTestResult result = null;
                try
                {
                    LoadTestOptions options = new LoadTestOptions();
                    options.Url = normalized;
                    options.Rate = rate;
                    options.DurationSeconds = duration;
                    options.MaxVus = LoadTestRunner.MaxVus;
                    options.K6Path = exe;
                    result = LoadTestRunner.Run(options, progress, token, AppendLog);
                }
                catch (OperationCanceledException)
                {
                    result = new LoadTestResult();
                    result.Url = normalized;
                    result.Started = DateTime.Now;
                    result.Finished = DateTime.Now;
                    result.Error = "Нагрузка остановлена пользователем.";
                }
                catch (Exception ex)
                {
                    result = new LoadTestResult();
                    result.Url = normalized;
                    result.Started = DateTime.Now;
                    result.Finished = DateTime.Now;
                    result.Error = ex.Message;
                    Trace.Write("Load test failed: " + ex);
                }

                try
                {
                    BeginInvoke(new Action<LoadTestResult>(OnLoadDone), result);
                }
                catch { }
            });
            worker.IsBackground = true;
            worker.Start();
        }

        private void CancelLoadTest()
        {
            if (!_loadBusy || _loadCts == null)
            {
                return;
            }
            _btnLoadStop.Enabled = false;
            _loadStage.Text = "Остановка";
            _loadMessage.Text = "Останавливаем k6…";
            AppendLog("Нагрузка: запрошена остановка.");
            _loadCts.Cancel();
        }

        private void OnLoadProgress(LoadTestProgress value)
        {
            if (value == null || IsDisposed)
            {
                return;
            }
            _loadStage.Text = value.Stage + " · " + value.Percent + "%";
            _loadMessage.Text = value.Message;
            _loadProgress.Value = Math.Max(0, Math.Min(100, value.Percent));

            // Живые метрики из потока k6: видно, что запросы действительно идут.
            if (value.HasMetrics)
            {
                _loadRps.Text = value.Rps.ToString("0.0", CultureInfo.CurrentCulture);
                _loadRequests.Text = Fmt.Number(value.Requests);
                _loadFailed.Text = (value.FailedRate * 100).ToString("0.0",
                    CultureInfo.CurrentCulture) + "%";
                _loadP95.Text = value.P95Ms.ToString("0", CultureInfo.CurrentCulture);
                _loadStatus.Text = "Виртуальных пользователей: " + value.Vus +
                    " · отправлено " + Fmt.Bytes(value.DataSent) +
                    " · получено " + Fmt.Bytes(value.DataReceived);
                _loadStatus.ForeColor = Theme.Muted;
            }
        }

        private void OnLoadDone(LoadTestResult result)
        {
            _loadBusy = false;
            SetBusy(false);
            _btnLoadStop.Enabled = false;
            _loadLast = result;

            if (result == null)
            {
                _loadStage.Text = "Ошибка";
                _loadMessage.Text = "Нагрузка не вернула результат.";
                return;
            }

            _loadRps.Text = result.RequestsPerSecond.ToString("0.0", CultureInfo.CurrentCulture);
            _loadRequests.Text = Fmt.Number(result.Requests);
            _loadFailed.Text = (result.FailedRate * 100).ToString("0.0", CultureInfo.CurrentCulture) + "%";
            _loadP95.Text = result.P95Ms.ToString("0", CultureInfo.CurrentCulture);
            _loadProgress.Value = 100;

            if (!string.IsNullOrEmpty(result.Error))
            {
                _loadStage.Text = "Нагрузка не завершена";
                _loadMessage.Text = result.Error;
                _loadStatus.Text = Fmt.Clip(result.Error, 140);
                _loadStatus.ForeColor = Theme.Red;
            }
            else
            {
                _loadStage.Text = "Нагрузка завершена";
                _loadMessage.Text = "Запросов: " + Fmt.Number(result.Requests) +
                    " · ошибок: " + (result.FailedRate * 100).ToString("0.0", CultureInfo.CurrentCulture) +
                    "% · p95: " + result.P95Ms.ToString("0", CultureInfo.CurrentCulture) + " мс";
                _loadStatus.Text = result.FailedRate >= 0.05
                    ? "Есть ошибки — подробности и рекомендации ниже."
                    : "Проверка завершена, метрики ниже.";
                _loadStatus.ForeColor = result.FailedRate >= 0.05 ? Theme.Amber : Theme.Green;
                _btnLoadJson.Enabled = true;
            }

            StringBuilder sb = new StringBuilder();
            sb.AppendLine("Цель: " + result.Url);
            sb.AppendLine("k6: " + (string.IsNullOrEmpty(result.K6Version) ? "не определён" : "v" + result.K6Version) +
                          " · источник: один компьютер");
            sb.AppendLine("Профиль: " + result.Rate + " запросов/с · " + result.DurationSeconds + " с");
            sb.AppendLine("Запросов: " + Fmt.Number(result.Requests) +
                          " · фактический RPS: " + result.RequestsPerSecond.ToString("0.0", CultureInfo.CurrentCulture));
            sb.AppendLine("Ошибок: " + (result.FailedRate * 100).ToString("0.0", CultureInfo.CurrentCulture) + "%");
            sb.AppendLine("Время ответа: avg " + result.AvgMs.ToString("0", CultureInfo.CurrentCulture) +
                          " мс · p95 " + result.P95Ms.ToString("0", CultureInfo.CurrentCulture) +
                          " мс · p99 " + result.P99Ms.ToString("0", CultureInfo.CurrentCulture) +
                          " мс · max " + result.MaxMs.ToString("0", CultureInfo.CurrentCulture) + " мс");
            sb.AppendLine("Виртуальных пользователей: " + result.VusMax);
            sb.AppendLine("Трафик: отправлено " + Fmt.Bytes(result.DataSent) +
                          " · получено " + Fmt.Bytes(result.DataReceived) +
                          " · всего " + Fmt.Bytes(result.DataSent + result.DataReceived));
            sb.AppendLine("Длительность: " + Fmt.Duration(result.Finished - result.Started));
            if (!string.IsNullOrEmpty(result.Note))
            {
                sb.AppendLine();
                sb.AppendLine(result.Note);
            }
            if (!string.IsNullOrEmpty(result.Error))
            {
                sb.AppendLine();
                sb.AppendLine("Ошибка: " + result.Error);
            }
            _loadResult.Text = sb.ToString();

            AppendLog("Нагрузка: " + Fmt.Number(result.Requests) + " запросов, RPS " +
                result.RequestsPerSecond.ToString("0.0", CultureInfo.CurrentCulture) + ", ошибок " +
                (result.FailedRate * 100).ToString("0.0", CultureInfo.CurrentCulture) + "%, p95 " +
                result.P95Ms.ToString("0", CultureInfo.CurrentCulture) + " мс");
        }

        private void SaveLoadJson()
        {
            if (_loadLast == null)
            {
                return;
            }

            SaveFileDialog dialog = new SaveFileDialog();
            dialog.Title = "Сохранить результат нагрузки";
            dialog.Filter = "JSON (*.json)|*.json";
            dialog.FileName = "zapaudit-load-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".json";
            if (dialog.ShowDialog(this) != DialogResult.OK)
            {
                return;
            }

            try
            {
                File.WriteAllText(dialog.FileName,
                    Json.Write(LoadTestRunner.ToReport(_loadLast)), new UTF8Encoding(true));
                AppendLog("Результат нагрузки сохранён: " + dialog.FileName);
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "Не удалось сохранить JSON: " + ex.Message,
                    "ZapAudit", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }
    }
}
