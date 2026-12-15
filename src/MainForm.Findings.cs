using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Windows.Forms;

namespace ZapAudit
{
    public partial class MainForm
    {
        private ListView _listFindings;
        private RichTextBox _details;
        private Label _lblFindingTitle;
        private Label _lblFindingMeta;
        private Button _btnOpenUrl;
        private Button _btnOpenRef;
        private Finding _currentFinding;

        private void BuildFindingsPage()
        {
            Panel body;
            CreatePage("findings", "Находки",
                "Что именно нашлось, где, чем это опасно и как исправить.", out body);

            TableLayoutPanel root = new TableLayoutPanel();
            root.Dock = DockStyle.Fill;
            root.ColumnCount = 1;
            root.RowCount = 2;
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 246));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            body.Controls.Add(root);

            Panel listCard = Ui.Card();
            listCard.Dock = DockStyle.Fill;
            listCard.Margin = new Padding(0, 0, 0, 12);
            listCard.Padding = new Padding(14, 10, 14, 12);
            root.Controls.Add(listCard, 0, 0);

            Label listTitle = Ui.Label("Список находок", 9.5F, FontStyle.Bold, Theme.Text);
            listTitle.Location = new Point(16, 10);
            listCard.Controls.Add(listTitle);

            Label listHint = Ui.Label("Двойной клик по строке открывает адрес находки", 8.5F, FontStyle.Regular, Theme.Muted);
            listHint.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            listHint.Location = new Point(listCard.Width - 300, 12);
            listCard.Controls.Add(listHint);

            _listFindings = new DarkListView();
            _listFindings.View = View.Details;
            _listFindings.FullRowSelect = true;
            _listFindings.HideSelection = false;
            _listFindings.MultiSelect = false;
            _listFindings.Font = new Font("Segoe UI", 9F);
            _listFindings.BorderStyle = BorderStyle.FixedSingle;
            _listFindings.Location = new Point(16, 36);
            _listFindings.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Bottom;
            _listFindings.Columns.Add("Риск", 88);
            _listFindings.Columns.Add("Находка", 330);
            _listFindings.Columns.Add("Параметр", 120);
            _listFindings.Columns.Add("Адресов", 72);
            _listFindings.Columns.Add("Источник", 96);
            _listFindings.SelectedIndexChanged += delegate { ShowSelectedFinding(); };
            _listFindings.DoubleClick += delegate { OpenFindingUrl(); };
            listCard.Controls.Add(_listFindings);

            listCard.Resize += delegate
            {
                _listFindings.Width = Math.Max(300, listCard.Width - 32);
                _listFindings.Height = Math.Max(120, listCard.Height - 48);
                listHint.Left = Math.Max(16, listCard.Width - listHint.Width - 18);
                int fixedWidth = 88 + 120 + 72 + 96;
                _listFindings.Columns[1].Width = Math.Max(180,
                    _listFindings.ClientSize.Width - fixedWidth - 2);
            };

            Panel detailCard = Ui.Card();
            detailCard.Dock = DockStyle.Fill;
            detailCard.Padding = new Padding(18, 12, 18, 14);
            root.Controls.Add(detailCard, 0, 1);

            _lblFindingTitle = Ui.WrapLabel("Находка не выбрана", 11.5F, FontStyle.Bold, Theme.Text);
            _lblFindingTitle.Location = new Point(18, 12);
            _lblFindingTitle.Height = 42;
            detailCard.Controls.Add(_lblFindingTitle);

            _lblFindingMeta = Ui.WrapLabel("", 8.5F, FontStyle.Regular, Theme.Muted);
            _lblFindingMeta.Location = new Point(18, 58);
            _lblFindingMeta.Height = 20;
            detailCard.Controls.Add(_lblFindingMeta);

            _btnOpenRef = Ui.Button("Рекомендация", false, 132, 30);
            _btnOpenRef.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnOpenRef.Enabled = false;
            _btnOpenRef.Click += delegate { OpenFindingReference(); };
            detailCard.Controls.Add(_btnOpenRef);

            _btnOpenUrl = Ui.Button("Открыть URL", false, 126, 30);
            _btnOpenUrl.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnOpenUrl.Enabled = false;
            _btnOpenUrl.Click += delegate { OpenFindingUrl(); };
            detailCard.Controls.Add(_btnOpenUrl);

            _details = new RichTextBox();
            _details.ReadOnly = true;
            _details.BorderStyle = BorderStyle.None;
            _details.BackColor = Theme.Card;
            _details.Font = new Font("Segoe UI", 9.5F);
            _details.Location = new Point(18, 82);
            _details.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Bottom;
            _details.ScrollBars = RichTextBoxScrollBars.Vertical;
            _details.DetectUrls = false;
            _details.Text = "Выберите проверку на странице «Проверка», чтобы увидеть находки.";
            _details.ForeColor = Theme.Muted;
            detailCard.Controls.Add(_details);

            detailCard.Resize += delegate
            {
                _details.Width = Math.Max(300, detailCard.Width - 36);
                _details.Height = Math.Max(120, detailCard.Height - 94);
                _lblFindingTitle.Width = Math.Max(220, detailCard.Width - 320);
                _lblFindingMeta.Width = Math.Max(220, detailCard.Width - 320);
                _btnOpenRef.Location = new Point(detailCard.Width - 18 - _btnOpenRef.Width, 14);
                _btnOpenUrl.Location = new Point(_btnOpenRef.Left - 8 - _btnOpenUrl.Width, 14);
            };
        }

        private void FillFindings()
        {
            _listFindings.BeginUpdate();
            _listFindings.Items.Clear();

            foreach (Finding finding in _findings)
            {
                ListViewItem item = new ListViewItem(finding.RiskText);
                item.SubItems.Add(finding.Title);
                item.SubItems.Add(string.IsNullOrEmpty(finding.Param) ? "—" : finding.Param);
                item.SubItems.Add(Math.Max(1, finding.Urls.Count).ToString());
                item.SubItems.Add(string.IsNullOrEmpty(finding.Source) ? "—" : finding.Source);
                item.Tag = finding;
                item.UseItemStyleForSubItems = false;
                item.SubItems[0].ForeColor = Theme.RiskColor(finding.Risk);
                item.SubItems[0].Font = new Font("Segoe UI Semibold", 9F);
                _listFindings.Items.Add(item);
            }

            _listFindings.EndUpdate();

            if (_listFindings.Items.Count > 0)
            {
                _listFindings.Items[0].Selected = true;
                _listFindings.Select();
            }
            else
            {
                _currentFinding = null;
                _lblFindingTitle.Text = "Находок нет";
                _lblFindingMeta.Text = "";
                _details.Text = _result == null
                    ? "Проверка ещё не запускалась. Откройте раздел «Проверка»."
                    : "ZAP, Nuclei и предварительная проверка не нашли проблем. Это не гарантия: проверялись только " +
                      "страницы без авторизации, а активный анализ мог быть отключён.";
                _details.ForeColor = Theme.Muted;
                _btnOpenUrl.Enabled = false;
                _btnOpenRef.Enabled = false;
            }
        }

        private void ShowSelectedFinding()
        {
            if (_listFindings.SelectedItems.Count == 0)
            {
                return;
            }

            Finding finding = _listFindings.SelectedItems[0].Tag as Finding;
            if (finding == null)
            {
                return;
            }

            _currentFinding = finding;
            _lblFindingTitle.Text = finding.Title;
            _lblFindingMeta.Text =
                finding.RiskText + " · " + (string.IsNullOrEmpty(finding.Source) ? "ZAP" : finding.Source) +
                (string.IsNullOrEmpty(finding.Confidence) ? "" : " · уверенность: " + finding.Confidence) +
                (string.IsNullOrEmpty(finding.CweId) || finding.CweId == "0" ? "" : " · CWE-" + finding.CweId) +
                (finding.Urls.Count > 1 ? " · адресов: " + finding.Urls.Count : "");
            _lblFindingMeta.ForeColor = Theme.RiskColor(finding.Risk);
            _btnOpenUrl.Enabled = !string.IsNullOrEmpty(finding.Url);
            _btnOpenRef.Enabled = finding.Links.Count > 0;

            _details.Clear();
            _details.ForeColor = Theme.Text;

            AppendBlock("Где", BuildLocation(finding), Theme.Text);
            AppendBlock("Что это", finding.Description, Theme.Text);
            AppendBlock("Как проверить", finding.Verify, Theme.Text);
            AppendBlock("Чем опасно", finding.Impact, Theme.Text);
            AppendBlock("Как исправить", string.IsNullOrEmpty(finding.Fix) ? finding.Solution : finding.Fix, Theme.Text);

            if (finding.Links.Count > 0)
            {
                _details.SelectionFont = new Font("Segoe UI Semibold", 10F);
                _details.SelectionColor = Theme.Accent;
                _details.AppendText("Ссылки");
                _details.AppendText(Environment.NewLine);
                _details.SelectionFont = new Font("Segoe UI", 9F);
                _details.SelectionColor = Theme.Blue;
                foreach (string link in finding.Links)
                {
                    _details.AppendText(link + Environment.NewLine);
                }
                _details.SelectionColor = Theme.Text;
            }

            _details.SelectionStart = 0;
            _details.ScrollToCaret();
        }

        private static string BuildLocation(Finding finding)
        {
            System.Text.StringBuilder sb = new System.Text.StringBuilder();
            if (!string.IsNullOrEmpty(finding.Url)) sb.AppendLine("URL: " + finding.Url);
            if (finding.Urls.Count > 1)
            {
                int limit = Math.Min(8, finding.Urls.Count);
                sb.AppendLine("Всего адресов: " + finding.Urls.Count);
                for (int i = 0; i < limit; i++)
                {
                    sb.AppendLine("  • " + finding.Urls[i]);
                }
                if (finding.Urls.Count > limit)
                {
                    sb.AppendLine("  • … ещё " + (finding.Urls.Count - limit) + " (см. отчёт)");
                }
            }
            if (!string.IsNullOrEmpty(finding.Method)) sb.AppendLine("Метод: " + finding.Method);
            if (!string.IsNullOrEmpty(finding.Param)) sb.AppendLine("Параметр: " + finding.Param);
            if (!string.IsNullOrEmpty(finding.Attack)) sb.AppendLine("Тестовый ввод: " + finding.Attack);
            if (!string.IsNullOrEmpty(finding.Evidence)) sb.AppendLine("Доказательство: " + finding.Evidence);
            if (sb.Length == 0)
            {
                sb.Append("Точное место не указано: находка относится к общим настройкам сервиса.");
            }
            return sb.ToString().TrimEnd();
        }

        private void AppendBlock(string title, string text, Color color)
        {
            if (string.IsNullOrEmpty(text))
            {
                return;
            }

            _details.SelectionFont = new Font("Segoe UI Semibold", 10F);
            _details.SelectionColor = Theme.Text;
            _details.AppendText(title);
            _details.AppendText(Environment.NewLine);
            _details.SelectionFont = new Font("Segoe UI", 9F);
            _details.SelectionColor = color;
            _details.AppendText(text.Trim());
            _details.AppendText(Environment.NewLine);
            _details.AppendText(Environment.NewLine);
        }

        private void OpenFindingUrl()
        {
            if (_currentFinding == null || string.IsNullOrEmpty(_currentFinding.Url))
            {
                return;
            }
            OpenExternal(_currentFinding.Url);
        }

        private void OpenFindingReference()
        {
            if (_currentFinding == null || _currentFinding.Links.Count == 0)
            {
                return;
            }
            OpenExternal(_currentFinding.Links[0]);
        }

        private void OpenExternal(string url)
        {
            try
            {
                Process.Start(url);
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "Не удалось открыть ссылку:\r\n" + ex.Message,
                    "ZapAudit", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }
    }
}
