using System;
using System.Drawing;
using System.Threading;
using System.Windows.Forms;

namespace ZapAudit
{
    public partial class MainForm
    {
        private Button _btnCve;
        private ListView _cveList;
        private Label _cveStatus;
        private bool _cveBusy;

        private void BuildCvePage()
        {
            Panel body;
            CreatePage("cve", "CVE по технологиям",
                "Справочные кандидаты из NVD по баннерам сервера. Это не подтверждение уязвимости.", out body);

            TableLayoutPanel root = new TableLayoutPanel();
            root.Dock = DockStyle.Fill;
            root.ColumnCount = 1;
            root.RowCount = 2;
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 142));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            body.Controls.Add(root);

            Panel info = Ui.Card();
            info.Dock = DockStyle.Fill;
            info.Margin = new Padding(0, 0, 0, 12);
            root.Controls.Add(info, 0, 0);

            Label title = Ui.Label("Что это даёт", 10F, FontStyle.Bold, Theme.Text);
            title.Location = new Point(18, 14);
            info.Controls.Add(title);

            Label explain = Ui.WrapLabel(
                "ZapAudit определяет технологии по заголовкам (Server, X-Powered-By, cookie, HTML) и ищет CVE " +
                "в официальной базе NVD за последние 5 лет. Совпадение названия технологии не значит, что версия " +
                "уязвима: точную версию и применимость проверяйте вручную по ссылке.",
                8.8F, FontStyle.Regular, Theme.Muted);
            explain.Location = new Point(18, 40);
            explain.Height = 54;
            explain.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            info.Controls.Add(explain);

            _btnCve = Ui.Button("Найти CVE в NVD", true, 170, 34);
            _btnCve.Location = new Point(18, 96);
            _btnCve.Enabled = false;
            _btnCve.Click += delegate { RunCveLookup(); };
            info.Controls.Add(_btnCve);

            _cveStatus = Ui.Label("Сначала запустите проверку сервиса.", 8.8F, FontStyle.Regular, Theme.Muted);
            _cveStatus.Location = new Point(200, 104);
            _cveStatus.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            info.Controls.Add(_cveStatus);

            info.Resize += delegate
            {
                explain.Width = Math.Max(300, info.Width - 36);
                _cveStatus.Width = Math.Max(200, info.Width - 220);
            };

            Panel listCard = Ui.Card();
            listCard.Dock = DockStyle.Fill;
            listCard.Padding = new Padding(12, 10, 12, 12);
            root.Controls.Add(listCard, 0, 1);

            _cveList = new DarkListView();
            _cveList.Dock = DockStyle.Fill;
            _cveList.View = View.Details;
            _cveList.FullRowSelect = true;
            _cveList.BorderStyle = BorderStyle.None;
            _cveList.Font = new Font("Segoe UI", 9F);
            _cveList.Columns.Add("CVE", 128);
            _cveList.Columns.Add("CVSS", 62);
            _cveList.Columns.Add("Критичность", 100);
            _cveList.Columns.Add("Опубликована", 96);
            _cveList.Columns.Add("Технология", 130);
            _cveList.Columns.Add("Описание", 380);
            _cveList.DoubleClick += delegate { OpenCve(); };
            listCard.Controls.Add(_cveList);

            listCard.Resize += delegate
            {
                int used = 128 + 62 + 100 + 96 + 130;
                _cveList.Columns[5].Width = Math.Max(180,
                    _cveList.ClientSize.Width - used - 2);
            };
        }

        private void RunCveLookup()
        {
            if (_cveBusy || _busy)
            {
                return;
            }

            if (_result == null || _result.Target == null)
            {
                MessageBox.Show(this, "Сначала выполните проверку сервиса.",
                    "ZapAudit", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            if (_result.Target.Technologies.Count == 0)
            {
                MessageBox.Show(this,
                    "Не удалось определить технологии по заголовкам. CVE-поиск по названию продукта будет неточным.",
                    "ZapAudit", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            _cveBusy = true;
            _btnCve.Enabled = false;
            _cveList.Items.Clear();
            _cveStatus.ForeColor = Theme.Muted;
            _cveStatus.Text = "Запрос к NVD… Это может занять 10–20 секунд.";
            AppendLog("CVE: запрос к NVD по технологиям " + string.Join(", ", _result.Target.Technologies.ToArray()));

            Thread worker = new Thread(delegate()
            {
                CveLookupResult lookup;
                try
                {
                    lookup = CveLookup.Find(_result.Target, 2);
                }
                catch (Exception ex)
                {
                    lookup = new CveLookupResult();
                    lookup.Error = ex.Message;
                }

                try
                {
                    BeginInvoke(new Action<CveLookupResult>(OnCveDone), lookup);
                }
                catch { }
            });
            worker.IsBackground = true;
            worker.Start();
        }

        private void OnCveDone(CveLookupResult lookup)
        {
            _cveBusy = false;
            _btnCve.Enabled = !_busy;

            if (lookup == null)
            {
                _cveStatus.Text = "NVD не вернул результат.";
                _cveStatus.ForeColor = Theme.Amber;
                return;
            }

            foreach (CveCandidate cve in lookup.Items)
            {
                ListViewItem item = new ListViewItem(cve.Id);
                item.SubItems.Add(cve.Score <= 0 ? "—" : cve.Score.ToString("0.0"));
                item.SubItems.Add(string.IsNullOrEmpty(cve.Severity) ? "—" : cve.Severity);
                item.SubItems.Add(cve.Published == DateTime.MinValue ? "—" : cve.Published.ToString("dd.MM.yyyy"));
                item.SubItems.Add(cve.Product);
                item.SubItems.Add(cve.Summary);
                item.Tag = cve.Url;
                _cveList.Items.Add(item);
            }

            if (lookup.Items.Count > 0)
            {
                _cveStatus.Text = "Найдено " + lookup.Items.Count + " кандидатов по продуктам: " +
                    string.Join(", ", lookup.Products.ToArray()) + ". Откройте CVE двойным кликом.";
                _cveStatus.ForeColor = Theme.Text;
            }
            else
            {
                _cveStatus.Text = string.IsNullOrEmpty(lookup.Error)
                    ? "NVD не вернул CVE для этих технологий."
                    : lookup.Error;
                _cveStatus.ForeColor = Theme.Amber;
            }

            AppendLog("CVE: " + _cveStatus.Text);
        }

        private void OpenCve()
        {
            if (_cveList.SelectedItems.Count == 0)
            {
                return;
            }

            string url = _cveList.SelectedItems[0].Tag as string;
            if (!string.IsNullOrEmpty(url))
            {
                OpenExternal(url);
            }
        }
    }
}
