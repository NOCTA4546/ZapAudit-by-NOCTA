using System;
using System.Drawing;
using System.Net;
using System.Windows.Forms;

namespace ZapAudit
{
    public partial class MainForm
    {
        private Label _targetTitle;
        private Label _targetMeta;
        private Label _targetTech;
        private Label _targetTls;
        private Label _targetCdn;
        private ListView _ipList;
        private DataGridView _headersGrid;
        private DataGridView _cookiesGrid;
        private Button _btnOpenSite;

        private void BuildTargetPage()
        {
            Panel body;
            CreatePage("target", "Цель",
                "Что именно проверялось: IP, местоположение, сертификат, заголовки и cookie.", out body);

            TableLayoutPanel root = new TableLayoutPanel();
            root.Dock = DockStyle.Fill;
            root.ColumnCount = 1;
            root.RowCount = 2;
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 166));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            body.Controls.Add(root);

            Panel summary = Ui.Card();
            summary.Dock = DockStyle.Fill;
            summary.Margin = new Padding(0, 0, 0, 12);
            root.Controls.Add(summary, 0, 0);

            _targetTitle = Ui.WrapLabel("Цель ещё не проверялась", 12.5F, FontStyle.Bold, Theme.Text);
            _targetTitle.Location = new Point(18, 10);
            _targetTitle.Height = 30;
            summary.Controls.Add(_targetTitle);

            _targetMeta = Ui.WrapLabel("Запустите проверку в разделе «Проверка».", 9F, FontStyle.Regular, Theme.Muted);
            _targetMeta.Location = new Point(18, 40);
            _targetMeta.Height = 40;
            summary.Controls.Add(_targetMeta);

            _targetTech = Ui.WrapLabel("", 9F, FontStyle.Regular, Theme.Text);
            _targetTech.Location = new Point(18, 82);
            _targetTech.Height = 22;
            summary.Controls.Add(_targetTech);

            _targetTls = Ui.WrapLabel("", 9F, FontStyle.Regular, Theme.Muted);
            _targetTls.Location = new Point(18, 106);
            _targetTls.Height = 22;
            summary.Controls.Add(_targetTls);

            _targetCdn = Ui.WrapLabel("", 8.5F, FontStyle.Regular, Theme.Amber);
            _targetCdn.Location = new Point(18, 130);
            _targetCdn.Height = 30;
            summary.Controls.Add(_targetCdn);

            _btnOpenSite = Ui.Button("Открыть сайт", false, 130, 30);
            _btnOpenSite.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnOpenSite.Enabled = false;
            _btnOpenSite.Click += delegate
            {
                if (_result != null && _result.Target != null)
                {
                    OpenExternal(_result.Target.FinalUrl);
                }
            };
            summary.Controls.Add(_btnOpenSite);

            Action fit = delegate { };
            fit = delegate
            {
                int width = Math.Max(240, summary.Width - 200);
                _targetTitle.Width = width;
                _targetMeta.Width = width;
                _targetTech.Width = width;
                _targetTls.Width = width;
                _targetCdn.Width = Math.Max(240, summary.Width - 36);
                _btnOpenSite.Location = new Point(summary.Width - 18 - _btnOpenSite.Width, 14);

                int y = 10;
                Label[] labels = new Label[] { _targetTitle, _targetMeta, _targetTech, _targetTls, _targetCdn };
                int[] minimum = new int[] { 28, 20, 18, 18, 20 };
                int[] gap = new int[] { 2, 6, 2, 2, 0 };
                for (int i = 0; i < labels.Length; i++)
                {
                    Label item = labels[i];
                    int height = Math.Max(minimum[i],
                        item.GetPreferredSize(new Size(item.Width, 0)).Height);
                    if (item.Height != height)
                    {
                        item.Height = height;
                    }
                    if (item.Top != y)
                    {
                        item.Location = new Point(item.Left, y);
                    }
                    y = item.Bottom + gap[i];
                }

                float need = Math.Max(166, _targetCdn.Bottom + 14);
                if (Math.Abs(root.RowStyles[0].Height - need) > 0.5f)
                {
                    root.RowStyles[0].Height = need;
                    QueuePerformLayout(root);
                }
            };
            summary.Resize += delegate { fit(); };
            foreach (Label item in new Label[] { _targetTitle, _targetMeta, _targetTech, _targetTls, _targetCdn })
            {
                item.TextChanged += delegate { fit(); };
            }
            fit();

            Panel tabsCard = Ui.Card();
            tabsCard.Dock = DockStyle.Fill;
            tabsCard.Padding = new Padding(14, 10, 14, 12);
            root.Controls.Add(tabsCard, 0, 1);

            TableLayoutPanel tabsLayout = new TableLayoutPanel();
            tabsLayout.Dock = DockStyle.Fill;
            tabsLayout.ColumnCount = 1;
            tabsLayout.RowCount = 2;
            tabsLayout.RowStyles.Add(new RowStyle(SizeType.Absolute, 40));
            tabsLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            tabsCard.Controls.Add(tabsLayout);

            Panel tabBar = new Panel();
            tabBar.Dock = DockStyle.Fill;
            tabBar.BackColor = Theme.Card;
            tabsLayout.Controls.Add(tabBar, 0, 0);

            Panel pages = new Panel();
            pages.Dock = DockStyle.Fill;
            pages.BackColor = Theme.Card;
            tabsLayout.Controls.Add(pages, 0, 1);

            Panel ipPage = new Panel();
            ipPage.Dock = DockStyle.Fill;
            ipPage.BackColor = Theme.Card;
            pages.Controls.Add(ipPage);

            _ipList = new DarkListView();
            _ipList.Dock = DockStyle.Fill;
            _ipList.View = View.Details;
            _ipList.FullRowSelect = true;
            _ipList.BorderStyle = BorderStyle.None;
            _ipList.Font = new Font("Segoe UI", 9F);
            _ipList.Columns.Add("IP-адрес", 160);
            _ipList.Columns.Add("Страна, город", 190);
            _ipList.Columns.Add("Провайдер, ASN", 230);
            _ipList.Columns.Add("Примечание", 200);
            ipPage.Controls.Add(_ipList);

            ipPage.Resize += delegate
            {
                _ipList.Columns[3].Width = Math.Max(120,
                    _ipList.ClientSize.Width - 160 - 190 - 230 - 2);
            };

            Panel headerPage = new Panel();
            headerPage.Dock = DockStyle.Fill;
            headerPage.BackColor = Theme.Card;
            headerPage.Visible = false;
            pages.Controls.Add(headerPage);

            _headersGrid = Ui.Grid();
            _headersGrid.Dock = DockStyle.Fill;
            _headersGrid.Columns.Add("name", "Заголовок");
            _headersGrid.Columns.Add("value", "Значение");
            _headersGrid.Columns[0].FillWeight = 32;
            _headersGrid.Columns[1].FillWeight = 68;
            headerPage.Controls.Add(_headersGrid);

            Panel cookiePage = new Panel();
            cookiePage.Dock = DockStyle.Fill;
            cookiePage.BackColor = Theme.Card;
            cookiePage.Visible = false;
            pages.Controls.Add(cookiePage);

            _cookiesGrid = Ui.Grid();
            _cookiesGrid.Dock = DockStyle.Fill;
            _cookiesGrid.Columns.Add("name", "Имя");
            _cookiesGrid.Columns.Add("secure", "Secure");
            _cookiesGrid.Columns.Add("httponly", "HttpOnly");
            _cookiesGrid.Columns.Add("samesite", "SameSite");
            _cookiesGrid.Columns.Add("domain", "Домен");
            cookiePage.Controls.Add(_cookiesGrid);

            // Вместо системного TabControl (он рисует светлую полосу) — свои
            // кнопки-вкладки в цветах темы. Страницы переключаются видимостью.
            Button ipTab = TabButton("IP и местоположение", 170, 5);
            Button headerTab = TabButton("Заголовки ответа", 160, 178);
            Button cookieTab = TabButton("Cookie", 100, 346);
            tabBar.Controls.Add(ipTab);
            tabBar.Controls.Add(headerTab);
            tabBar.Controls.Add(cookieTab);

            Action<Panel, Button> selectTab = delegate(Panel page, Button button)
            {
                ipPage.Visible = page == ipPage;
                headerPage.Visible = page == headerPage;
                cookiePage.Visible = page == cookiePage;

                Button[] all = new Button[] { ipTab, headerTab, cookieTab };
                foreach (Button item in all)
                {
                    item.BackColor = Theme.Card;
                    item.ForeColor = Theme.Muted;
                }
                button.BackColor = Theme.AccentSoft;
                button.ForeColor = Theme.Text;
            };

            ipTab.Click += delegate { selectTab(ipPage, ipTab); };
            headerTab.Click += delegate { selectTab(headerPage, headerTab); };
            cookieTab.Click += delegate { selectTab(cookiePage, cookieTab); };
            selectTab(ipPage, ipTab);
        }

        private Button TabButton(string text, int width, int left)
        {
            Button button = new Button();
            button.Text = text;
            button.Width = width;
            button.Height = 30;
            button.Left = left;
            button.Top = 5;
            button.FlatStyle = FlatStyle.Flat;
            button.FlatAppearance.BorderSize = 0;
            button.BackColor = Theme.Card;
            button.ForeColor = Theme.Muted;
            button.Font = new Font("Segoe UI Semibold", 9F);
            button.Cursor = Cursors.Hand;
            button.UseVisualStyleBackColor = false;
            return button;
        }

        private void LoadTarget(TargetInfo target)
        {
            _targetTitle.Text = target.FinalUrl;
            _btnOpenSite.Enabled = !string.IsNullOrEmpty(target.FinalUrl);

            string meta = "HTTP " + target.StatusCode + " · " +
                          (target.IsHttps ? "HTTPS" : "HTTP") +
                          " · ответ " + target.ResponseMs + " мс";
            if (!string.IsNullOrEmpty(target.PageTitle))
            {
                meta += " · " + target.PageTitle;
            }
            if (!string.IsNullOrEmpty(target.Server))
            {
                meta += " · сервер: " + target.Server;
            }
            _targetMeta.Text = meta;
            _targetMeta.ForeColor = string.IsNullOrEmpty(target.Error) ? Theme.Muted : Theme.Amber;

            _targetTech.Text = target.Technologies.Count == 0
                ? "Технологии: определить не удалось"
                : "Технологии: " + string.Join(", ", target.Technologies.ToArray());

            if (target.TlsExpires.HasValue)
            {
                _targetTls.Text = "TLS-сертификат до " + Fmt.Date(target.TlsExpires.Value) +
                    (string.IsNullOrEmpty(target.TlsIssuer) ? "" : " · " + target.TlsIssuer);
                _targetTls.ForeColor = target.TlsExpires.Value < DateTime.Now
                    ? Theme.Red
                    : (target.TlsExpires.Value < DateTime.Now.AddDays(30) ? Theme.Amber : Theme.Muted);
            }
            else
            {
                _targetTls.Text = target.IsHttps ? "TLS-сертификат: данные недоступны" : "Сайт работает без HTTPS";
                _targetTls.ForeColor = target.IsHttps ? Theme.Muted : Theme.Amber;
            }

            if (target.CdnDetected)
            {
                _targetCdn.Text = "CDN/WAF: " + target.CdnNote;
            }
            else if (!string.IsNullOrEmpty(target.Error))
            {
                _targetCdn.Text = "Замечание: " + target.Error;
            }
            else
            {
                _targetCdn.Text = "";
            }

            _ipList.BeginUpdate();
            _ipList.Items.Clear();
            foreach (IpDetails ip in target.Addresses)
            {
                string place = (string.IsNullOrEmpty(ip.Country) ? "" : ip.Country) +
                    (string.IsNullOrEmpty(ip.City) ? "" : ", " + ip.City);
                if (string.IsNullOrEmpty(place))
                {
                    place = ip.Note;
                }
                string provider = (string.IsNullOrEmpty(ip.Org) ? "" : ip.Org) +
                    (string.IsNullOrEmpty(ip.Asn) ? "" : (string.IsNullOrEmpty(ip.Org) ? "" : " · ") + ip.Asn);
                string note = ip.IsCdn ? "CDN/WAF/облако" : (string.IsNullOrEmpty(ip.Reverse) ? "" : ip.Reverse);
                ListViewItem item = new ListViewItem(ip.Address);
                item.SubItems.Add(place == "" ? "—" : place);
                item.SubItems.Add(provider == "" ? "—" : provider);
                item.SubItems.Add(note == "" ? "—" : note);
                if (ip.IsCdn)
                {
                    item.UseItemStyleForSubItems = false;
                    item.SubItems[3].ForeColor = Theme.Amber;
                }
                _ipList.Items.Add(item);
            }
            if (_ipList.Items.Count == 0)
            {
                _ipList.Items.Add(new ListViewItem(new string[]
                {
                    "—", "DNS не дал адресов", "—", "Проверьте имя хоста"
                }));
            }
            _ipList.EndUpdate();

            _headersGrid.Rows.Clear();
            foreach (HeaderItem header in target.Headers)
            {
                _headersGrid.Rows.Add(header.Name, Fmt.Clip(header.Value, 500));
            }

            _cookiesGrid.Rows.Clear();
            foreach (CookieInfo cookie in target.Cookies)
            {
                _cookiesGrid.Rows.Add(
                    cookie.Name,
                    cookie.Secure ? "да" : "нет",
                    cookie.HttpOnly ? "да" : "нет",
                    string.IsNullOrEmpty(cookie.SameSite) ? "нет" : cookie.SameSite,
                    cookie.Domain);
            }
        }

        private void ClearTarget()
        {
            if (_targetTitle == null)
            {
                return;
            }

            _targetTitle.Text = "Цель ещё не проверялась";
            _targetMeta.Text = "Запустите проверку в разделе «Проверка».";
            _targetMeta.ForeColor = Theme.Muted;
            _targetTech.Text = "";
            _targetTls.Text = "";
            _targetCdn.Text = "";
            _ipList.Items.Clear();
            _headersGrid.Rows.Clear();
            _cookiesGrid.Rows.Clear();
            _btnOpenSite.Enabled = false;
        }
    }
}
