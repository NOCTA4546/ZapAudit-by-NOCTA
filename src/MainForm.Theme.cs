using System;
using System.Drawing;
using System.Windows.Forms;

namespace ZapAudit
{
    public partial class MainForm
    {
        private LinkLabel _lnkTheme;

        private void BuildThemeLink(Control sidebar)
        {
            _lnkTheme = new LinkLabel();
            _lnkTheme.AutoSize = true;
            _lnkTheme.Font = new Font("Segoe UI", 8.5F);
            _lnkTheme.LinkBehavior = LinkBehavior.HoverUnderline;
            _lnkTheme.Cursor = Cursors.Hand;
            _lnkTheme.Location = new Point(20, 72);
            _lnkTheme.LinkClicked += delegate { ToggleTheme(); };
            sidebar.Controls.Add(_lnkTheme);
            UpdateThemeLink();
        }

        private void UpdateThemeLink()
        {
            if (_lnkTheme == null)
            {
                return;
            }
            _lnkTheme.Text = Theme.IsDark ? "Светлая тема" : "Тёмная тема";
            _lnkTheme.LinkColor = Theme.Accent;
            _lnkTheme.ActiveLinkColor = Theme.AccentHover;
            _lnkTheme.VisitedLinkColor = Theme.AccentHover;
        }

        /// <summary>
        /// Переключает светлую и тёмную палитру без пересоздания страниц:
        /// цвета старой темы переводятся в новую, настройка сохраняется.
        /// </summary>
        private void ToggleTheme()
        {
            ThemeMode next = Theme.IsDark ? ThemeMode.Light : ThemeMode.Dark;
            Theme.SetMode(next);

            Ui.Retheme(this);
            BackColor = Theme.Bg;
            RefreshBatchTheme();
            UpdateThemeLink();
            UpdateZapState();
            UpdateWiresharkStatus();
            ShowPage(_currentPage);
            Invalidate(true);

            try
            {
                Icon = BuildIcon();
            }
            catch
            {
                // Иконка — косметика.
            }

            _config.ThemeName = Theme.IsDark ? "dark" : "light";
            Config.Save(_config);
            AppendLog("Оформление: " + (Theme.IsDark ? "тёмная тема" : "светлая тема"));
        }
    }
}
