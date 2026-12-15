using System;
using System.Drawing;
using System.IO;
using System.Text;
using System.Windows.Forms;

namespace ZapAudit
{
    public partial class MainForm
    {
        private TextBox _logBox;
        private Label _logPathLabel;

        private void BuildLogPage()
        {
            Panel body;
            CreatePage("log", "Журнал",
                "Что делает приложение и ZAP: этапы, найденные страницы, ошибки.", out body);

            Panel card = Ui.Card();
            card.Dock = DockStyle.Fill;
            card.Padding = new Padding(14, 10, 14, 12);
            body.Controls.Add(card);

            Label title = Ui.Label("События", 9.5F, FontStyle.Bold, Theme.Text);
            title.Location = new Point(16, 10);
            card.Controls.Add(title);

            _logPathLabel = Ui.Label("Файл: " + Trace.LogPath, 8.5F, FontStyle.Regular, Theme.Muted);
            _logPathLabel.Location = new Point(16, 32);
            _logPathLabel.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            card.Controls.Add(_logPathLabel);

            Button openFolder = Ui.Button("Папка данных", false, 130, 30);
            openFolder.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            openFolder.Click += delegate { OpenDataFolder(); };
            card.Controls.Add(openFolder);

            Button clear = Ui.Button("Очистить окно", false, 130, 30);
            clear.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            clear.Click += delegate { _logBox.Clear(); };
            card.Controls.Add(clear);

            _logBox = new TextBox();
            _logBox.Multiline = true;
            _logBox.ReadOnly = true;
            _logBox.ScrollBars = ScrollBars.Both;
            _logBox.WordWrap = false;
            _logBox.BackColor = Theme.CardAlt;
            _logBox.ForeColor = Theme.Text;
            _logBox.Font = new Font("Consolas", 9F);
            _logBox.BorderStyle = BorderStyle.None;
            _logBox.Location = new Point(16, 58);
            _logBox.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Bottom;
            card.Controls.Add(_logBox);
            Ui.DarkScrollbars(_logBox);

            card.Resize += delegate
            {
                _logBox.Width = Math.Max(300, card.Width - 32);
                _logBox.Height = Math.Max(160, card.Height - 74);
                _logPathLabel.Width = Math.Max(200, card.Width - 32);
                openFolder.Location = new Point(card.Width - 16 - openFolder.Width, 10);
                clear.Location = new Point(openFolder.Left - 8 - clear.Width, 10);
            };
        }

        private void AppendLog(string message)
        {
            if (string.IsNullOrEmpty(message))
            {
                return;
            }

            if (_logBox == null || IsDisposed)
            {
                return;
            }

            if (InvokeRequired)
            {
                try
                {
                    BeginInvoke(new Action<string>(AppendLog), message);
                }
                catch { }
                return;
            }

            string line = DateTime.Now.ToString("HH:mm:ss") + "  " + message;

            if (_logBox.TextLength > 400000)
            {
                _logBox.Text = _logBox.Text.Substring(_logBox.TextLength - 200000);
            }

            _logBox.AppendText(line + Environment.NewLine);

            if (_currentPage == "log")
            {
                ScrollLogToEnd();
            }
        }

        private void ScrollLogToEnd()
        {
            if (_logBox == null)
            {
                return;
            }
            _logBox.SelectionStart = _logBox.TextLength;
            _logBox.ScrollToCaret();
        }

        private void OpenDataFolder()
        {
            try
            {
                if (!Directory.Exists(Trace.Directory))
                {
                    Directory.CreateDirectory(Trace.Directory);
                }
                System.Diagnostics.Process.Start(Trace.Directory);
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "Не удалось открыть папку:\r\n" + ex.Message,
                    "ZapAudit", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }
    }
}
