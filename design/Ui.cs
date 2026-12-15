using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Reflection;
using System.Windows.Forms;

namespace ZapAudit
{
    /// <summary>
    /// Скруглённая карточка с мягкой рамкой. Фон самого контрола = фон страницы,
    /// поэтому углы бесшовно сливаются с фоном; подложка карточки рисуется внутри.
    /// Двойная буферизация убирает мерцание при перерисовке.
    /// </summary>
    public sealed class RoundedPanel : Panel
    {
        public RoundedPanel()
        {
            DoubleBuffered = true;
            ResizeRedraw = true;
            BackColor = Theme.Bg;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Rectangle rect = new Rectangle(0, 0, Width - 1, Height - 1);
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            using (GraphicsPath path = Theme.RoundedRect(rect, Theme.CardRadius))
            using (SolidBrush fill = new SolidBrush(Theme.Card))
            using (Pen pen = new Pen(Theme.Border))
            {
                e.Graphics.FillPath(fill, path);
                e.Graphics.DrawPath(pen, path);
            }
            base.OnPaint(e);
        }
    }

    /// <summary>
    /// ListView с тёмными заголовками и строками. Стандартный ListView на
    /// Windows рисует светлый заголовок даже при тёмном фоне, поэтому таблицы
    /// находок и проб используют owner-draw.
    /// </summary>
    public sealed class DarkListView : ListView
    {
        private static readonly Font HeaderFont = new Font("Segoe UI Semibold", 9F);

        public DarkListView()
        {
            OwnerDraw = true;
            BackColor = Theme.Card;
            ForeColor = Theme.Text;
            BorderStyle = BorderStyle.FixedSingle;
            DrawColumnHeader += OnDrawColumnHeader;
            DrawItem += OnDrawItem;
            DrawSubItem += OnDrawSubItem;
            Ui.DarkScrollbars(this);
        }

        private void OnDrawColumnHeader(object sender, DrawListViewColumnHeaderEventArgs e)
        {
            using (SolidBrush fill = new SolidBrush(Theme.CardAlt))
            {
                e.Graphics.FillRectangle(fill, e.Bounds);
            }
            using (Pen line = new Pen(Theme.Border))
            {
                e.Graphics.DrawLine(line, e.Bounds.Left, e.Bounds.Bottom - 1,
                    e.Bounds.Right, e.Bounds.Bottom - 1);
            }

            Rectangle text = new Rectangle(e.Bounds.Left + 6, e.Bounds.Top,
                Math.Max(0, e.Bounds.Width - 10), e.Bounds.Height);
            TextRenderer.DrawText(e.Graphics, e.Header.Text, HeaderFont, text, Theme.Muted,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter |
                TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
        }

        private void OnDrawItem(object sender, DrawListViewItemEventArgs e)
        {
            // Каждая ячейка рисуется в DrawSubItem.
        }

        private void OnDrawSubItem(object sender, DrawListViewSubItemEventArgs e)
        {
            bool selected = e.Item.Selected;
            Color back = selected
                ? Theme.AccentSoft
                : (e.ItemIndex % 2 == 0 ? Theme.Card : Theme.CardAlt);
            using (SolidBrush fill = new SolidBrush(back))
            {
                e.Graphics.FillRectangle(fill, e.Bounds);
            }

            Color fore = e.SubItem.ForeColor;
            if (fore.IsEmpty)
            {
                fore = e.Item.ForeColor;
            }
            if (fore.IsEmpty)
            {
                fore = Theme.Text;
            }
            if (selected)
            {
                fore = Theme.Text;
            }
            Rectangle text = new Rectangle(e.Bounds.Left + 5, e.Bounds.Top,
                Math.Max(0, e.Bounds.Width - 8), e.Bounds.Height);
            TextRenderer.DrawText(e.Graphics, e.SubItem.Text, e.SubItem.Font, text, fore,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter |
                TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
        }
    }

    /// <summary>Полоса прогресса в цветах темы: тёмный жёлоб и акцентная заливка.</summary>
    public sealed class DarkProgressBar : ProgressBar
    {
        public DarkProgressBar()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                     ControlStyles.OptimizedDoubleBuffer, true);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Rectangle rect = new Rectangle(0, 0, Width, Height);
            using (SolidBrush track = new SolidBrush(Theme.CardAlt))
            {
                e.Graphics.FillRectangle(track, rect);
            }

            int span = Maximum - Minimum;
            double ratio = span <= 0 ? 0 : (double)(Value - Minimum) / span;
            ratio = Math.Max(0, Math.Min(1, ratio));
            int filled = (int)Math.Round(rect.Width * ratio);
            if (filled > 0)
            {
                using (SolidBrush fill = new SolidBrush(Theme.Accent))
                {
                    e.Graphics.FillRectangle(fill, new Rectangle(0, 0, filled, Height));
                }
            }

            using (Pen border = new Pen(Theme.Border))
            {
                e.Graphics.DrawRectangle(border, 0, 0, Math.Max(0, Width - 1), Math.Max(0, Height - 1));
            }
        }
    }

    /// <summary>
    /// Чекбокс в цветах темы: системный белый квадратик заменён на скруглённый
    /// тёмный бокс с акцентной заливкой и галочкой. Текст рисуется вручную,
    /// чтобы на тёмном фоне не появлялось светлых артефактов.
    /// </summary>
    public sealed class DarkCheckBox : CheckBox
    {
        private const int BoxSize = 16;

        public DarkCheckBox()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                     ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            BackColor = Color.Transparent;
            ForeColor = Theme.Text;
            AutoSize = true;
        }

        public override Size GetPreferredSize(Size proposedSize)
        {
            Size text = TextRenderer.MeasureText(Text == null ? "" : Text, Font);
            int width = Math.Max(BoxSize, BoxSize + 8 + text.Width + 4);
            int height = Math.Max(BoxSize + 2, text.Height + 2);
            return new Size(width, height);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            e.Graphics.Clear(Ui.SurfaceOf(this));

            Rectangle box = new Rectangle(0, Math.Max(0, (Height - BoxSize) / 2), BoxSize, BoxSize);
            using (GraphicsPath path = Theme.RoundedRect(box, 3))
            {
                using (SolidBrush fill = new SolidBrush(Checked ? Theme.Accent : Theme.Input))
                {
                    e.Graphics.FillPath(fill, path);
                }
                using (Pen border = new Pen(Checked ? Theme.Accent : Theme.Border))
                {
                    e.Graphics.DrawPath(border, path);
                }
            }

            if (Checked)
            {
                using (Pen mark = new Pen(Color.White, 2F))
                {
                    mark.StartCap = LineCap.Round;
                    mark.EndCap = LineCap.Round;
                    Point[] points = new Point[]
                    {
                        new Point(box.Left + 4, box.Top + 8),
                        new Point(box.Left + 7, box.Top + 11),
                        new Point(box.Left + 12, box.Top + 4)
                    };
                    e.Graphics.DrawLines(mark, points);
                }
            }
            else if (CheckState == CheckState.Indeterminate)
            {
                using (SolidBrush dash = new SolidBrush(Theme.Muted))
                {
                    e.Graphics.FillRectangle(dash, box.Left + 4, box.Top + 7, 8, 2);
                }
            }

            if (!string.IsNullOrEmpty(Text))
            {
                Rectangle text = new Rectangle(BoxSize + 8, 0, Math.Max(0, Width - BoxSize - 8), Height);
                Color fore = Enabled ? ForeColor : Theme.Muted;
                TextRenderer.DrawText(e.Graphics, Text, Font, text, fore,
                    TextFormatFlags.Left | TextFormatFlags.VerticalCenter |
                    TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis);
            }
        }

        protected override void OnCheckedChanged(EventArgs e)
        {
            base.OnCheckedChanged(e);
            Invalidate();
        }

        protected override void OnEnabledChanged(EventArgs e)
        {
            base.OnEnabledChanged(e);
            Invalidate();
        }
    }

    /// <summary>
    /// Числовое поле с тёмными кнопками «вверх/вниз»: системные светлые стрелки
    /// скрываются, вместо них рисуются свои в цветах темы.
    /// </summary>
    public sealed class DarkNumericBox : NumericUpDown
    {
        private const int SpinnerWidth = 17;
        private Control _spinner;

        public DarkNumericBox()
        {
            BackColor = Theme.Input;
            ForeColor = Theme.Text;
            BorderStyle = BorderStyle.FixedSingle;
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            try
            {
                FieldInfo field = typeof(UpDownBase).GetField("upDownButtons",
                    BindingFlags.NonPublic | BindingFlags.Instance);
                if (field != null)
                {
                    _spinner = field.GetValue(this) as Control;
                    if (_spinner != null)
                    {
                        _spinner.Visible = false;
                    }
                }
            }
            catch
            {
                _spinner = null;
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            if (_spinner == null || Width < SpinnerWidth + 8 || Height < 10)
            {
                return;
            }

            Rectangle area = new Rectangle(Width - SpinnerWidth, 1, SpinnerWidth - 2, Height - 3);
            using (SolidBrush fill = new SolidBrush(Theme.CardAlt))
            {
                e.Graphics.FillRectangle(fill, area);
            }

            int mid = area.Top + area.Height / 2;
            using (Pen line = new Pen(Theme.Border))
            {
                e.Graphics.DrawLine(line, area.Left, mid, area.Right, mid);
            }

            Color arrow = Enabled ? Theme.Muted : Theme.Border;
            int cx = area.Left + area.Width / 2;
            using (SolidBrush brush = new SolidBrush(arrow))
            {
                e.Graphics.FillPolygon(brush, new Point[]
                {
                    new Point(cx - 3, mid - 4),
                    new Point(cx + 3, mid - 4),
                    new Point(cx, mid - 7)
                });
                e.Graphics.FillPolygon(brush, new Point[]
                {
                    new Point(cx - 3, mid + 4),
                    new Point(cx + 3, mid + 4),
                    new Point(cx, mid + 7)
                });
            }
        }

        protected override void OnMouseDown(MouseEventArgs e)
        {
            if (e.Button == MouseButtons.Left && e.X >= Width - SpinnerWidth && _spinner != null)
            {
                if (e.Y < Height / 2)
                {
                    UpButton();
                }
                else
                {
                    DownButton();
                }
                Focus();
                return;
            }
            base.OnMouseDown(e);
        }
    }

    public static class Ui
    {
        public static Label Label(string text, float size, FontStyle style, Color color)
        {
            Label label = new Label();
            label.Text = text;
            label.Font = new Font("Segoe UI", size, style);
            label.ForeColor = color;
            label.BackColor = Color.Transparent;
            label.AutoSize = true;
            return label;
        }

        public static Label WrapLabel(string text, float size, FontStyle style, Color color)
        {
            Label label = Label(text, size, style, color);
            label.AutoSize = false;
            return label;
        }

        public static Button Button(string text, bool primary, int width, int height)
        {
            Button button = new Button();
            button.Text = text;
            button.Width = width;
            button.Height = height;
            button.FlatStyle = FlatStyle.Flat;
            button.FlatAppearance.BorderSize = primary ? 0 : 1;
            button.FlatAppearance.BorderColor = Theme.Border;
            button.BackColor = primary ? Theme.Accent : Theme.Card;
            button.ForeColor = primary ? Color.White : Theme.Text;
            button.Font = new Font("Segoe UI Semibold", 9F);
            button.Cursor = Cursors.Hand;
            button.UseVisualStyleBackColor = false;
            button.TabStop = true;

            // Скруглённые углы кнопки (регион пересчитывается при изменении размера,
            // чтобы работало и с якорями/докингом).
            Action round = delegate
            {
                if (button.Width <= 0 || button.Height <= 0)
                {
                    return;
                }
                using (GraphicsPath path = Theme.RoundedRect(
                    new Rectangle(0, 0, button.Width, button.Height), Theme.ButtonRadius))
                {
                    button.Region = new Region(path);
                }
            };
            round();
            button.Resize += delegate { round(); };

            button.MouseEnter += delegate
            {
                if (button.Enabled)
                {
                    button.BackColor = button.FlatAppearance.BorderSize == 0
                        ? Theme.AccentHover
                        : Theme.Hover;
                }
            };
            button.MouseLeave += delegate
            {
                if (button.Enabled)
                {
                    button.BackColor = button.FlatAppearance.BorderSize == 0
                        ? Theme.Accent
                        : Theme.Card;
                }
            };

            return button;
        }

        public static Panel Card()
        {
            RoundedPanel panel = new RoundedPanel();
            panel.Padding = new Padding(20, 16, 20, 16);
            return panel;
        }

        public static TextBox TextBox(string text, bool multiline, int height)
        {
            TextBox box = new TextBox();
            box.Text = text;
            box.Font = new Font("Segoe UI", 10F);
            box.BorderStyle = BorderStyle.FixedSingle;
            box.BackColor = Theme.Input;
            box.ForeColor = Theme.Text;
            if (multiline)
            {
                box.Multiline = true;
                box.Height = height;
                box.ScrollBars = ScrollBars.Vertical;
                box.AcceptsReturn = true;
            }
            return box;
        }

        public static DataGridView Grid()
        {
            DataGridView grid = new DataGridView();
            grid.BorderStyle = BorderStyle.None;
            grid.AllowUserToAddRows = false;
            grid.AllowUserToDeleteRows = false;
            grid.AllowUserToResizeRows = false;
            grid.ReadOnly = true;
            grid.RowHeadersVisible = false;
            grid.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
            grid.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill;
            grid.Font = new Font("Segoe UI", 9F);
            grid.ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.DisableResizing;
            grid.ColumnHeadersBorderStyle = DataGridViewHeaderBorderStyle.None;
            grid.CellBorderStyle = DataGridViewCellBorderStyle.SingleHorizontal;
            StyleGrid(grid);
            return grid;
        }

        /// <summary>Перекрашивает таблицу в текущую палитру (для смены темы).</summary>
        public static void StyleGrid(DataGridView grid)
        {
            if (grid == null)
            {
                return;
            }
            grid.BackgroundColor = Theme.Card;
            grid.GridColor = Theme.Border;
            grid.EnableHeadersVisualStyles = false;
            grid.ColumnHeadersDefaultCellStyle.BackColor = Theme.CardAlt;
            grid.ColumnHeadersDefaultCellStyle.ForeColor = Theme.Muted;
            grid.ColumnHeadersDefaultCellStyle.Font = new Font("Segoe UI Semibold", 9F);
            grid.ColumnHeadersDefaultCellStyle.Padding = new Padding(4, 0, 0, 0);
            grid.DefaultCellStyle.BackColor = Theme.Card;
            grid.DefaultCellStyle.ForeColor = Theme.Text;
            grid.DefaultCellStyle.Padding = new Padding(4, 2, 4, 2);
            grid.DefaultCellStyle.SelectionBackColor = Theme.AccentSoft;
            grid.DefaultCellStyle.SelectionForeColor = Theme.Text;
            grid.AlternatingRowsDefaultCellStyle.BackColor = Theme.CardAlt;
            grid.AlternatingRowsDefaultCellStyle.SelectionBackColor = Theme.AccentSoft;
            grid.AlternatingRowsDefaultCellStyle.SelectionForeColor = Theme.Text;
        }

        public static void Fill(Control parent)
        {
            if (parent == null)
            {
                return;
            }
            foreach (Control child in parent.Controls)
            {
                child.Dock = DockStyle.Fill;
            }
        }

        [System.Runtime.InteropServices.DllImport("uxtheme.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        private static extern int SetWindowTheme(IntPtr hWnd, string subAppName, string subIdList);

        /// <summary>
        /// Пытается включить системную тёмную тему для полос прокрутки контрола.
        /// На старых сборках Windows вызов просто не даёт эффекта — ошибки глушим,
        /// потому что это только оформление.
        /// </summary>
        public static void DarkScrollbars(Control control)
        {
            if (control == null)
            {
                return;
            }

            if (control.IsHandleCreated)
            {
                ApplyDarkScrollbars(control);
                return;
            }

            control.HandleCreated += delegate { ApplyDarkScrollbars(control); };
        }

        private static void ApplyDarkScrollbars(Control control)
        {
            try
            {
                // В светлой теме возвращаем системные полосы прокрутки.
                SetWindowTheme(control.Handle, Theme.IsDark ? "DarkMode_Explorer" : "Explorer", null);
            }
            catch
            {
                // Косметика: без тёмных скроллбаров интерфейс остаётся рабочим.
            }
        }

        /// <summary>
        /// Цвет поверхности, на которой лежит контрол: внутри карточки это Card,
        /// иначе — фон ближайшего непрозрачного родителя. Нужен ручной отрисовке,
        /// чтобы в светлой теме не оставалось серых прямоугольников.
        /// </summary>
        public static Color SurfaceOf(Control control)
        {
            Control parent = control == null ? null : control.Parent;
            while (parent != null)
            {
                if (parent is RoundedPanel)
                {
                    return Theme.Card;
                }
                Color back = parent.BackColor;
                if (back.A == 255)
                {
                    return back;
                }
                parent = parent.Parent;
            }
            return Theme.Bg;
        }

        /// <summary>
        /// Доводит стандартные контролы до тёмной темы: чекбоксы и ссылки получают
        /// прозрачный фон, поля ввода и выпадающие списки — цвета темы. Вызывается
        /// один раз после сборки страниц, чтобы не менять каждое создание вручную.
        /// </summary>
        public static void Polish(Control root)
        {
            if (root == null)
            {
                return;
            }

            foreach (Control child in root.Controls)
            {
                CheckBox check = child as CheckBox;
                if (check != null)
                {
                    check.BackColor = Color.Transparent;
                    if (check.ForeColor == SystemColors.ControlText)
                    {
                        check.ForeColor = Theme.Text;
                    }
                }

                RadioButton radio = child as RadioButton;
                if (radio != null)
                {
                    radio.BackColor = Color.Transparent;
                    if (radio.ForeColor == SystemColors.ControlText)
                    {
                        radio.ForeColor = Theme.Text;
                    }
                }

                LinkLabel link = child as LinkLabel;
                if (link != null)
                {
                    link.LinkColor = Theme.Accent;
                    link.ActiveLinkColor = Theme.AccentHover;
                    link.VisitedLinkColor = Theme.AccentHover;
                    link.BackColor = Color.Transparent;
                    if (link.ForeColor == SystemColors.ControlText)
                    {
                        link.ForeColor = Theme.Text;
                    }
                }

                TextBoxBase textBox = child as TextBoxBase;
                if (textBox != null)
                {
                    DarkScrollbars(textBox);
                }

                Panel scrollPanel = child as Panel;
                if (scrollPanel != null && scrollPanel.AutoScroll)
                {
                    DarkScrollbars(scrollPanel);
                    scrollPanel.Layout += delegate
                    {
                        foreach (Control inner in scrollPanel.Controls)
                        {
                            if (inner is ScrollBar)
                            {
                                DarkScrollbars(inner);
                            }
                        }
                    };
                    scrollPanel.ControlAdded += delegate(object sender, ControlEventArgs args)
                    {
                        if (args.Control is ScrollBar)
                        {
                            DarkScrollbars(args.Control);
                        }
                    };
                    foreach (Control inner in scrollPanel.Controls)
                    {
                        if (inner is ScrollBar)
                        {
                            DarkScrollbars(inner);
                        }
                    }
                }

                NumericUpDown number = child as NumericUpDown;
                if (number != null)
                {
                    number.BackColor = Theme.Input;
                    number.ForeColor = Theme.Text;
                    number.BorderStyle = BorderStyle.FixedSingle;
                }

                ComboBox combo = child as ComboBox;
                if (combo != null)
                {
                    combo.BackColor = Theme.Input;
                    combo.ForeColor = Theme.Text;
                    combo.FlatStyle = FlatStyle.Flat;
                }

                if (child.Controls.Count > 0)
                {
                    Polish(child);
                }
            }
        }

        /// <summary>
        /// Перекрашивает уже созданное дерево контролов после смены темы.
        /// Цвета, взятые из старой палитры, переводятся в новую; для таблиц,
        /// ссылок, полей и полос прокрутки дополнительно применяются стили.
        /// </summary>
        public static void Retheme(Control root)
        {
            if (root == null)
            {
                return;
            }

            ApplyTheme(root);
            foreach (Control child in root.Controls)
            {
                Retheme(child);
            }
        }

        private static void ApplyTheme(Control control)
        {
            if (control.BackColor.A != 0)
            {
                control.BackColor = Theme.RemapColor(control.BackColor);
            }
            if (!control.ForeColor.IsEmpty &&
                control.ForeColor.ToArgb() != Color.White.ToArgb())
            {
                control.ForeColor = Theme.RemapColor(control.ForeColor);
            }

            RoundedPanel card = control as RoundedPanel;
            if (card != null)
            {
                // Фон самого контрола = фон страницы, чтобы углы карточки сливались.
                card.BackColor = Theme.Bg;
            }

            DataGridView grid = control as DataGridView;
            if (grid != null)
            {
                StyleGrid(grid);
            }

            LinkLabel link = control as LinkLabel;
            if (link != null)
            {
                link.LinkColor = Theme.Accent;
                link.ActiveLinkColor = Theme.AccentHover;
                link.VisitedLinkColor = Theme.AccentHover;
            }

            Button button = control as Button;
            if (button != null && button.FlatStyle == FlatStyle.Flat &&
                button.FlatAppearance.BorderSize > 0)
            {
                button.FlatAppearance.BorderColor = Theme.Border;
            }

            CheckBox check = control as CheckBox;
            if (check != null)
            {
                check.BackColor = Color.Transparent;
            }

            RadioButton radio = control as RadioButton;
            if (radio != null)
            {
                radio.BackColor = Color.Transparent;
            }

            ComboBox combo = control as ComboBox;
            if (combo != null)
            {
                combo.BackColor = Theme.Input;
                combo.ForeColor = Theme.Text;
            }

            NumericUpDown number = control as NumericUpDown;
            if (number != null)
            {
                number.BackColor = Theme.Input;
                number.ForeColor = Theme.Text;
            }

            if (control is TextBoxBase || control is ListView)
            {
                DarkScrollbars(control);
            }

            Panel scrollPanel = control as Panel;
            if (scrollPanel != null && scrollPanel.AutoScroll)
            {
                DarkScrollbars(scrollPanel);
                foreach (Control inner in scrollPanel.Controls)
                {
                    if (inner is ScrollBar)
                    {
                        DarkScrollbars(inner);
                    }
                }
            }

            control.Invalidate();
        }
    }
}
