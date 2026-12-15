using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;

namespace ZapAudit
{
    public enum ThemeMode
    {
        Dark,
        Light
    }

    /// <summary>
    /// Дизайн-система ZapAudit: тёмная и светлая палитры, единые шрифты и цвета
    /// рисков. Поля остаются статическими свойствами, поэтому страницы
    /// (MainForm.*) читают цвета как раньше. Переключение темы меняет палитру
    /// и через Ui.Retheme перекрашивает уже созданные контролы.
    /// </summary>
    public static class Theme
    {
        // Фон и поверхности
        private static Color _bg = Color.FromArgb(11, 17, 32);
        private static Color _card = Color.FromArgb(17, 26, 44);
        private static Color _cardAlt = Color.FromArgb(14, 23, 41);
        private static Color _input = Color.FromArgb(23, 35, 58);
        private static Color _text = Color.FromArgb(230, 237, 247);
        private static Color _muted = Color.FromArgb(148, 163, 184);
        private static Color _border = Color.FromArgb(36, 48, 72);
        private static Color _hover = Color.FromArgb(26, 37, 64);

        // Акцент
        private static Color _accent = Color.FromArgb(124, 108, 255);
        private static Color _accentHover = Color.FromArgb(154, 141, 255);
        private static Color _accentSoft = Color.FromArgb(34, 31, 74);

        // Сайдбар
        private static Color _sidebar = Color.FromArgb(8, 13, 24);
        private static Color _sidebarText = Color.FromArgb(167, 179, 201);
        private static Color _sidebarHover = Color.FromArgb(19, 29, 51);

        // Семантические цвета (риски и статусы)
        private static Color _green = Color.FromArgb(52, 211, 153);
        private static Color _amber = Color.FromArgb(251, 191, 36);
        private static Color _red = Color.FromArgb(248, 113, 113);
        private static Color _blue = Color.FromArgb(56, 189, 248);

        // Фоны уведомлений
        private static Color _dangerBg = Color.FromArgb(42, 22, 32);
        private static Color _warnBg = Color.FromArgb(42, 33, 19);
        private static Color _infoBg = Color.FromArgb(20, 28, 58);

        private static Dictionary<int, int> _remap = new Dictionary<int, int>();

        public static ThemeMode Mode { get; private set; }

        public static bool IsDark
        {
            get { return Mode == ThemeMode.Dark; }
        }

        public static Color Bg { get { return _bg; } }
        public static Color Card { get { return _card; } }
        public static Color CardAlt { get { return _cardAlt; } }
        public static Color Input { get { return _input; } }
        public static Color Text { get { return _text; } }
        public static Color Muted { get { return _muted; } }
        public static Color Border { get { return _border; } }
        public static Color Hover { get { return _hover; } }

        public static Color Accent { get { return _accent; } }
        public static Color AccentHover { get { return _accentHover; } }
        public static Color AccentSoft { get { return _accentSoft; } }

        public static Color Sidebar { get { return _sidebar; } }
        public static Color SidebarText { get { return _sidebarText; } }
        public static Color SidebarHover { get { return _sidebarHover; } }

        public static Color Green { get { return _green; } }
        public static Color Amber { get { return _amber; } }
        public static Color Red { get { return _red; } }
        public static Color Blue { get { return _blue; } }

        public static Color DangerBg { get { return _dangerBg; } }
        public static Color WarnBg { get { return _warnBg; } }
        public static Color InfoBg { get { return _infoBg; } }

        // Шрифты (размеры не меняются — только единая точка настройки)
        public static readonly Font Base = new Font("Segoe UI", 9F);
        public static readonly Font Nav = new Font("Segoe UI", 10F);
        public static readonly Font NavBold = new Font("Segoe UI Semibold", 10F);

        // Радиусы скругления
        public const int CardRadius = 10;
        public const int ButtonRadius = 6;

        /// <summary>
        /// Переключает палитру. Запоминает соответствие старых цветов новым,
        /// чтобы Ui.Retheme мог перекрасить уже созданные контролы без пересборки
        /// страниц и потери введённых данных.
        /// </summary>
        public static void SetMode(ThemeMode mode)
        {
            Color bg, card, cardAlt, input, text, muted, border, hover;
            Color accent, accentHover, accentSoft;
            Color sidebar, sidebarText, sidebarHover;
            Color green, amber, red, blue;
            Color dangerBg, warnBg, infoBg;

            if (mode == ThemeMode.Light)
            {
                bg = Color.FromArgb(242, 245, 250);
                card = Color.FromArgb(255, 255, 255);
                cardAlt = Color.FromArgb(247, 249, 252);
                input = Color.FromArgb(251, 252, 254);
                text = Color.FromArgb(16, 24, 40);
                muted = Color.FromArgb(102, 112, 133);
                border = Color.FromArgb(213, 220, 232);
                hover = Color.FromArgb(232, 238, 248);

                accent = Color.FromArgb(91, 75, 224);
                accentHover = Color.FromArgb(75, 59, 207);
                accentSoft = Color.FromArgb(234, 230, 255);

                sidebar = Color.FromArgb(250, 251, 254);
                sidebarText = Color.FromArgb(71, 84, 103);
                sidebarHover = Color.FromArgb(238, 242, 249);

                green = Color.FromArgb(6, 118, 71);
                amber = Color.FromArgb(181, 71, 8);
                red = Color.FromArgb(217, 45, 32);
                blue = Color.FromArgb(23, 92, 211);

                dangerBg = Color.FromArgb(254, 243, 242);
                warnBg = Color.FromArgb(255, 250, 235);
                infoBg = Color.FromArgb(239, 248, 255);
            }
            else
            {
                bg = Color.FromArgb(11, 17, 32);
                card = Color.FromArgb(17, 26, 44);
                cardAlt = Color.FromArgb(14, 23, 41);
                input = Color.FromArgb(23, 35, 58);
                text = Color.FromArgb(230, 237, 247);
                muted = Color.FromArgb(148, 163, 184);
                border = Color.FromArgb(36, 48, 72);
                hover = Color.FromArgb(26, 37, 64);

                accent = Color.FromArgb(124, 108, 255);
                accentHover = Color.FromArgb(154, 141, 255);
                accentSoft = Color.FromArgb(34, 31, 74);

                sidebar = Color.FromArgb(8, 13, 24);
                sidebarText = Color.FromArgb(167, 179, 201);
                sidebarHover = Color.FromArgb(19, 29, 51);

                green = Color.FromArgb(52, 211, 153);
                amber = Color.FromArgb(251, 191, 36);
                red = Color.FromArgb(248, 113, 113);
                blue = Color.FromArgb(56, 189, 248);

                dangerBg = Color.FromArgb(42, 22, 32);
                warnBg = Color.FromArgb(42, 33, 19);
                infoBg = Color.FromArgb(20, 28, 58);
            }

            Dictionary<int, int> map = new Dictionary<int, int>();
            AddMap(map, _bg, bg);
            AddMap(map, _card, card);
            AddMap(map, _cardAlt, cardAlt);
            AddMap(map, _input, input);
            AddMap(map, _text, text);
            AddMap(map, _muted, muted);
            AddMap(map, _border, border);
            AddMap(map, _hover, hover);
            AddMap(map, _accent, accent);
            AddMap(map, _accentHover, accentHover);
            AddMap(map, _accentSoft, accentSoft);
            AddMap(map, _sidebar, sidebar);
            AddMap(map, _sidebarText, sidebarText);
            AddMap(map, _sidebarHover, sidebarHover);
            AddMap(map, _green, green);
            AddMap(map, _amber, amber);
            AddMap(map, _red, red);
            AddMap(map, _blue, blue);
            AddMap(map, _dangerBg, dangerBg);
            AddMap(map, _warnBg, warnBg);
            AddMap(map, _infoBg, infoBg);
            _remap = map;

            _bg = bg;
            _card = card;
            _cardAlt = cardAlt;
            _input = input;
            _text = text;
            _muted = muted;
            _border = border;
            _hover = hover;
            _accent = accent;
            _accentHover = accentHover;
            _accentSoft = accentSoft;
            _sidebar = sidebar;
            _sidebarText = sidebarText;
            _sidebarHover = sidebarHover;
            _green = green;
            _amber = amber;
            _red = red;
            _blue = blue;
            _dangerBg = dangerBg;
            _warnBg = warnBg;
            _infoBg = infoBg;
            Mode = mode;
        }

        /// <summary>Переводит цвет старой палитры в цвет новой (для смены темы).</summary>
        public static Color RemapColor(Color color)
        {
            if (color.IsEmpty || color.A == 0)
            {
                return color;
            }

            int mapped;
            if (_remap.TryGetValue(color.ToArgb(), out mapped))
            {
                return Color.FromArgb(mapped);
            }
            return color;
        }

        private static void AddMap(Dictionary<int, int> map, Color from, Color to)
        {
            int key = from.ToArgb();
            if (!map.ContainsKey(key))
            {
                map[key] = to.ToArgb();
            }
        }

        public static Color RiskColor(Risk risk)
        {
            switch (risk)
            {
                case Risk.High: return Red;
                case Risk.Medium: return Amber;
                case Risk.Low: return Blue;
                default: return Muted;
            }
        }

        /// <summary>Путь скруглённого прямоугольника для карточек и кнопок.</summary>
        public static GraphicsPath RoundedRect(Rectangle rect, int radius)
        {
            GraphicsPath path = new GraphicsPath();
            int d = Math.Max(1, radius * 2);
            if (d >= rect.Width || d >= rect.Height)
            {
                path.AddRectangle(rect);
                return path;
            }
            path.AddArc(rect.X, rect.Y, d, d, 180, 90);
            path.AddArc(rect.Right - d, rect.Y, d, d, 270, 90);
            path.AddArc(rect.Right - d, rect.Bottom - d, d, d, 0, 90);
            path.AddArc(rect.X, rect.Bottom - d, d, d, 90, 90);
            path.CloseFigure();
            return path;
        }
    }
}
