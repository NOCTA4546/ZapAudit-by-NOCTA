using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace ZapAudit
{
    /// <summary>
    /// Разбор списка сайтов из файла. Поддерживаются Excel (.xlsx/.xls),
    /// Word (.docx/.doc), TXT/CSV/TSV и обычный текст. Строки вида
    /// <c>edo.adm.uz</c> нормализуются в <c>https://edo.adm.uz/</c>.
    /// Дубли удаляются, мусорные строки и имена файлов отбрасываются.
    /// </summary>
    public static class BatchParser
    {
        private static readonly Regex CandidateRegex = new Regex(
            @"(?<![A-Za-z0-9_@.\-])(?:(?:https?://)[^\s""'<>;,]+|(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}(?::\d{1,5})?(?:/[^\s""'<>;,]*)?|(?:localhost|(?:\d{1,3}\.){3}\d{1,3})(?::\d{1,5})?(?:/[^\s""'<>;,]*)?)",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private static readonly Regex CellRegex = new Regex(
            @"<c\b[^>]*>.*?</c>", RegexOptions.Singleline | RegexOptions.IgnoreCase);

        private static readonly Regex TagRegex = new Regex(
            @"<[^>]+>", RegexOptions.Singleline);

        private static readonly Regex TextNodeRegex = new Regex(
            @"<t\b[^>]*>(.*?)</t>", RegexOptions.Singleline | RegexOptions.IgnoreCase);

        private static readonly HashSet<string> FileExtensions = new HashSet<string>(
            new string[]
            {
                "png", "jpg", "jpeg", "gif", "bmp", "webp", "svg", "ico", "tif", "tiff",
                "css", "js", "jsx", "tsx", "map",
                "exe", "dll", "msi", "bat", "cmd", "ps1", "vbs",
                "zip", "rar", "7z", "gz", "tar", "iso",
                "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf", "odt", "ods",
                "txt", "csv", "tsv", "json", "xml", "html", "htm", "php", "asp", "aspx", "jsp",
                "mp3", "mp4", "avi", "mov", "wav", "mkv", "flv",
                "woff", "woff2", "ttf", "eot", "otf",
                "log", "ini", "cfg", "conf", "yml", "yaml", "sql", "bak", "tmp", "dat", "bin", "apk"
            },
            StringComparer.OrdinalIgnoreCase);

        /// <summary>Разбирает файл, выбирая способ чтения по расширению.</summary>
        public static BatchParseResult ParseFile(string path)
        {
            BatchParseResult result = new BatchParseResult();
            result.Source = path == null ? "" : path;

            if (string.IsNullOrEmpty(path) || !File.Exists(path))
            {
                result.Note = "Файл не найден.";
                return result;
            }

            string extension = Path.GetExtension(path).ToLowerInvariant();
            try
            {
                if (extension == ".xlsx" || extension == ".xlsm" || extension == ".xltx")
                {
                    result.Format = "Excel";
                    ParseXlsx(path, result);
                }
                else if (extension == ".docx" || extension == ".docm" || extension == ".dotx")
                {
                    result.Format = "Word";
                    ParseDocx(path, result);
                }
                else if (extension == ".xls" || extension == ".doc" || extension == ".ppt" ||
                         extension == ".pps" || extension == ".msg")
                {
                    result.Format = "двоичный Office";
                    ParseBinary(path, result);
                }
                else if (extension == ".txt" || extension == ".csv" || extension == ".tsv" ||
                         extension == ".list" || extension == ".lst" || extension == ".md" ||
                         extension == ".json" || extension == ".xml" || extension == ".html" ||
                         extension == ".htm" || extension == ".rtf")
                {
                    result.Format = extension == ".csv" || extension == ".tsv"
                        ? "текст/CSV" : "текст";
                    AddText(result, ReadTextFile(path), "");
                }
                else
                {
                    // Неизвестное расширение: если файл похож на текст — читаем как текст,
                    // иначе вытаскиваем строки из двоичных данных.
                    byte[] bytes = File.ReadAllBytes(path);
                    if (LooksLikeText(bytes))
                    {
                        result.Format = "текст";
                        AddText(result, DecodeText(bytes), "");
                    }
                    else
                    {
                        result.Format = "двоичные строки";
                        AddText(result, ExtractBinaryStrings(bytes), "");
                    }
                }
            }
            catch (Exception ex)
            {
                result.Note = "Не удалось прочитать файл: " + ex.Message;
                Trace.Write("Batch parse failed: " + ex);
            }

            Finish(result);
            return result;
        }

        /// <summary>Разбирает вставленный текст (по строкам, через запятую/точку с запятой).</summary>
        public static BatchParseResult ParseText(string text)
        {
            BatchParseResult result = new BatchParseResult();
            result.Format = "текст";
            AddText(result, text, "");
            Finish(result);
            return result;
        }

        /// <summary>Нормализует одну строку списка: edo.adm.uz → https://edo.adm.uz/.</summary>
        public static bool TryNormalizeEntry(string input, out string url, out string error)
        {
            return TryNormalizeToken(input, out url, out error);
        }

        /// <summary>Извлекает все адреса из произвольной строки (текст, CSV, ячейка Excel).</summary>
        public static List<string> Extract(string text)
        {
            List<string> list = new List<string>();
            if (string.IsNullOrEmpty(text))
            {
                return list;
            }

            foreach (Match match in CandidateRegex.Matches(text))
            {
                string url;
                string error;
                if (TryNormalizeToken(match.Value, out url, out error))
                {
                    if (!list.Contains(url))
                    {
                        list.Add(url);
                    }
                }
            }
            return list;
        }

        private static bool TryNormalizeToken(string raw, out string url, out string error)
        {
            url = "";
            error = "";

            string token = CleanToken(raw);
            if (token == "")
            {
                error = "пустая строка";
                return false;
            }

            if (token.StartsWith("#", StringComparison.Ordinal) ||
                token.StartsWith("//", StringComparison.Ordinal))
            {
                // Это комментарий; protocol-relative адрес тоже поддерживаем.
                if (token.StartsWith("//", StringComparison.Ordinal) && token.Length > 2)
                {
                    token = "https:" + token;
                }
                else
                {
                    error = "комментарий";
                    return false;
                }
            }

            // Маркер списка: «- », «• », «1. », «2) ». После цифрового маркера
            // обязателен пробел, иначе от IPv4 вида 127.0.0.1 отрежется первый октет.
            token = Regex.Replace(token, @"^\s*(?:[-–—•*]+\s*|\d{1,4}[.)]\s+)", "");
            token = CleanToken(token);
            if (token == "")
            {
                error = "пустая строка";
                return false;
            }

            if (token.IndexOf(' ') >= 0 || token.IndexOf('\t') >= 0)
            {
                string[] parts = token.Split(new char[] { ' ', '\t' },
                    StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length == 0)
                {
                    error = "пустая строка";
                    return false;
                }
                token = parts[0];
            }

            if (token.IndexOf("://", StringComparison.Ordinal) < 0 && token.IndexOf('@') >= 0)
            {
                error = "похоже на адрес электронной почты";
                return false;
            }

            if (!UrlTools.TryNormalize(token, out url, out error))
            {
                return false;
            }

            Uri uri;
            if (!Uri.TryCreate(url, UriKind.Absolute, out uri))
            {
                error = "не удалось разобрать адрес";
                return false;
            }

            string host = uri.Host;
            if (host == "localhost" || IsIp(host))
            {
                return true;
            }

            if (host.IndexOf('.') < 0)
            {
                error = "в адресе нет домена";
                url = "";
                return false;
            }

            string extension = host.Substring(host.LastIndexOf('.') + 1).ToLowerInvariant();
            if (extension.Length < 2 || FileExtensions.Contains(extension))
            {
                error = "похоже на имя файла, а не на сайт";
                url = "";
                return false;
            }

            return true;
        }

        private static string CleanToken(string value)
        {
            if (value == null)
            {
                return "";
            }

            string token = value.Trim();
            token = token.Trim('"', '\'', '«', '»', '<', '>', '(', ')', '[', ']', '{', '}', '`');
            while (token.Length > 0 && ".,;!?…".IndexOf(token[token.Length - 1]) >= 0)
            {
                token = token.Substring(0, token.Length - 1);
            }
            return token.Trim();
        }

        private static bool IsIp(string host)
        {
            IPAddress address;
            return IPAddress.TryParse(host, out address);
        }

        private static bool LooksLikeText(byte[] bytes)
        {
            int limit = Math.Min(bytes.Length, 4096);
            int control = 0;
            for (int i = 0; i < limit; i++)
            {
                byte value = bytes[i];
                if (value == 0)
                {
                    return false;
                }
                if (value < 9 || (value > 13 && value < 32))
                {
                    control++;
                }
            }
            return control * 100 <= Math.Max(1, limit) * 2;
        }

        private static void AddText(BatchParseResult result, string text, string sourcePrefix)
        {
            if (text == null)
            {
                return;
            }

            string[] lines = text.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n');
            for (int i = 0; i < lines.Length; i++)
            {
                string line = lines[i];
                result.TotalLines++;

                string trimmed = line.Trim();
                if (trimmed.Length == 0)
                {
                    continue;
                }
                if (trimmed.StartsWith("#", StringComparison.Ordinal) ||
                    trimmed.StartsWith("//", StringComparison.Ordinal))
                {
                    continue;
                }

                List<string> urls = Extract(line);
                if (urls.Count == 0)
                {
                    result.RejectedCount++;
                    if (result.Rejected.Count < 12 && trimmed.Length <= 160)
                    {
                        result.Rejected.Add(Fmt.Clip(trimmed, 120));
                    }
                    continue;
                }

                string source = sourcePrefix == ""
                    ? "строка " + (i + 1).ToString(CultureInfo.InvariantCulture)
                    : sourcePrefix + ", строка " + (i + 1).ToString(CultureInfo.InvariantCulture);
                foreach (string url in urls)
                {
                    AddEntry(result, url, source);
                }
            }
        }

        private static void AddEntry(BatchParseResult result, string url, string source)
        {
            foreach (BatchEntry entry in result.Entries)
            {
                if (string.Equals(entry.Url, url, StringComparison.OrdinalIgnoreCase))
                {
                    result.Duplicates++;
                    return;
                }
            }

            BatchEntry added = new BatchEntry();
            added.Input = url;
            added.Url = url;
            added.Source = source;
            result.Entries.Add(added);
        }

        private static void Finish(BatchParseResult result)
        {
            if (!string.IsNullOrEmpty(result.Note) && result.Note.StartsWith("Не удалось", StringComparison.Ordinal))
            {
                return;
            }

            StringBuilder note = new StringBuilder();
            note.Append("распознано ").Append(result.Entries.Count).Append(" адрес(ов)");
            if (result.Duplicates > 0)
            {
                note.Append(", дублей ").Append(result.Duplicates);
            }
            if (result.RejectedCount > 0)
            {
                note.Append(", пропущено строк ").Append(result.RejectedCount);
            }
            result.Note = note.ToString();
        }

        private static void ParseXlsx(string path, BatchParseResult result)
        {
            using (ZipArchive zip = ZipFile.OpenRead(path))
            {
                List<string> shared = ReadSharedStrings(zip);
                Dictionary<string, string> names = ReadSheetNames(zip);
                List<ZipArchiveEntry> sheets = new List<ZipArchiveEntry>();
                foreach (ZipArchiveEntry entry in zip.Entries)
                {
                    if (entry.FullName.StartsWith("xl/worksheets/sheet", StringComparison.OrdinalIgnoreCase) &&
                        entry.FullName.EndsWith(".xml", StringComparison.OrdinalIgnoreCase))
                    {
                        sheets.Add(entry);
                    }
                }
                sheets.Sort(delegate(ZipArchiveEntry a, ZipArchiveEntry b)
                {
                    return string.Compare(a.FullName, b.FullName, StringComparison.OrdinalIgnoreCase);
                });

                int index = 0;
                foreach (ZipArchiveEntry sheet in sheets)
                {
                    index++;
                    string sheetName;
                    if (!names.TryGetValue(sheet.FullName.ToLowerInvariant(), out sheetName) ||
                        string.IsNullOrEmpty(sheetName))
                    {
                        sheetName = "Лист " + index;
                    }

                    string xml = ReadEntryText(sheet);
                    foreach (Match cell in CellRegex.Matches(xml))
                    {
                        string tag = cell.Value;
                        Match open = Regex.Match(tag, @"^<c\b[^>]*>", RegexOptions.IgnoreCase);
                        string attributes = open.Success ? open.Value : "";
                        int row = RowNumber(attributes);
                        string text = CellText(tag, attributes, shared);
                        if (string.IsNullOrEmpty(text))
                        {
                            continue;
                        }

                        string source = "лист «" + sheetName + "», строка " +
                            (row > 0 ? row.ToString(CultureInfo.InvariantCulture) : "?");
                        foreach (string url in Extract(text))
                        {
                            AddEntry(result, url, source);
                        }
                    }
                }
            }
        }

        private static List<string> ReadSharedStrings(ZipArchive zip)
        {
            List<string> values = new List<string>();
            ZipArchiveEntry entry = zip.GetEntry("xl/sharedStrings.xml");
            if (entry == null)
            {
                return values;
            }

            string xml = ReadEntryText(entry);
            foreach (Match item in Regex.Matches(xml, @"<si\b[^>]*>(.*?)</si>",
                RegexOptions.Singleline | RegexOptions.IgnoreCase))
            {
                StringBuilder text = new StringBuilder();
                foreach (Match node in TextNodeRegex.Matches(item.Groups[1].Value))
                {
                    text.Append(XmlDecode(node.Groups[1].Value));
                }
                values.Add(text.ToString());
            }
            return values;
        }

        private static Dictionary<string, string> ReadSheetNames(ZipArchive zip)
        {
            Dictionary<string, string> names = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            ZipArchiveEntry workbook = zip.GetEntry("xl/workbook.xml");
            ZipArchiveEntry rels = zip.GetEntry("xl/_rels/workbook.xml.rels");
            if (workbook == null || rels == null)
            {
                return names;
            }

            Dictionary<string, string> targets = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            string relsXml = ReadEntryText(rels);
            foreach (Match relation in Regex.Matches(relsXml, @"<Relationship\b[^>]*>",
                RegexOptions.IgnoreCase))
            {
                string id = Attribute(relation.Value, "Id");
                string target = Attribute(relation.Value, "Target");
                if (id != "" && target != "")
                {
                    target = target.Replace('\\', '/').TrimStart('/');
                    if (!target.StartsWith("xl/", StringComparison.OrdinalIgnoreCase))
                    {
                        target = "xl/" + target;
                    }
                    targets[id] = target;
                }
            }

            string workbookXml = ReadEntryText(workbook);
            foreach (Match sheet in Regex.Matches(workbookXml, @"<sheet\b[^>]*>",
                RegexOptions.IgnoreCase))
            {
                string name = Attribute(sheet.Value, "name");
                string rid = Attribute(sheet.Value, "r:id");
                if (name == "" || rid == "")
                {
                    continue;
                }
                string target;
                if (targets.TryGetValue(rid, out target))
                {
                    names[target.ToLowerInvariant()] = XmlDecode(name);
                }
            }
            return names;
        }

        private static string CellText(string tag, string attributes, List<string> shared)
        {
            string type = Attribute(attributes, "t");
            if (string.Equals(type, "inlineStr", StringComparison.OrdinalIgnoreCase))
            {
                StringBuilder inline = new StringBuilder();
                foreach (Match node in TextNodeRegex.Matches(tag))
                {
                    inline.Append(XmlDecode(node.Groups[1].Value));
                }
                return inline.ToString();
            }

            Match value = Regex.Match(tag, @"<v\b[^>]*>(.*?)</v>",
                RegexOptions.Singleline | RegexOptions.IgnoreCase);
            if (!value.Success)
            {
                return "";
            }

            string raw = XmlDecode(value.Groups[1].Value);
            if (string.Equals(type, "s", StringComparison.OrdinalIgnoreCase))
            {
                int index;
                if (int.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out index) &&
                    index >= 0 && index < shared.Count)
                {
                    return shared[index];
                }
                return "";
            }

            if (string.Equals(type, "str", StringComparison.OrdinalIgnoreCase))
            {
                return raw;
            }

            return "";
        }

        private static int RowNumber(string attributes)
        {
            Match match = Regex.Match(attributes, @"\br=""([A-Z]+)(\d+)""", RegexOptions.IgnoreCase);
            if (match.Success)
            {
                int row;
                if (int.TryParse(match.Groups[2].Value, NumberStyles.Integer,
                    CultureInfo.InvariantCulture, out row))
                {
                    return row;
                }
            }
            return 0;
        }

        private static string Attribute(string tag, string name)
        {
            Match match = Regex.Match(tag, "\\b" + Regex.Escape(name) + "=\"([^\"]*)\"",
                RegexOptions.IgnoreCase);
            return match.Success ? match.Groups[1].Value : "";
        }

        private static void ParseDocx(string path, BatchParseResult result)
        {
            using (ZipArchive zip = ZipFile.OpenRead(path))
            {
                ZipArchiveEntry document = zip.GetEntry("word/document.xml");
                if (document == null)
                {
                    result.Note = "В документе Word не найден word/document.xml.";
                    return;
                }

                AddText(result, DocxText(ReadEntryText(document)), "Word");
            }
        }

        private static string DocxText(string xml)
        {
            string text = Regex.Replace(xml, @"</w:p\s*>", "\n", RegexOptions.IgnoreCase);
            text = Regex.Replace(text, @"</w:tc\s*>", "\t", RegexOptions.IgnoreCase);
            text = Regex.Replace(text, @"<w:tab\s*/>", "\t", RegexOptions.IgnoreCase);
            text = Regex.Replace(text, @"<w:br\s*/>", "\n", RegexOptions.IgnoreCase);
            text = TagRegex.Replace(text, "");
            return XmlDecode(text);
        }

        private static void ParseBinary(string path, BatchParseResult result)
        {
            byte[] bytes = File.ReadAllBytes(path);
            AddText(result, ExtractBinaryStrings(bytes), "");
        }

        private static string ExtractBinaryStrings(byte[] data)
        {
            StringBuilder text = new StringBuilder();
            int limit = Math.Min(data.Length, 8 * 1024 * 1024);

            // UTF-16LE: в .doc/.xls строки обычно хранятся в кодировке UTF-16.
            for (int shift = 0; shift < 2; shift++)
            {
                StringBuilder run = new StringBuilder();
                for (int i = shift; i + 1 < limit; i += 2)
                {
                    char value = (char)(data[i] | (data[i + 1] << 8));
                    if (IsReadable(value))
                    {
                        run.Append(value);
                    }
                    else
                    {
                        if (run.Length >= 3)
                        {
                            text.AppendLine(run.ToString());
                        }
                        run.Length = 0;
                    }
                }
                if (run.Length >= 3)
                {
                    text.AppendLine(run.ToString());
                }
            }

            // ASCII/ANSI: домены и пути в старых файлах.
            StringBuilder ascii = new StringBuilder();
            for (int i = 0; i < limit; i++)
            {
                byte value = data[i];
                if (value >= 32 && value < 127)
                {
                    ascii.Append((char)value);
                }
                else
                {
                    if (ascii.Length >= 4)
                    {
                        text.AppendLine(ascii.ToString());
                    }
                    ascii.Length = 0;
                }
            }
            if (ascii.Length >= 4)
            {
                text.AppendLine(ascii.ToString());
            }

            return text.ToString();
        }

        private static bool IsReadable(char value)
        {
            // Только «настоящие» печатные символы: ASCII, кириллица, латиница
            // с диакритикой и типографские знаки. Иначе шум двоичных файлов
            // склеивается с адресом и превращается в мусорный URL.
            if (value >= 32 && value <= 126)
            {
                return true;
            }
            if (value >= 0x00A0 && value <= 0x00FF)
            {
                return true;
            }
            if (value >= 0x0400 && value <= 0x04FF)
            {
                return true;
            }
            if (value >= 0x2010 && value <= 0x203A)
            {
                return true;
            }
            return value == 0x2116 || value == 0x20AC;
        }

        private static string ReadEntryText(ZipArchiveEntry entry)
        {
            using (Stream stream = entry.Open())
            using (StreamReader reader = new StreamReader(stream, Encoding.UTF8, true))
            {
                return reader.ReadToEnd();
            }
        }

        private static string ReadTextFile(string path)
        {
            return DecodeText(File.ReadAllBytes(path));
        }

        private static string DecodeText(byte[] bytes)
        {
            if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
            {
                return Encoding.UTF8.GetString(bytes, 3, bytes.Length - 3);
            }
            if (bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
            {
                return Encoding.Unicode.GetString(bytes, 2, bytes.Length - 2);
            }
            if (bytes.Length >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF)
            {
                return Encoding.BigEndianUnicode.GetString(bytes, 2, bytes.Length - 2);
            }

            try
            {
                UTF8Encoding strict = new UTF8Encoding(false, true);
                return strict.GetString(bytes);
            }
            catch
            {
                try
                {
                    return Encoding.GetEncoding(1251).GetString(bytes);
                }
                catch
                {
                    return Encoding.Default.GetString(bytes);
                }
            }
        }

        private static string XmlDecode(string value)
        {
            if (string.IsNullOrEmpty(value))
            {
                return "";
            }
            try
            {
                return WebUtility.HtmlDecode(value);
            }
            catch
            {
                return value;
            }
        }
    }

    public sealed class BatchParseResult
    {
        public string Source = "";
        public string Format = "";
        public string Note = "";
        public int TotalLines;
        public int Duplicates;
        public int RejectedCount;
        public List<string> Rejected = new List<string>();
        public List<BatchEntry> Entries = new List<BatchEntry>();
    }

    public sealed class BatchProgress
    {
        public int Index;
        public int Total;
        public string Url;
        public string Stage;
        public int Percent;
        public string Message;
        public bool Done;
    }

    public sealed class BatchSiteProgress : IProgress<AuditProgress>
    {
        private readonly IProgress<BatchProgress> _outer;
        private readonly int _index;
        private readonly int _total;
        private readonly string _url;

        public BatchSiteProgress(IProgress<BatchProgress> outer, int index, int total, string url)
        {
            _outer = outer;
            _index = index;
            _total = Math.Max(1, total);
            _url = url;
        }

        public void Report(AuditProgress value)
        {
            if (_outer == null || value == null)
            {
                return;
            }

            int inner = Math.Max(0, Math.Min(100, value.Percent));
            BatchProgress progress = new BatchProgress();
            progress.Index = _index;
            progress.Total = _total;
            progress.Url = _url;
            progress.Stage = value.Stage;
            progress.Percent = (int)Math.Round((_index * 100.0 + inner) / _total);
            progress.Message = value.Message;
            progress.Done = false;
            _outer.Report(progress);
        }
    }

    /// <summary>
    /// Последовательный запуск проверки для списка сайтов. Ошибка одного сайта
    /// не прерывает остальные: элемент получает статус error, пакет продолжается.
    /// </summary>
    public static class BatchRunner
    {
        public static BatchResult Run(List<BatchEntry> entries, ScanOptions template,
            string source, IProgress<BatchProgress> progress, CancellationToken token,
            Action<string> log)
        {
            BatchResult batch = new BatchResult();
            batch.Source = source == null ? "" : source;
            batch.Format = "";
            batch.ActiveScan = template.Active;
            batch.Started = DateTime.Now;

            if (entries == null)
            {
                entries = new List<BatchEntry>();
            }

            for (int i = 0; i < entries.Count; i++)
            {
                BatchItem item = new BatchItem();
                item.Input = entries[i].Input;
                item.Url = entries[i].Url;
                item.Source = entries[i].Source;
                item.Order = i;
                item.Status = "pending";
                batch.Items.Add(item);
            }

            int total = batch.Items.Count;
            for (int i = 0; i < total; i++)
            {
                if (token.IsCancellationRequested)
                {
                    MarkCancelled(batch, i, "Не запускалась: проверка отменена.");
                    batch.Error = "Проверка отменена пользователем.";
                    break;
                }

                BatchItem item = batch.Items[i];
                item.Started = DateTime.Now;
                item.Status = "running";

                if (progress != null)
                {
                    BatchProgress start = new BatchProgress();
                    start.Index = i;
                    start.Total = total;
                    start.Url = item.Url;
                    start.Stage = "Подготовка";
                    start.Percent = (int)Math.Round(i * 100.0 / Math.Max(1, total));
                    start.Message = "Сайт " + (i + 1) + " из " + total;
                    start.Done = false;
                    progress.Report(start);
                }

                if (log != null)
                {
                    log("Пакет: " + (i + 1) + "/" + total + " — " + item.Url);
                }

                try
                {
                    ScanOptions options = template.Copy();
                    options.Url = item.Url;
                    AuditEngine engine = new AuditEngine();
                    item.Result = engine.Run(options,
                        new BatchSiteProgress(progress, i, total, item.Url), token, log);

                    if (item.Result != null && !string.IsNullOrEmpty(item.Result.Error) &&
                        item.Result.Findings.Count == 0)
                    {
                        item.Status = "error";
                        item.Error = item.Result.Error;
                    }
                    else
                    {
                        item.Status = "ok";
                    }
                }
                catch (OperationCanceledException)
                {
                    item.Status = "cancelled";
                    item.Error = "Проверка отменена.";
                    item.Finished = DateTime.Now;
                    MarkCancelled(batch, i + 1, "Не запускалась: проверка отменена.");
                    batch.Error = "Проверка отменена пользователем.";
                    break;
                }
                catch (Exception ex)
                {
                    item.Status = "error";
                    item.Error = ex.Message;
                    Trace.Write("Batch site failed: " + item.Url + " " + ex);
                    if (log != null)
                    {
                        log("Ошибка " + item.Url + ": " + ex.Message);
                    }
                }
                finally
                {
                    if (item.Finished == DateTime.MinValue)
                    {
                        item.Finished = DateTime.Now;
                    }
                }

                if (progress != null)
                {
                    BatchProgress done = new BatchProgress();
                    done.Index = i;
                    done.Total = total;
                    done.Url = item.Url;
                    done.Stage = "Готово";
                    done.Percent = (int)Math.Round((i + 1) * 100.0 / Math.Max(1, total));
                    done.Done = true;
                    done.Message = Summary(item);
                    progress.Report(done);
                }
            }

            batch.Finished = DateTime.Now;
            return batch;
        }

        private static void MarkCancelled(BatchResult batch, int from, string error)
        {
            for (int i = Math.Max(0, from); i < batch.Items.Count; i++)
            {
                BatchItem item = batch.Items[i];
                if (item.Status == "pending")
                {
                    item.Status = "cancelled";
                    item.Error = error;
                    item.Finished = DateTime.Now;
                }
            }
        }

        private static string Summary(BatchItem item)
        {
            if (item.Status == "ok")
            {
                string text = "риск " + item.RiskShort + " · находок " + item.FindingsCount;
                if (!string.IsNullOrEmpty(item.Result == null ? "" : item.Result.Error))
                {
                    text += " · " + Fmt.Clip(item.Result.Error, 80);
                }
                return text;
            }
            if (item.Status == "cancelled")
            {
                return "отменено";
            }
            return "ошибка: " + Fmt.Clip(item.Error, 90);
        }
    }
}
