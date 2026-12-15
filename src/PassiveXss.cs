using System;
using System.Collections.Generic;
using System.Net;
using System.Text;
using System.Threading;

namespace ZapAudit
{
    public sealed class PassiveXssResult
    {
        public int Urls;
        public int Reflections;
        public string Note;
        public List<Finding> Findings = new List<Finding>();
    }

    /// <summary>
    /// Пассивный XSS-сканер. Ничего не отправляет: берёт адреса в том виде, как их
    /// дал пользователь (и как их нашёл паук), запрашивает их обычным GET и смотрит,
    /// отражаются ли значения параметров в HTML без экранирования. Если в значении
    /// есть спецсимволы разметки, вывод определён однозначно; иначе находка
    /// помечается как сигнал и требует ручной проверки.
    /// </summary>
    public static class PassiveXss
    {
        public static PassiveXssResult Scan(string targetUrl, IList<string> discovered,
            int timeoutSeconds, int maxUrls, CancellationToken token, Action<string> log)
        {
            PassiveXssResult result = new PassiveXssResult();
            List<string> urls = BuildUrls(targetUrl, discovered, maxUrls);
            int failures = 0;

            foreach (string url in urls)
            {
                token.ThrowIfCancellationRequested();
                if (url.IndexOf('?') < 0)
                {
                    continue;
                }

                int status;
                string location;
                string headers;
                string body;
                string error;
                bool ok = HttpProbe.Send(url, Math.Max(3, timeoutSeconds) * 1000,
                    out status, out location, out headers, out body, out error);
                if (!ok || status <= 0)
                {
                    failures++;
                    if (log != null)
                    {
                        log("XSS: " + url + " — " + (error == "" ? "нет ответа" : error));
                    }
                    continue;
                }

                result.Urls++;
                List<Finding> found = AnalyzePage(url, headers, body);
                foreach (Finding finding in found)
                {
                    result.Findings.Add(finding);
                }
                result.Reflections += found.Count;
            }

            result.Note = "проверено URL: " + result.Urls + " · отражений: " + result.Reflections;
            if (failures > 0)
            {
                result.Note += " · без ответа: " + failures;
            }
            return result;
        }

        /// <summary>
        /// Чистый разбор одного ответа — без сети, поэтому используется и в самотесте.
        /// </summary>
        public static List<Finding> AnalyzePage(string url, string headers, string body)
        {
            List<Finding> findings = new List<Finding>();
            if (string.IsNullOrEmpty(body) || !PayloadProbeEngine.IsHtmlResponse(headers))
            {
                return findings;
            }

            foreach (KeyValuePair<string, string> pair in QueryPairs(url))
            {
                string param = pair.Key;
                string value = pair.Value;
                if (value == null || value.Length < 3)
                {
                    continue;
                }

                int index = body.IndexOf(value, StringComparison.OrdinalIgnoreCase);
                if (index < 0)
                {
                    continue;
                }

                // Значение уже экранировано на странице — отражение безопасно.
                // Для обычных слов кодирование ничего не меняет, поэтому проверяем,
                // что закодированная строка действительно отличается.
                string encoded = WebUtility.HtmlEncode(value);
                int encodedIndex = body.IndexOf(encoded, StringComparison.OrdinalIgnoreCase);
                bool hasMarkup = HasMarkup(value);
                if (!hasMarkup && encoded != value && encodedIndex >= 0)
                {
                    continue;
                }

                string context = ContextOf(body, index);
                Risk risk;
                string title;
                string description;
                if (hasMarkup)
                {
                    risk = Risk.Medium;
                    title = "Параметр " + param + " отражается без HTML-экранирования (XSS)";
                    description = "Значение параметра «" + Fmt.Clip(value, 60) +
                        "» вернулось в HTML буквально, вместе со спецсимволами разметки. " +
                        "Браузер интерпретирует такую строку как HTML, поэтому возможен XSS.";
                }
                else if (context == "script")
                {
                    risk = Risk.Low;
                    title = "Параметр " + param + " отражается внутри <script>";
                    description = "Значение параметра «" + Fmt.Clip(value, 60) +
                        "» попало внутрь блока script. Если страница не кодирует кавычки и " +
                        "скобки, значение можно использовать для внедрения JavaScript.";
                }
                else if (context == "tag")
                {
                    risk = Risk.Low;
                    title = "Параметр " + param + " отражается внутри HTML-тега";
                    description = "Значение параметра «" + Fmt.Clip(value, 60) +
                        "» попало внутрь тега (атрибут без кавычек или имя атрибута). " +
                        "Это потенциальная точка внедрения разметки.";
                }
                else
                {
                    risk = Risk.Info;
                    title = "Параметр " + param + " отражается в HTML";
                    description = "Значение параметра «" + Fmt.Clip(value, 60) +
                        "» найдено в теле ответа. Спецсимволов в значении нет, поэтому " +
                        "экранирование однозначно не проверить — это сигнал для ручной проверки.";
                }

                Finding finding = new Finding();
                finding.Key = "passive-xss-" + param.ToLowerInvariant();
                finding.Id = "passive-xss-" +
                    ((url + "|" + param).GetHashCode() & 0x7fffffff).ToString();
                finding.Title = title;
                finding.Risk = risk;
                finding.Confidence = "Низкая";
                finding.Url = url;
                finding.Method = "GET";
                finding.Param = param;
                finding.Attack = "Cross-site Scripting";
                finding.Source = "Пассивный XSS";
                finding.PluginId = "passive-xss";
                finding.CweId = "CWE-79";
                finding.Description = description;
                finding.Evidence = "HTTP 200 · контекст: " + ContextText(context) +
                    " · фрагмент: " + Snippet(body, index, value.Length);
                finding.Verify = "Откройте адрес в браузере и проверьте, как страница выводит " +
                    "значение. Для ручной проверки достаточно безобидной разметки вроде " +
                    "<b>test</b>: если она станет жирной, экранирования нет.";
                finding.Impact = "Кража cookie и токенов, действия от имени пользователя, " +
                    "подмена содержимого страницы.";
                finding.Fix = "Экранируйте вывод по контексту (HtmlEncode для HTML, " +
                    "JavaScript-строки — через JSON-кодирование) и не склеивайте HTML из ввода. " +
                    "Дополнительно помогает Content-Security-Policy.";
                finding.Solution = finding.Fix;
                finding.Links.Add("https://cwe.mitre.org/data/definitions/79.html");
                finding.Links.Add("https://owasp.org/www-community/attacks/xss/");
                finding.Urls.Add(url);
                findings.Add(finding);
            }

            return findings;
        }

        /// <summary>Параметры запроса в декодированном виде, в порядке появления.</summary>
        public static List<KeyValuePair<string, string>> QueryPairs(string url)
        {
            List<KeyValuePair<string, string>> pairs = new List<KeyValuePair<string, string>>();
            try
            {
                Uri uri = new Uri(url);
                string query = uri.Query.TrimStart('?');
                foreach (string piece in query.Split('&'))
                {
                    if (piece.Length == 0)
                    {
                        continue;
                    }
                    int eq = piece.IndexOf('=');
                    string name = eq < 0 ? piece : piece.Substring(0, eq);
                    string value = eq < 0 ? "" : piece.Substring(eq + 1);
                    name = Decode(name);
                    value = Decode(value);
                    if (name.Length > 0)
                    {
                        pairs.Add(new KeyValuePair<string, string>(name, value));
                    }
                }
            }
            catch
            {
                // Некорректный URL — просто нет параметров.
            }
            return pairs;
        }

        /// <summary>
        /// Где именно находится отражение: text, tag (внутри тега) или script.
        /// </summary>
        public static string ContextOf(string body, int index)
        {
            if (string.IsNullOrEmpty(body) || index <= 0 || index >= body.Length)
            {
                return "text";
            }

            int scriptOpen = LastIndexOf(body, "<script", index);
            int scriptClose = LastIndexOf(body, "</script", index);
            if (scriptOpen >= 0 && scriptOpen > scriptClose)
            {
                return "script";
            }

            int tagOpen = body.LastIndexOf('<', index - 1);
            int tagClose = body.LastIndexOf('>', index - 1);
            if (tagOpen > tagClose)
            {
                return "tag";
            }
            return "text";
        }

        /// <summary>Есть ли в значении символы, которые браузер трактует как разметку.</summary>
        public static bool HasMarkup(string value)
        {
            if (string.IsNullOrEmpty(value))
            {
                return false;
            }
            return value.IndexOf('<') >= 0 || value.IndexOf('>') >= 0 ||
                   value.IndexOf('"') >= 0 || value.IndexOf('\'') >= 0 ||
                   value.IndexOf('`') >= 0;
        }

        private static List<string> BuildUrls(string targetUrl, IList<string> discovered, int maxUrls)
        {
            List<string> urls = new List<string>();
            string host = "";
            try
            {
                host = new Uri(targetUrl).Host;
            }
            catch { }

            AddUrl(urls, targetUrl, host);
            if (discovered != null)
            {
                foreach (string url in discovered)
                {
                    if (urls.Count >= Math.Max(1, maxUrls))
                    {
                        break;
                    }
                    AddUrl(urls, url, host);
                }
            }
            return urls;
        }

        private static void AddUrl(List<string> urls, string url, string host)
        {
            if (string.IsNullOrEmpty(url) || url.IndexOf('?') < 0 || urls.Contains(url))
            {
                return;
            }
            try
            {
                Uri uri = new Uri(url);
                if (!string.Equals(uri.Host, host, StringComparison.OrdinalIgnoreCase))
                {
                    return;
                }
                if (uri.Scheme != "http" && uri.Scheme != "https")
                {
                    return;
                }
            }
            catch
            {
                return;
            }
            urls.Add(url);
        }

        private static string Decode(string value)
        {
            try
            {
                return Uri.UnescapeDataString(value.Replace("+", " "));
            }
            catch
            {
                return value;
            }
        }

        private static int LastIndexOf(string body, string needle, int limit)
        {
            if (limit <= 0)
            {
                return -1;
            }
            return body.LastIndexOf(needle, Math.Min(limit, body.Length - 1),
                StringComparison.OrdinalIgnoreCase);
        }

        private static string ContextText(string context)
        {
            if (context == "script")
            {
                return "внутри <script>";
            }
            if (context == "tag")
            {
                return "внутри тега";
            }
            return "текст страницы";
        }

        private static string Snippet(string body, int index, int length)
        {
            int start = Math.Max(0, index - 30);
            int end = Math.Min(body.Length, index + length + 30);
            StringBuilder sb = new StringBuilder();
            for (int i = start; i < end; i++)
            {
                char c = body[i];
                if (c == '\r' || c == '\n' || c == '\t')
                {
                    sb.Append(' ');
                }
                else
                {
                    sb.Append(c);
                }
            }
            return Fmt.Clip(sb.ToString(), 160);
        }
    }
}
