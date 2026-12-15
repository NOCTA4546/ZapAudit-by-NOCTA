using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace ZapAudit
{
    public static class UrlTools
    {
        public static bool TryNormalize(string input, out string url, out string error)
        {
            url = "";
            error = "";

            if (string.IsNullOrEmpty(input) || input.Trim().Length == 0)
            {
                error = "Введите адрес сайта или сервиса.";
                return false;
            }

            string text = input.Trim();
            bool hasScheme = text.IndexOf("://", StringComparison.Ordinal) > 0;
            if (hasScheme)
            {
                if (!text.StartsWith("http://", StringComparison.OrdinalIgnoreCase) &&
                    !text.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                {
                    error = "Поддерживаются только http:// и https://.";
                    return false;
                }
            }
            else
            {
                text = "https://" + text;
            }

            Uri uri;
            if (!Uri.TryCreate(text, UriKind.Absolute, out uri))
            {
                error = "Не удалось разобрать адрес. Пример: https://example.com";
                return false;
            }

            if (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps)
            {
                error = "Поддерживаются только http:// и https://.";
                return false;
            }

            if (string.IsNullOrEmpty(uri.Host))
            {
                error = "В адресе нет имени хоста.";
                return false;
            }

            if (!string.IsNullOrEmpty(uri.UserInfo))
            {
                error = "Не указывайте логин и пароль в URL. Для закрытых разделов используйте отдельный вход в браузере.";
                return false;
            }

            UriBuilder builder = new UriBuilder(uri);
            builder.Fragment = "";
            url = builder.Uri.AbsoluteUri;
            return true;
        }

        public static string HostOf(string url)
        {
            Uri uri;
            if (Uri.TryCreate(url, UriKind.Absolute, out uri))
            {
                return uri.Host;
            }
            return url;
        }

        public static string RootOf(string url)
        {
            Uri uri;
            if (Uri.TryCreate(url, UriKind.Absolute, out uri))
            {
                return uri.Scheme + "://" + uri.Host + (uri.IsDefaultPort ? "" : ":" + uri.Port) + "/";
            }
            return url;
        }

        public static string EscapeRegex(string value)
        {
            return Regex.Escape(value);
        }

        public static bool IsPrivate(string address)
        {
            IPAddress ip;
            if (!IPAddress.TryParse(address, out ip))
            {
                return false;
            }

            if (IPAddress.IsLoopback(ip))
            {
                return true;
            }

            byte[] bytes = ip.GetAddressBytes();
            if (ip.AddressFamily == AddressFamily.InterNetwork && bytes.Length == 4)
            {
                if (bytes[0] == 10) return true;
                if (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) return true;
                if (bytes[0] == 192 && bytes[1] == 168) return true;
                if (bytes[0] == 169 && bytes[1] == 254) return true;
                if (bytes[0] == 127) return true;
            }
            else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                if (ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal) return true;
                if (bytes.Length > 0 && (bytes[0] & 0xFE) == 0xFC) return true;
            }
            return false;
        }
    }

    public static class GeoLookup
    {
        public static IpDetails Lookup(string address, bool enabled)
        {
            IpDetails details = new IpDetails();
            details.Address = address;

            try
            {
                details.Reverse = Dns.GetHostEntry(address).HostName;
            }
            catch { }

            if (!enabled || UrlTools.IsPrivate(address))
            {
                if (UrlTools.IsPrivate(address))
                {
                    details.Note = "локальный или частный адрес";
                }
                return details;
            }

            string json = HttpUtil.GetText("https://ipwho.is/" + Uri.EscapeDataString(address), 7000, null);
            if (!string.IsNullOrEmpty(json))
            {
                try
                {
                    Dictionary<string, object> obj = Json.Object(Json.Parse(json));
                    if (obj != null && Json.Bool(obj, "success"))
                    {
                        details.Country = Json.Str(obj, "country");
                        details.City = Json.Str(obj, "city");
                        Dictionary<string, object> connection = Json.Object(
                            obj.ContainsKey("connection") ? obj["connection"] : null);
                        if (connection != null)
                        {
                            details.Org = Json.Str(connection, "org");
                            details.Asn = Json.Str(connection, "asn") == "" ? "" :
                                "AS" + Json.Str(connection, "asn");
                            if (details.Provider == "")
                            {
                                details.Provider = Json.Str(connection, "isp");
                            }
                        }
                    }
                }
                catch { }
            }

            if (string.IsNullOrEmpty(details.Country))
            {
                string fallback = HttpUtil.GetText(
                    "http://ip-api.com/json/" + Uri.EscapeDataString(address) +
                    "?fields=status,country,city,isp,org,as,query", 7000, null);
                if (!string.IsNullOrEmpty(fallback))
                {
                    try
                    {
                        Dictionary<string, object> obj = Json.Object(Json.Parse(fallback));
                        if (obj != null && Json.Str(obj, "status") == "success")
                        {
                            details.Country = Json.Str(obj, "country");
                            details.City = Json.Str(obj, "city");
                            details.Provider = Json.Str(obj, "isp");
                            details.Org = Json.Str(obj, "org");
                            details.Asn = Json.Str(obj, "as");
                        }
                    }
                    catch { }
                }
            }

            string hay = (details.Org + " " + details.Provider + " " + details.Asn).ToLowerInvariant();
            string[] cdn =
            {
                "cloudflare", "akamai", "fastly", "cloudfront", "amazon", "aws",
                "google", "microsoft", "azure", "imperva", "incapsula", "sucuri",
                "stackpath", "bunny", "gcore", "cdn77", "edgecast", "verizon",
                "alibaba", "tencent", "qcloud"
            };
            foreach (string keyword in cdn)
            {
                if (hay.Contains(keyword))
                {
                    details.IsCdn = true;
                    details.Note = "похоже на CDN/WAF или облачный хостинг";
                    break;
                }
            }

            return details;
        }
    }

    public static class HttpUtil
    {
        static HttpUtil()
        {
            try
            {
                ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
            }
            catch { }
        }

        public static string GetText(string url, int timeoutMs, Dictionary<string, string> headers)
        {
            try
            {
                HttpWebRequest request = (HttpWebRequest)WebRequest.Create(url);
                request.Method = "GET";
                request.Timeout = timeoutMs;
                request.ReadWriteTimeout = timeoutMs;
                request.UserAgent = "ZapAudit/1.0 (+authorized security check)";
                if (headers != null)
                {
                    foreach (KeyValuePair<string, string> pair in headers)
                    {
                        request.Headers[pair.Key] = pair.Value;
                    }
                }

                using (HttpWebResponse response = (HttpWebResponse)request.GetResponse())
                using (StreamReader reader = new StreamReader(response.GetResponseStream(), Encoding.UTF8))
                {
                    return reader.ReadToEnd();
                }
            }
            catch
            {
                return "";
            }
        }
    }

    public static class Preflight
    {
        public static TargetInfo Analyze(string url, bool internet, IProgress<AuditProgress> progress,
            CancellationToken token)
        {
            TargetInfo target = new TargetInfo();
            target.InputUrl = url;

            Uri uri;
            if (!Uri.TryCreate(url, UriKind.Absolute, out uri))
            {
                target.Error = "Некорректный URL.";
                return target;
            }

            target.Host = uri.Host;
            target.Scheme = uri.Scheme;
            target.IsHttps = uri.Scheme == Uri.UriSchemeHttps;
            target.FinalUrl = url;

            progress.Report(new AuditProgress("DNS", 12, "Определение IP и местоположения…"));

            try
            {
                IPAddress[] addresses = Dns.GetHostAddresses(uri.Host);
                int limit = 0;
                foreach (IPAddress address in addresses)
                {
                    if (limit >= 4)
                    {
                        break;
                    }
                    token.ThrowIfCancellationRequested();
                    target.Addresses.Add(GeoLookup.Lookup(address.ToString(), internet));
                    limit++;
                }
            }
            catch (Exception ex)
            {
                target.Error = "DNS: " + ex.Message;
            }

            progress.Report(new AuditProgress("HTTP", 16, "Проверка HTTP-ответа и заголовков…"));

            HttpWebRequest request = null;
            HttpWebResponse response = null;
            string body = "";

            try
            {
                request = (HttpWebRequest)WebRequest.Create(url);
                request.Method = "GET";
                request.AllowAutoRedirect = true;
                request.MaximumAutomaticRedirections = 5;
                request.Timeout = 15000;
                request.ReadWriteTimeout = 15000;
                request.AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate;
                request.UserAgent = "ZapAudit/1.0 (+authorized security check)";
                request.Accept = "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8";
                request.Headers["Accept-Language"] = "ru-RU,ru;q=0.9,en;q=0.8";

                DateTime started = DateTime.Now;
                response = (HttpWebResponse)request.GetResponse();
                target.ResponseMs = (int)(DateTime.Now - started).TotalMilliseconds;
                target.StatusCode = (int)response.StatusCode;
                target.FinalUrl = response.ResponseUri.AbsoluteUri;
                target.IsHttps = response.ResponseUri.Scheme == Uri.UriSchemeHttps;
                target.HttpsRedirect = uri.Scheme == Uri.UriSchemeHttp && target.IsHttps;
                target.ContentLength = response.ContentLength >= 0 ? (long?)response.ContentLength : null;

                foreach (string key in response.Headers.AllKeys)
                {
                    HeaderItem item = new HeaderItem();
                    item.Name = key;
                    item.Value = response.Headers[key];
                    target.Headers.Add(item);
                }

                target.Server = HeaderValue(response, "Server");
                target.PoweredBy = HeaderValue(response, "X-Powered-By");

                if (request.ServicePoint.Certificate != null)
                {
                    try
                    {
                        X509Certificate2 cert = new X509Certificate2(request.ServicePoint.Certificate);
                        target.TlsSubject = cert.Subject;
                        target.TlsIssuer = cert.Issuer;
                        target.TlsExpires = cert.NotAfter;
                    }
                    catch { }
                }

                ParseCookies(response, target);
                body = ReadBody(response, 262144);
                target.PageTitle = ExtractTitle(body);
                CollectTechnologies(target, body);

                target.CdnDetected = DetectCdnHeaders(target);
            }
            catch (WebException ex)
            {
                target.Error = ex.Message;
                if (ex.Response != null)
                {
                    try
                    {
                        using (HttpWebResponse errorResponse = (HttpWebResponse)ex.Response)
                        {
                            target.StatusCode = (int)errorResponse.StatusCode;
                            target.FinalUrl = errorResponse.ResponseUri.AbsoluteUri;
                            foreach (string key in errorResponse.Headers.AllKeys)
                            {
                                HeaderItem item = new HeaderItem();
                                item.Name = key;
                                item.Value = errorResponse.Headers[key];
                                target.Headers.Add(item);
                            }
                            target.Server = HeaderValue(errorResponse, "Server");
                            target.PoweredBy = HeaderValue(errorResponse, "X-Powered-By");
                            body = ReadBody(errorResponse, 65536);
                            target.PageTitle = ExtractTitle(body);
                            CollectTechnologies(target, body);
                        }
                    }
                    catch { }
                }
            }
            catch (Exception ex)
            {
                target.Error = ex.Message;
            }
            finally
            {
                if (response != null)
                {
                    try { response.Dispose(); } catch { }
                }
            }

            bool anyCdn = false;
            foreach (IpDetails ip in target.Addresses)
            {
                if (ip.IsCdn)
                {
                    anyCdn = true;
                    break;
                }
            }
            target.CdnDetected = target.CdnDetected || anyCdn;
            if (target.CdnDetected)
            {
                target.CdnNote = "IP или заголовки указывают на CDN/WAF. Проверка видит edge-узел; реальный origin может быть скрыт.";
            }

            progress.Report(new AuditProgress("HTTP", 20, "Анализ заголовков безопасности…"));
            target.PreflightFindings = BuildFindings(target);
            return target;
        }

        private static string ReadBody(HttpWebResponse response, int max)
        {
            try
            {
                Stream stream = response.GetResponseStream();
                if (stream == null)
                {
                    return "";
                }

                byte[] buffer = new byte[8192];
                MemoryStream memory = new MemoryStream();
                int total = 0;
                int read;
                while (total < max && (read = stream.Read(buffer, 0, Math.Min(buffer.Length, max - total))) > 0)
                {
                    memory.Write(buffer, 0, read);
                    total += read;
                }

                Encoding encoding = Encoding.UTF8;
                if (!string.IsNullOrEmpty(response.CharacterSet))
                {
                    try { encoding = Encoding.GetEncoding(response.CharacterSet); }
                    catch { }
                }

                return encoding.GetString(memory.ToArray());
            }
            catch
            {
                return "";
            }
        }

        private static string HeaderValue(HttpWebResponse response, string name)
        {
            try
            {
                string value = response.Headers[name];
                return value == null ? "" : value;
            }
            catch
            {
                return "";
            }
        }

        private static string ExtractTitle(string body)
        {
            if (string.IsNullOrEmpty(body))
            {
                return "";
            }
            Match match = Regex.Match(body, "<title[^>]*>(.*?)</title>",
                RegexOptions.IgnoreCase | RegexOptions.Singleline);
            if (!match.Success)
            {
                return "";
            }
            return Fmt.Plain(match.Groups[1].Value).Trim();
        }

        private static void CollectTechnologies(TargetInfo target, string body)
        {
            AddTech(target, target.Server);
            AddTech(target, target.PoweredBy);

            foreach (HeaderItem header in target.Headers)
            {
                if (string.Equals(header.Name, "X-AspNet-Version", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(header.Name, "X-Generator", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(header.Name, "Via", StringComparison.OrdinalIgnoreCase))
                {
                    AddTech(target, header.Value);
                }
            }

            if (!string.IsNullOrEmpty(body))
            {
                Match generator = Regex.Match(body,
                    "<meta[^>]+name=[\"']generator[\"'][^>]*content=[\"']([^\"']+)",
                    RegexOptions.IgnoreCase);
                if (!generator.Success)
                {
                    generator = Regex.Match(body,
                        "<meta[^>]+content=[\"']([^\"']+)[\"'][^>]*name=[\"']generator[\"']",
                        RegexOptions.IgnoreCase);
                }
                if (generator.Success)
                {
                    AddTech(target, generator.Groups[1].Value);
                }

                string lower = body.ToLowerInvariant();
                if (lower.Contains("wp-content") || lower.Contains("wp-includes")) AddTech(target, "WordPress");
                if (lower.Contains("drupal")) AddTech(target, "Drupal");
                if (lower.Contains("joomla")) AddTech(target, "Joomla");
            }

            foreach (CookieInfo cookie in target.Cookies)
            {
                if (cookie.Name == "PHPSESSID") AddTech(target, "PHP");
                if (cookie.Name == "ASP.NET_SessionId") AddTech(target, "ASP.NET");
                if (cookie.Name == "JSESSIONID") AddTech(target, "Java");
            }
        }

        private static void AddTech(TargetInfo target, string value)
        {
            if (string.IsNullOrEmpty(value))
            {
                return;
            }

            string[] parts = value.Split(new char[] { ' ', ',', ';' }, StringSplitOptions.RemoveEmptyEntries);
            foreach (string part in parts)
            {
                string tech = part.Trim();
                if (tech.Length < 2)
                {
                    continue;
                }

                bool exists = false;
                foreach (string existing in target.Technologies)
                {
                    if (string.Equals(existing, tech, StringComparison.OrdinalIgnoreCase))
                    {
                        exists = true;
                        break;
                    }
                }
                if (!exists)
                {
                    target.Technologies.Add(tech);
                }
                if (target.Technologies.Count >= 10)
                {
                    return;
                }
            }
        }

        private static void ParseCookies(HttpWebResponse response, TargetInfo target)
        {
            string[] values = null;
            try
            {
                values = response.Headers.GetValues("Set-Cookie");
            }
            catch { }

            if (values == null)
            {
                return;
            }

            foreach (string raw in values)
            {
                if (string.IsNullOrEmpty(raw))
                {
                    continue;
                }

                string[] parts = raw.Split(';');
                if (parts.Length == 0)
                {
                    continue;
                }

                int eq = parts[0].IndexOf('=');
                if (eq <= 0)
                {
                    continue;
                }

                CookieInfo cookie = new CookieInfo();
                cookie.Name = parts[0].Substring(0, eq).Trim();
                for (int i = 1; i < parts.Length; i++)
                {
                    string attr = parts[i].Trim();
                    if (attr.Equals("secure", StringComparison.OrdinalIgnoreCase)) cookie.Secure = true;
                    if (attr.Equals("httponly", StringComparison.OrdinalIgnoreCase)) cookie.HttpOnly = true;
                    if (attr.StartsWith("samesite=", StringComparison.OrdinalIgnoreCase))
                    {
                        cookie.SameSite = attr.Substring(9).Trim();
                    }
                    if (attr.StartsWith("domain=", StringComparison.OrdinalIgnoreCase))
                    {
                        cookie.Domain = attr.Substring(7).Trim();
                    }
                    if (attr.StartsWith("path=", StringComparison.OrdinalIgnoreCase))
                    {
                        cookie.Path = attr.Substring(5).Trim();
                    }
                }
                target.Cookies.Add(cookie);
            }
        }

        private static bool DetectCdnHeaders(TargetInfo target)
        {
            string server = target.Server.ToLowerInvariant();
            if (server.Contains("cloudflare") || server.Contains("akamai") ||
                server.Contains("sucuri") || server.Contains("imperva"))
            {
                return true;
            }

            foreach (HeaderItem header in target.Headers)
            {
                string name = header.Name.ToLowerInvariant();
                if (name == "cf-ray" || name == "x-akamai-transformed" ||
                    name == "x-sucuri-id" || name == "x-cache" ||
                    name.StartsWith("x-amz-cf-"))
                {
                    return true;
                }
            }
            return false;
        }

        private static List<Finding> BuildFindings(TargetInfo target)
        {
            List<Finding> list = new List<Finding>();

            string hsts = Header(target, "Strict-Transport-Security");
            string csp = Header(target, "Content-Security-Policy");
            string xfo = Header(target, "X-Frame-Options");
            string xcto = Header(target, "X-Content-Type-Options");
            string referrer = Header(target, "Referrer-Policy");
            string permissions = Header(target, "Permissions-Policy");
            string acao = Header(target, "Access-Control-Allow-Origin");
            string acac = Header(target, "Access-Control-Allow-Credentials");

            if (target.IsHttps && string.IsNullOrEmpty(hsts))
            {
                list.Add(Pre("hsts", "Не включён HSTS", Risk.Medium,
                    "Сайт не просит браузер запоминать, что он доступен только по HTTPS. Первый запрос по HTTP можно перехватить.",
                    "Проверьте ответ по http:// и заголовок Strict-Transport-Security. Он должен присутствовать на HTTPS-ответе.",
                    "Перехват трафика и SSL stripping при первом заходе или переходе по ссылке http://.",
                    "Добавьте заголовок Strict-Transport-Security: max-age=31536000; includeSubDomains после проверки всех поддоменов. Для первого запуска начните с max-age=300.",
                    "https://owasp.org/www-project-secure-headers/#strict-transport-security"));
            }

            bool frameAncestors = csp.IndexOf("frame-ancestors", StringComparison.OrdinalIgnoreCase) >= 0;
            if (string.IsNullOrEmpty(xfo) && !frameAncestors)
            {
                list.Add(Pre("xfo", "Нет защиты от встраивания в iframe", Risk.Medium,
                    "Страницу можно открыть внутри чужого сайта. Это позволяет кликджекинг: пользователь думает, что нажимает на одно, а действие уходит в ваш сервис.",
                    "Создайте локальную HTML-страницу с iframe на проверяемый адрес и посмотрите, отображается ли он. Не размещайте такую страницу в интернете.",
                    "Кликджекинг: скрытые кнопки, подтверждение действий, изменение настроек от имени пользователя.",
                    "Добавьте X-Frame-Options: DENY (или SAMEORIGIN) и Content-Security-Policy: frame-ancestors 'self'. CSP frame-ancestors имеет приоритет.",
                    "https://owasp.org/www-community/attacks/Clickjacking"));
            }

            if (string.IsNullOrEmpty(csp))
            {
                list.Add(Pre("csp", "Не настроен Content-Security-Policy", Risk.Low,
                    "Браузеру не заданы ограничения на источники скриптов, стилей, кадров и подключений. Это не дыра само по себе, но сильно усиливает последствия XSS.",
                    "Проверьте ответ на наличие Content-Security-Policy. Начните с режима Content-Security-Policy-Report-Only, чтобы не сломать сайт.",
                    "При XSS или компрометации стороннего скрипта браузер сможет загрузить произвольный код.",
                    "Внедряйте CSP постепенно: default-src 'self'; script-src 'self' …; frame-ancestors 'self'. Сначала Report-Only и сбор отчётов.",
                    "https://owasp.org/www-project-secure-headers/#content-security-policy"));
            }

            if (string.IsNullOrEmpty(xcto))
            {
                list.Add(Pre("xcto", "Не отключён MIME-sniffing", Risk.Low,
                    "Браузер может угадывать тип файла вопреки заголовку Content-Type. Иногда это превращает загруженный текст в исполняемый скрипт.",
                    "Проверьте отсутствие X-Content-Type-Options: nosniff в ответах, особенно для загрузок и статических файлов.",
                    "Ограниченный XSS через загруженные файлы с неверным Content-Type.",
                    "Добавьте X-Content-Type-Options: nosniff на все ответы.",
                    "https://owasp.org/www-project-secure-headers/#x-content-type-options"));
            }

            if (string.IsNullOrEmpty(referrer))
            {
                list.Add(Pre("referrer", "Не задана политика Referrer-Policy", Risk.Info,
                    "Браузер может передавать полный URL текущей страницы на внешние сайты, включая чувствительные параметры.",
                    "Проверьте заголовок Referrer-Policy и переходы на внешние ссылки.",
                    "Утечка токенов или внутренних адресов через Referer.",
                    "Добавьте Referrer-Policy: strict-origin-when-cross-origin или no-referrer для чувствительных страниц.",
                    "https://owasp.org/www-project-secure-headers/#referrer-policy"));
            }

            if (string.IsNullOrEmpty(permissions))
            {
                list.Add(Pre("permissions", "Не ограничены браузерные разрешения", Risk.Info,
                    "Страница не сообщает браузеру, какие возможности (камера, микрофон, геолокация) ей не нужны.",
                    "Проверьте отсутствие Permissions-Policy. Это рекомендация, а не уязвимость.",
                    "Сторонний или внедрённый скрипт может запросить лишние разрешения.",
                    "Добавьте Permissions-Policy с явным запретом ненужных возможностей, например camera=(), microphone=(), geolocation=().",
                    "https://owasp.org/www-project-secure-headers/#permissions-policy"));
            }

            if (!target.IsHttps)
            {
                list.Add(Pre("https", "Сайт открывается по HTTP", Risk.Medium,
                    "Трафик передаётся без шифрования. Логины, токены, cookies и содержимое страниц видны в сети.",
                    "Откройте адрес по http:// и проверьте, перенаправляет ли он на https://.",
                    "Перехват сессии и паролей в публичной сети, подмена контента.",
                    "Настройте редирект с HTTP на HTTPS и используйте HSTS. Cookies должны иметь флаг Secure.",
                    "https://owasp.org/www-community/vulnerabilities/Insufficient_Transport_Layer_Protection"));
            }

            if (!string.IsNullOrEmpty(target.Server) && Regex.IsMatch(target.Server, "\\d+\\.\\d+"))
            {
                list.Add(Pre("server-banner", "Сервер раскрывает версию", Risk.Info,
                    "В заголовке Server видна версия ПО: " + target.Server + ".",
                    "Посмотрите заголовок Server в ответе.",
                    "Помогает подобрать известные уязвимости под конкретную версию.",
                    "Скройте точную версию в конфигурации сервера или reverse proxy. Обновления ставьте независимо от баннера.",
                    "https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration"));
            }

            if (!string.IsNullOrEmpty(target.PoweredBy))
            {
                list.Add(Pre("powered-by", "Заголовок X-Powered-By раскрывает технологию", Risk.Info,
                    "Сервер сообщает: " + target.PoweredBy + ".",
                    "Посмотрите заголовок X-Powered-By.",
                    "Упрощает fingerprinting и подбор эксплойтов.",
                    "Отключите X-Powered-By в настройках веб-сервера или приложения.",
                    "https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration"));
            }

            foreach (CookieInfo cookie in target.Cookies)
            {
                if (target.IsHttps && !cookie.Secure)
                {
                    list.Add(Pre("cookie-secure-" + cookie.Name,
                        "Cookie без флага Secure: " + cookie.Name, Risk.Medium,
                        "Cookie может уйти по HTTP и быть перехвачена.",
                        "Проверьте Set-Cookie для " + cookie.Name + " и убедитесь, что стоит Secure.",
                        "Кража сессии при downgrade на HTTP.",
                        "Добавьте Secure ко всем cookie сессии и авторизации.",
                        "https://owasp.org/www-community/controls/SecureCookieAttribute"));
                }
                if (!cookie.HttpOnly)
                {
                    list.Add(Pre("cookie-httponly-" + cookie.Name,
                        "Cookie доступна из JavaScript: " + cookie.Name, Risk.Medium,
                        "При XSS скрипт сможет прочитать эту cookie.",
                        "Проверьте Set-Cookie для " + cookie.Name + " и наличие HttpOnly.",
                        "Кража сессии через XSS.",
                        "Добавьте HttpOnly к cookie сессии. Не храните токены в localStorage.",
                        "https://owasp.org/www-community/HttpOnly"));
                }
                if (string.IsNullOrEmpty(cookie.SameSite))
                {
                    list.Add(Pre("cookie-samesite-" + cookie.Name,
                        "Cookie без SameSite: " + cookie.Name, Risk.Low,
                        "Браузер может отправить cookie при запросе с чужого сайта.",
                        "Проверьте Set-Cookie для " + cookie.Name + " и атрибут SameSite.",
                        "CSRF-атаки на действия, защищённые только cookie.",
                        "Установите SameSite=Lax или Strict. Если нужен None, обязательно добавьте Secure.",
                        "https://owasp.org/www-community/attacks/csrf"));
                }
            }

            if (target.TlsExpires.HasValue)
            {
                TimeSpan left = target.TlsExpires.Value - DateTime.Now;
                if (left.TotalDays < 0)
                {
                    list.Add(Pre("tls-expired", "Сертификат TLS просрочен", Risk.High,
                        "Срок действия сертификата истёк " + Fmt.Date(target.TlsExpires.Value) + ".",
                        "Откройте сайт в браузере и посмотрите предупреждение о сертификате.",
                        "Браузеры блокируют сайт, пользователи могут обходить предупреждение и терять защиту.",
                        "Обновите сертификат и настройте автоматическое продление.",
                        "https://owasp.org/www-community/vulnerabilities/Insufficient_Transport_Layer_Protection"));
                }
                else if (left.TotalDays < 30)
                {
                    list.Add(Pre("tls-expiring", "Сертификат TLS скоро истекает", Risk.Medium,
                        "Осталось " + ((int)left.TotalDays) + " дн. до окончания срока сертификата.",
                        "Проверьте дату окончания сертификата в браузере.",
                        "Сайт перестанет открываться без предупреждения.",
                        "Настройте автоматическое продление и мониторинг срока сертификата.",
                        "https://owasp.org/www-community/vulnerabilities/Insufficient_Transport_Layer_Protection"));
                }
            }

            if (!string.IsNullOrEmpty(acao) && acao.Trim() == "*" &&
                string.Equals(acac, "true", StringComparison.OrdinalIgnoreCase))
            {
                list.Add(Pre("cors-wildcard", "CORS разрешает любой источник с credentials", Risk.High,
                    "Access-Control-Allow-Origin: * вместе с Access-Control-Allow-Credentials: true позволяет читать ответы с чужих сайтов.",
                    "Проверьте заголовки CORS в ответе. Браузеры могут блокировать часть таких запросов, но конфигурация уже неверная.",
                    "Чтение данных пользователя с чужого домена при наличии активной сессии.",
                    "Укажите конкретные доверенные Origin и проверяйте их на сервере. Не используйте * с credentials.",
                    "https://owasp.org/www-community/attacks/CORS_OriginHeaderScrutiny"));
            }

            return list;
        }

        private static string Header(TargetInfo target, string name)
        {
            foreach (HeaderItem item in target.Headers)
            {
                if (string.Equals(item.Name, name, StringComparison.OrdinalIgnoreCase))
                {
                    return item.Value == null ? "" : item.Value;
                }
            }
            return "";
        }

        private static Finding Pre(string key, string title, Risk risk, string description,
            string verify, string impact, string fix, string link)
        {
            Finding finding = new Finding();
            finding.Id = "pre-" + key;
            finding.Key = key;
            finding.Title = title;
            finding.Risk = risk;
            finding.Confidence = "Высокая";
            finding.Source = "Предпроверка";
            finding.Description = description;
            finding.Verify = verify;
            finding.Impact = impact;
            finding.Fix = fix;
            finding.Solution = fix;
            finding.Links.Add(link);
            return finding;
        }
    }
}
