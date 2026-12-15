using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;

namespace ZapAudit
{
    public sealed class Guide
    {
        public string Verify;
        public string Impact;
        public string Fix;
    }

    public static class KnowledgeBase
    {
        public static Finding FromZap(Dictionary<string, object> alert)
        {
            Finding finding = new Finding();
            finding.PluginId = Json.Str(alert, "pluginId");
            finding.Title = Json.Str(alert, "alert");
            finding.Risk = ParseRisk(Json.Str(alert, "risk"));
            finding.Confidence = TranslateConfidence(Json.Str(alert, "confidence"));
            finding.Url = Json.Str(alert, "url");
            finding.Method = Json.Str(alert, "method");
            finding.Param = Json.Str(alert, "param");
            finding.Attack = Json.Str(alert, "attack");
            finding.Evidence = Json.Str(alert, "evidence");
            finding.CweId = Json.Str(alert, "cweid");
            finding.WascId = Json.Str(alert, "wascid");
            finding.Description = Fmt.Plain(Json.Str(alert, "description"));
            finding.Solution = Fmt.Plain(Json.Str(alert, "solution"));
            finding.Source = "OWASP ZAP";
            finding.Id = "zap-" + finding.PluginId + "-" + Math.Abs(
                (finding.Url + "|" + finding.Param + "|" + finding.Evidence).GetHashCode()).ToString();
            if (!string.IsNullOrEmpty(finding.Url))
            {
                finding.Urls.Add(finding.Url);
            }

            finding.Title = TranslateTitle(finding.Title);

            string reference = Json.Str(alert, "reference");
            foreach (Match match in Regex.Matches(reference, "https?://[^\\s<>\"']+"))
            {
                AddLink(finding, match.Value.TrimEnd('.', ',', ';'));
            }

            Guide guide = GuideFor(finding);
            finding.Verify = guide.Verify;
            finding.Impact = guide.Impact;
            finding.Fix = guide.Fix;
            if (string.IsNullOrEmpty(finding.Fix))
            {
                finding.Fix = finding.Solution;
            }
            if (string.IsNullOrEmpty(finding.Solution))
            {
                finding.Solution = finding.Fix;
            }

            if (!string.IsNullOrEmpty(finding.CweId) && finding.CweId != "0")
            {
                AddLink(finding, "https://cwe.mitre.org/data/definitions/" + finding.CweId + ".html");
            }

            finding.Key = KeyFor(finding);
            return finding;
        }

        public static List<Finding> Merge(List<Finding> preflight, List<Finding> zap)
        {
            List<Finding> result = new List<Finding>();
            Dictionary<string, Finding> byKey = new Dictionary<string, Finding>(StringComparer.OrdinalIgnoreCase);

            foreach (Finding finding in zap)
            {
                Finding existing;
                if (!string.IsNullOrEmpty(finding.Key) && byKey.TryGetValue(finding.Key, out existing))
                {
                    existing.Occurrences++;
                    if (finding.Risk > existing.Risk)
                    {
                        existing.Risk = finding.Risk;
                    }
                    if (!string.IsNullOrEmpty(finding.Url) && !existing.Urls.Contains(finding.Url))
                    {
                        existing.Urls.Add(finding.Url);
                    }
                    if (string.IsNullOrEmpty(existing.Evidence))
                    {
                        existing.Evidence = finding.Evidence;
                    }
                    if (string.IsNullOrEmpty(existing.Attack))
                    {
                        existing.Attack = finding.Attack;
                    }
                    foreach (string link in finding.Links)
                    {
                        if (!existing.Links.Contains(link))
                        {
                            existing.Links.Add(link);
                        }
                    }
                    continue;
                }

                result.Add(finding);
                if (!string.IsNullOrEmpty(finding.Key))
                {
                    byKey[finding.Key] = finding;
                }
            }

            foreach (Finding finding in preflight)
            {
                if (!string.IsNullOrEmpty(finding.Key) && byKey.ContainsKey(finding.Key))
                {
                    continue;
                }
                result.Add(finding);
            }

            SortFindings(result);
            return result;
        }

        /// <summary>
        /// Добавляет находки второго сканера к уже собранным. При совпадении ключа
        /// сохраняет основную (более информативную) находку, но добавляет адреса,
        /// счётчик и повышает риск при необходимости.
        /// </summary>
        public static List<Finding> AddSecondary(List<Finding> primary, List<Finding> extra)
        {
            if (primary == null)
            {
                primary = new List<Finding>();
            }
            if (extra == null || extra.Count == 0)
            {
                return primary;
            }

            Dictionary<string, Finding> byKey = new Dictionary<string, Finding>(StringComparer.OrdinalIgnoreCase);
            foreach (Finding finding in primary)
            {
                if (!string.IsNullOrEmpty(finding.Key))
                {
                    byKey[finding.Key] = finding;
                }
            }

            foreach (Finding finding in extra)
            {
                Finding existing;
                if (!string.IsNullOrEmpty(finding.Key) && byKey.TryGetValue(finding.Key, out existing))
                {
                    existing.Occurrences += finding.Occurrences;
                    foreach (string url in finding.Urls)
                    {
                        if (!existing.Urls.Contains(url))
                        {
                            existing.Urls.Add(url);
                        }
                    }
                    if (finding.Risk > existing.Risk)
                    {
                        existing.Risk = finding.Risk;
                    }
                    if (string.IsNullOrEmpty(existing.Evidence))
                    {
                        existing.Evidence = finding.Evidence;
                    }
                    foreach (string link in finding.Links)
                    {
                        if (!existing.Links.Contains(link))
                        {
                            existing.Links.Add(link);
                        }
                    }
                    continue;
                }

                primary.Add(finding);
                if (!string.IsNullOrEmpty(finding.Key))
                {
                    byKey[finding.Key] = finding;
                }
            }

            SortFindings(primary);
            return primary;
        }

        private static void SortFindings(List<Finding> findings)
        {
            findings.Sort(delegate(Finding a, Finding b)
            {
                int risk = b.Risk.CompareTo(a.Risk);
                if (risk != 0) return risk;
                int urls = b.Urls.Count.CompareTo(a.Urls.Count);
                if (urls != 0) return urls;
                return string.Compare(a.Title, b.Title, StringComparison.CurrentCulture);
            });
        }

        public static Risk ParseRisk(string value)
        {
            if (string.IsNullOrEmpty(value)) return Risk.Info;
            value = value.Trim().ToLowerInvariant();
            if (value.StartsWith("critical")) return Risk.High;
            if (value.StartsWith("high")) return Risk.High;
            if (value.StartsWith("medium")) return Risk.Medium;
            if (value.StartsWith("low")) return Risk.Low;
            return Risk.Info;
        }

        public static string TranslateConfidence(string value)
        {
            if (string.IsNullOrEmpty(value)) return "";
            switch (value.Trim().ToLowerInvariant())
            {
                case "high": return "Высокая";
                case "medium": return "Средняя";
                case "low": return "Низкая";
                case "false positive": return "Ложное срабатывание";
                case "confirmed": return "Подтверждена";
                default: return value;
            }
        }

        public static string TranslateTitle(string title)
        {
            if (string.IsNullOrEmpty(title))
            {
                return "";
            }

            string lower = title.ToLowerInvariant();
            string ru = "";

            if (lower.Contains("sql injection")) ru = "SQL-инъекция";
            else if (lower.Contains("cross site scripting") && lower.Contains("dom")) ru = "DOM XSS";
            else if (lower.Contains("cross site scripting") && lower.Contains("persistent")) ru = "Хранимый XSS";
            else if (lower.Contains("cross site scripting")) ru = "Отражённый XSS";
            else if (lower.Contains("path traversal")) ru = "Обход каталога";
            else if (lower.Contains("remote os command injection")) ru = "Внедрение команд ОС";
            else if (lower.Contains("remote file inclusion")) ru = "Подключение удалённого файла";
            else if (lower.Contains("server-side code injection")) ru = "Внедрение кода на сервере";
            else if (lower.Contains("xml external entity") || lower.Contains("xxe")) ru = "XXE";
            else if (lower.Contains("server side request forgery") || lower.Contains("ssrf")) ru = "SSRF";
            else if (lower.Contains("csrf") || lower.Contains("cross-site request forgery")) ru = "CSRF";
            else if (lower.Contains("open redirect")) ru = "Открытый редирект";
            else if (lower.Contains("cookie no httponly")) ru = "Cookie без HttpOnly";
            else if (lower.Contains("cookie without secure")) ru = "Cookie без Secure";
            else if (lower.Contains("cookie without samesite")) ru = "Cookie без SameSite";
            else if (lower.Contains("anti-clickjacking")) ru = "Нет защиты от кликджекинга";
            else if (lower.Contains("x-content-type-options")) ru = "Не отключён MIME-sniffing";
            else if (lower.Contains("strict-transport-security")) ru = "Не включён HSTS";
            else if (lower.Contains("content security policy")) ru = "Не настроен CSP";
            else if (lower.Contains("permissions policy")) ru = "Не ограничены разрешения браузера";
            else if (lower.Contains("server leaks version")) ru = "Сервер раскрывает версию";
            else if (lower.Contains("x-powered-by")) ru = "X-Powered-By раскрывает технологию";
            else if (lower.Contains("debug error")) ru = "Отладочная информация в ответе";
            else if (lower.Contains("sensitive information in url")) ru = "Чувствительные данные в URL";
            else if (lower.Contains("suspicious comments")) ru = "Подозрительные комментарии в коде";
            else if (lower.Contains("application error disclosure")) ru = "Раскрытие ошибки приложения";
            else if (lower.Contains("insecure http method")) ru = "Небезопасный HTTP-метод";
            else if (lower.Contains("vulnerable js library")) ru = "Уязвимая JavaScript-библиотека";
            else if (lower.Contains("directory browsing")) ru = "Открыт просмотр каталога";
            else if (lower.Contains("backup file")) ru = "Доступен резервный файл";
            else if (lower.Contains("source code disclosure")) ru = "Раскрытие исходного кода";
            else if (lower.Contains("robots.txt") && lower.Contains("endpoint")) ru = "Проверка robots.txt";
            else if (lower.Contains("robots.txt")) ru = "Доступен robots.txt";

            if (ru == "")
            {
                return title;
            }
            return ru + " (" + title + ")";
        }

        public static Guide GuideFor(Finding finding)
        {
            string id = finding.PluginId == null ? "" : finding.PluginId;
            string cwe = finding.CweId == null ? "" : finding.CweId;

            switch (id)
            {
                case "40018":
                case "40019":
                case "40020":
                case "40021":
                case "40022":
                case "40023":
                case "40024":
                    return SqlInjection();
                case "40012":
                case "40014":
                case "40016":
                case "40017":
                case "40026":
                    return Xss();
                case "6":
                    return PathTraversal();
                case "7":
                case "98":
                    return FileInclusion();
                case "90020":
                    return CommandInjection();
                case "90019":
                    return CodeInjection();
                case "10028":
                    return OpenRedirect();
                case "10010":
                    return Cookie("HttpOnly", "cookie-httponly-");
                case "10011":
                    return Cookie("Secure", "cookie-secure-");
                case "10054":
                    return Cookie("SameSite", "cookie-samesite-");
                case "10020":
                    return HeaderGuide("xfo");
                case "10021":
                    return HeaderGuide("xcto");
                case "10035":
                    return HeaderGuide("hsts");
                case "10038":
                    return HeaderGuide("csp");
                case "10063":
                    return HeaderGuide("permissions");
                case "10036":
                    return HeaderGuide("server-banner");
                case "10037":
                    return HeaderGuide("powered-by");
                case "10023":
                    return InfoExposure("Отладочные сообщения помогают увидеть внутренние пути, версии и запросы. Уберите подробные ошибки из production.");
                case "10024":
                    return InfoExposure("Токены и чувствительные параметры в URL попадают в журналы, историю браузера и Referer.");
                case "10027":
                    return InfoExposure("Комментарии в коде могут раскрывать внутренние адреса, тестовые учётные записи и логику.");
                case "10045":
                    return InfoExposure("Параметр отражается в ответе без достаточной нейтрализации.");
            }

            if (id.StartsWith("nuclei:", StringComparison.OrdinalIgnoreCase))
            {
                Guide nuclei = NucleiSpecific(id);
                if (nuclei != null)
                {
                    return nuclei;
                }
            }

            switch (cwe)
            {
                case "89": return SqlInjection();
                case "79": return Xss();
                case "22": return PathTraversal();
                case "78": return CommandInjection();
                case "94":
                case "95": return CodeInjection();
                case "98": return FileInclusion();
                case "611": return Xxe();
                case "918": return Ssrf();
                case "352": return Csrf();
                case "601": return OpenRedirect();
                case "200":
                case "209": return InfoExposure("Ответ раскрывает внутренние данные. Сведите сообщения об ошибках к общим текстам, уберите отладочные заголовки и лишние поля.");
                case "1021": return HeaderGuide("xfo");
                case "319": return HeaderGuide("https");
                case "16": return HeaderGuide("server-banner");
            }

            if (id.StartsWith("nuclei:", StringComparison.OrdinalIgnoreCase))
            {
                return NucleiGeneric(finding);
            }

            return Generic(finding);
        }

        private static Guide NucleiSpecific(string id)
        {
            string body = id.Substring("nuclei:".Length);
            int colon = body.LastIndexOf(':');
            string template = colon > 0 ? body.Substring(0, colon) : body;
            string matcher = colon > 0 ? body.Substring(colon + 1) : "";

            if (string.Equals(template, "http-missing-security-headers", StringComparison.OrdinalIgnoreCase))
            {
                switch (matcher.Trim().ToLowerInvariant())
                {
                    case "x-frame-options": return HeaderGuide("xfo");
                    case "x-content-type-options": return HeaderGuide("xcto");
                    case "strict-transport-security": return HeaderGuide("hsts");
                    case "content-security-policy": return HeaderGuide("csp");
                    case "permissions-policy": return HeaderGuide("permissions");
                    case "referrer-policy": return HeaderGuide("referrer");
                }
            }

            if (string.Equals(template, "default-login", StringComparison.OrdinalIgnoreCase) ||
                template.IndexOf("default-login", StringComparison.OrdinalIgnoreCase) >= 0 ||
                template.IndexOf("default-credentials", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                Guide guide = new Guide();
                guide.Verify = "Шаблон проверил вход с типовыми учётными данными. Убедитесь на стенде, что пара " +
                    "логин/пароль действительно работает, и что это не тестовая заглушка.";
                guide.Impact = "Типовой пароль даёт злоумышленнику полный доступ к панели или API без взлома.";
                guide.Fix = "Смените пароль, включите MFA, ограничьте доступ к панели по IP и добавьте блокировку " +
                    "после неудачных попыток.";
                return guide;
            }

            return null;
        }

        private static Guide NucleiGeneric(Finding finding)
        {
            Guide guide = new Guide();
            string name = string.IsNullOrEmpty(finding.Title) ? "проверка Nuclei" : finding.Title;
            guide.Verify = "Сработал шаблон Nuclei: «" + name + "». Он уже отправил запрос и получил ответ, " +
                "подходящий под условие шаблона. Повторите запрос на стенде и убедитесь, что это не ложное " +
                "срабатывание: проверьте код ответа, тело и заголовки.";
            guide.Impact = finding.Risk == Risk.High
                ? "Находка высокого риска: при подтверждении возможны чтение или изменение данных, обход " +
                  "аутентификации либо выполнение действий от имени сервиса."
                : finding.Risk == Risk.Medium
                    ? "Находка среднего риска: может помочь в цепочке атак, раскрыть данные или ослабить защиту."
                    : "Находка низкого или информационного риска: сама по себе не даёт доступа, но упрощает " +
                      "разведку и увеличивает поверхность атаки.";
            guide.Fix = finding.Solution;
            if (string.IsNullOrEmpty(guide.Fix))
            {
                guide.Fix = "Проверьте рекомендацию шаблона и настройте сервис так, чтобы условие проверки не " +
                    "выполнялось. После исправления перезапустите скан.";
            }
            return guide;
        }

        private static string KeyFor(Finding finding)
        {
            string id = finding.PluginId == null ? "" : finding.PluginId;
            string param = finding.Param == null ? "" : finding.Param;

            switch (id)
            {
                case "10020": return "xfo";
                case "10021": return "xcto";
                case "10035": return "hsts";
                case "10038": return "csp";
                case "10063": return "permissions";
                case "10036": return "server-banner";
                case "10037": return "powered-by";
                case "10010": return "cookie-httponly-" + param;
                case "10011": return "cookie-secure-" + param;
                case "10054": return "cookie-samesite-" + param;
            }

            return "zap-" + id + "-" + param;
        }

        private static Guide SqlInjection()
        {
            Guide guide = new Guide();
            guide.Verify = "Сканер уже отправил пробный запрос и получил признак SQL-ошибки или отличие ответа. " +
                "Для подтверждения повторите запрос к этому же параметру на тестовом стенде и зафиксируйте ответ. " +
                "Не используйте на данных, которые нельзя потерять.";
            guide.Impact = "Чтение и изменение данных БД, обход авторизации, при достаточных правах — выполнение команд на сервере.";
            guide.Fix = "Используйте параметризованные запросы или ORM. Не склеивайте SQL из ввода. " +
                "Ограничьте права учётной записи БД, включите подробное логирование ошибок только на сервере. WAF — только как дополнительный слой.";
            return guide;
        }

        private static Guide Xss()
        {
            Guide guide = new Guide();
            guide.Verify = "Откройте найденный URL с параметром в браузере и проверьте, выполняется ли тестовый безвредный маркер. " +
                "Для хранимого XSS повторно откройте страницу, где сохраняется значение.";
            guide.Impact = "Кража сессии, действия от имени пользователя, фишинг и изменение страницы. При HttpOnly риск кражи cookie ниже, но DOM-атаки остаются.";
            guide.Fix = "Экранируйте вывод по контексту (HTML, атрибут, JS, URL). Используйте auto-escaping шаблонизатора. " +
                "Проверяйте и нормализуйте вход, добавьте CSP. Не вставляйте пользовательские данные через innerHTML.";
            return guide;
        }

        private static Guide PathTraversal()
        {
            Guide guide = new Guide();
            guide.Verify = "Проверьте, можно ли параметром выйти за пределы разрешённого каталога. Используйте только тестовые файлы и не читайте системные данные.";
            guide.Impact = "Чтение конфигураций, ключей и исходного кода; в некоторых случаях — запись или выполнение файлов.";
            guide.Fix = "Канонизируйте путь и проверяйте, что он остаётся внутри разрешённого каталога. " +
                "Не принимайте имена файлов напрямую; используйте белый список и случайные имена.";
            return guide;
        }

        private static Guide FileInclusion()
        {
            Guide guide = new Guide();
            guide.Verify = "Проверьте, подставляется ли в параметр внешний или локальный файл. Не подключайте файлы с чужих серверов.";
            guide.Impact = "Выполнение чужого кода, чтение локальных файлов, компрометация сервера.";
            guide.Fix = "Не передавайте имена файлов из клиента. Используйте белый список и фиксированные пути. " +
                "Отключите allow_url_include / удалённые включения.";
            return guide;
        }

        private static Guide CommandInjection()
        {
            Guide guide = new Guide();
            guide.Verify = "Сканер обнаружил признак передачи ввода в командную оболочку. Подтверждайте только безвредной командой на тестовом стенде.";
            guide.Impact = "Полное выполнение команд с правами веб-приложения, чтение данных, установка закрепления.";
            guide.Fix = "Не вызывайте оболочку. Используйте API и библиотеки. Если команда необходима — фиксированный набор аргументов, белый список, экранирование и минимальные права.";
            return guide;
        }

        private static Guide CodeInjection()
        {
            Guide guide = new Guide();
            guide.Verify = "Проверьте, интерпретируется ли ввод как код или выражение. Используйте только тестовое выражение, например арифметику, без доступа к системе.";
            guide.Impact = "Выполнение кода на сервере и компрометация приложения.";
            guide.Fix = "Уберите eval/динамическое исполнение. Используйте безопасные парсеры и фиксированные операции.";
            return guide;
        }

        private static Guide Xxe()
        {
            Guide guide = new Guide();
            guide.Verify = "Проверьте, обрабатывает ли сервис внешние XML-сущности. Используйте тестовый XML без чтения системных файлов.";
            guide.Impact = "Чтение файлов, SSRF, отказ в обслуживании.";
            guide.Fix = "Отключите DTD и внешние сущности в XML-парсере. Ограничьте размер и глубину документа.";
            return guide;
        }

        private static Guide Ssrf()
        {
            Guide guide = new Guide();
            guide.Verify = "Проверьте, может ли сервис запросить произвольный URL. Не направляйте запросы на внутренние сервисы без разрешения.";
            guide.Impact = "Доступ к внутренней сети, метаданным облака и служебным API.";
            guide.Fix = "Белый список доменов и схем, запрет private IP, редиректов и нестандартных портов. Проверяйте адрес после DNS-резолва.";
            return guide;
        }

        private static Guide Csrf()
        {
            Guide guide = new Guide();
            guide.Verify = "Проверьте, выполняется ли действие без CSRF-токена и без проверки Origin/Referer.";
            guide.Impact = "Действия от имени пользователя: смена пароля, денежные операции, настройки.";
            guide.Fix = "CSRF-токен для изменяющих запросов, SameSite=Lax/Strict, проверка Origin. Не полагайтесь только на cookie.";
            return guide;
        }

        private static Guide OpenRedirect()
        {
            Guide guide = new Guide();
            guide.Verify = "Проверьте, уводит ли параметр на внешний домен. Используйте только собственный тестовый домен.";
            guide.Impact = "Фишинг с доверенным адресом, кража токенов при редиректе.";
            guide.Fix = "Разрешайте только относительные пути или белый список доменов. Не принимайте URL целиком.";
            return guide;
        }

        private static Guide Cookie(string attribute, string keyPrefix)
        {
            Guide guide = new Guide();
            if (attribute == "HttpOnly")
            {
                guide.Verify = "Проверьте Set-Cookie: у cookie сессии должен быть HttpOnly.";
                guide.Impact = "При XSS скрипт сможет прочитать cookie и угнать сессию.";
                guide.Fix = "Добавьте HttpOnly к cookie сессии и авторизации. Не храните токены в localStorage.";
            }
            else if (attribute == "Secure")
            {
                guide.Verify = "Проверьте Set-Cookie: на HTTPS у cookie сессии должен быть Secure.";
                guide.Impact = "Cookie может уйти по HTTP и быть перехвачена.";
                guide.Fix = "Добавьте Secure ко всем cookie сессии. Настройте редирект HTTP→HTTPS.";
            }
            else
            {
                guide.Verify = "Проверьте Set-Cookie: атрибут SameSite должен быть Lax или Strict.";
                guide.Impact = "CSRF-запросы с чужих сайтов могут использовать cookie.";
                guide.Fix = "Установите SameSite=Lax или Strict. Для None обязательно Secure и осознанная необходимость.";
            }
            return guide;
        }

        private static Guide HeaderGuide(string key)
        {
            Guide guide = new Guide();
            switch (key)
            {
                case "xfo":
                    guide.Verify = "Проверьте, можно ли встроить страницу в iframe с другого домена.";
                    guide.Impact = "Кликджекинг: скрытые кнопки и действия от имени пользователя.";
                    guide.Fix = "X-Frame-Options: DENY/SAMEORIGIN и CSP frame-ancestors 'self'.";
                    break;
                case "xcto":
                    guide.Verify = "Проверьте отсутствие X-Content-Type-Options: nosniff.";
                    guide.Impact = "MIME-sniffing может превратить загруженный файл в исполняемый скрипт.";
                    guide.Fix = "Добавьте X-Content-Type-Options: nosniff на все ответы.";
                    break;
                case "hsts":
                    guide.Verify = "Проверьте Strict-Transport-Security на HTTPS-ответе.";
                    guide.Impact = "SSL stripping и перехват первого запроса.";
                    guide.Fix = "Strict-Transport-Security: max-age=31536000; includeSubDomains после проверки поддоменов.";
                    break;
                case "csp":
                    guide.Verify = "Проверьте Content-Security-Policy и режим отчётов.";
                    guide.Impact = "XSS и сторонние скрипты получают больше возможностей.";
                    guide.Fix = "Внедрите CSP через Report-Only, затем ограничьте script-src, object-src, frame-ancestors.";
                    break;
                case "permissions":
                    guide.Verify = "Проверьте Permissions-Policy.";
                    guide.Impact = "Лишние браузерные разрешения для страницы и встраиваемых компонентов.";
                    guide.Fix = "Запретите ненужные возможности: camera=(), microphone=(), geolocation=().";
                    break;
                case "referrer":
                    guide.Verify = "Проверьте заголовок Referrer-Policy в ответе.";
                    guide.Impact = "Адреса с параметрами и токенами утекают на сторонние сайты через Referer.";
                    guide.Fix = "Добавьте Referrer-Policy: strict-origin-when-cross-origin.";
                    break;
                case "https":
                    guide.Verify = "Проверьте, что сайт открывается по HTTPS и HTTP перенаправляется на HTTPS.";
                    guide.Impact = "Трафик можно прочитать и изменить при downgrade на HTTP.";
                    guide.Fix = "Включите HTTPS, редирект с HTTP и HSTS после проверки всех поддоменов.";
                    break;
                case "server-banner":
                    guide.Verify = "Посмотрите заголовок Server.";
                    guide.Impact = "Упрощает подбор эксплойтов под версию.";
                    guide.Fix = "Скройте точную версию в конфигурации сервера или reverse proxy.";
                    break;
                case "powered-by":
                    guide.Verify = "Посмотрите заголовок X-Powered-By.";
                    guide.Impact = "Раскрывает технологию и версию.";
                    guide.Fix = "Отключите X-Powered-By в настройках веб-сервера или приложения.";
                    break;
                default:
                    guide.Verify = "Проверьте соответствующий заголовок в ответе сервера.";
                    guide.Impact = "Ослабление защиты браузера.";
                    guide.Fix = "Добавьте рекомендованный заголовок безопасности.";
                    break;
            }
            return guide;
        }

        private static Guide InfoExposure(string impact)
        {
            Guide guide = new Guide();
            guide.Verify = "Проверьте ответ и убедитесь, что в нём нет внутренних путей, версий, токенов или отладочных данных.";
            guide.Impact = impact;
            guide.Fix = "Уберите лишнюю информацию из production-ответов, журналов и комментариев. Оставьте детали только в защищённом журнале.";
            return guide;
        }

        private static Guide Generic(Finding finding)
        {
            Guide guide = new Guide();
            guide.Verify = "Повторите запрос, который показывает сканер, на тестовом стенде и зафиксируйте ответ. " +
                "Не выходите за пределы согласованного периметра.";
            guide.Impact = finding.Risk == Risk.High
                ? "Потенциально серьёзная проблема: возможны утечка данных или выполнение действий от имени сервиса."
                : "Снижение защищённости или утечка информации; влияние зависит от контекста.";
            guide.Fix = finding.Solution;
            if (string.IsNullOrEmpty(guide.Fix))
            {
                guide.Fix = "Изучите рекомендацию ZAP и документацию технологии. Устраните причину, затем перепроверьте тот же сценарий.";
            }
            return guide;
        }

        private static void AddLink(Finding finding, string link)
        {
            if (string.IsNullOrEmpty(link))
            {
                return;
            }
            foreach (string existing in finding.Links)
            {
                if (string.Equals(existing, link, StringComparison.OrdinalIgnoreCase))
                {
                    return;
                }
            }
            finding.Links.Add(link);
        }
    }
}
