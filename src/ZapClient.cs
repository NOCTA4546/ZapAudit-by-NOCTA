using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Text;
using System.Web.Script.Serialization;

namespace ZapAudit
{
    public sealed class ZapApiException : Exception
    {
        public ZapApiException(string message) : base(message)
        {
        }
    }

    public sealed class ZapClient
    {
        private readonly string _baseUrl;
        private readonly string _key;

        public ZapClient(int port, string key)
        {
            _baseUrl = "http://127.0.0.1:" + port + "/JSON/";
            _key = key;
        }

        public string Version()
        {
            Dictionary<string, object> result = View("core", "version", null);
            return Json.Str(result, "version");
        }

        public void Shutdown()
        {
            try
            {
                Action("core", "shutdown", null);
            }
            catch
            {
                // Shutdown often drops the connection before replying.
            }
        }

        public void NewContext(string name)
        {
            Dictionary<string, string> args = new Dictionary<string, string>();
            args["contextName"] = name;
            Action("context", "newContext", args);
        }

        public void IncludeInContext(string name, string regex)
        {
            Dictionary<string, string> args = new Dictionary<string, string>();
            args["contextName"] = name;
            args["regex"] = regex;
            Action("context", "includeInContext", args);
        }

        public void ExcludeFromContext(string name, string regex)
        {
            Dictionary<string, string> args = new Dictionary<string, string>();
            args["contextName"] = name;
            args["regex"] = regex;
            Action("context", "excludeFromContext", args);
        }

        public string SpiderScan(string url, string contextName, int maxChildren)
        {
            Dictionary<string, string> args = new Dictionary<string, string>();
            args["url"] = url;
            args["maxChildren"] = maxChildren.ToString();
            args["recurse"] = "true";
            args["contextName"] = contextName;
            args["subtreeOnly"] = "false";
            Dictionary<string, object> result = Action("spider", "scan", args);
            return Json.Str(result, "scan");
        }

        public int SpiderStatus(string scanId)
        {
            Dictionary<string, string> args = new Dictionary<string, string>();
            args["scanId"] = scanId;
            Dictionary<string, object> result = View("spider", "status", args);
            return Json.Int(result, "status");
        }

        public void SpiderStop(string scanId)
        {
            Dictionary<string, string> args = new Dictionary<string, string>();
            args["scanId"] = scanId;
            try { Action("spider", "stop", args); } catch { }
        }

        public int SpiderResults(string scanId)
        {
            Dictionary<string, string> args = new Dictionary<string, string>();
            args["scanId"] = scanId;
            Dictionary<string, object> result = View("spider", "results", args);
            object[] items = Json.Array(result == null ? null : result.ContainsKey("results") ? result["results"] : null);
            return items == null ? 0 : items.Length;
        }

        /// <summary>
        /// Адреса, которые паук реально обошёл. Нужны для карты endpoint'ов
        /// и выбора URL с параметрами для проверки инъекций.
        /// </summary>
        public List<string> SpiderUrls(string scanId)
        {
            List<string> urls = new List<string>();
            try
            {
                Dictionary<string, string> args = new Dictionary<string, string>();
                args["scanId"] = scanId;
                Dictionary<string, object> result = View("spider", "results", args);
                object[] items = Json.Array(result == null ? null : result.ContainsKey("results") ? result["results"] : null);
                if (items == null)
                {
                    return urls;
                }
                foreach (object item in items)
                {
                    string url = Convert.ToString(item);
                    if (!string.IsNullOrEmpty(url) && !urls.Contains(url))
                    {
                        urls.Add(url);
                    }
                }
            }
            catch { }
            return urls;
        }

        /// <summary>Запрос URL через ZAP: адрес попадает в дерево сайта и в область паука.</summary>
        public void AccessUrl(string url)
        {
            Dictionary<string, string> args = new Dictionary<string, string>();
            args["url"] = url;
            args["followRedirects"] = "false";
            Action("core", "accessUrl", args);
        }

        public int PassiveRecordsToScan()
        {
            Dictionary<string, object> result = View("pscan", "recordsToScan", null);
            return Json.Int(result, "recordsToScan");
        }

        public void AddScanPolicy(string name)
        {
            Dictionary<string, string> args = new Dictionary<string, string>();
            args["scanPolicyName"] = name;
            args["alertThreshold"] = "Medium";
            args["attackStrength"] = "Low";
            try
            {
                Action("ascan", "addScanPolicy", args);
            }
            catch
            {
                // If the policy already exists, keep going.
            }
        }

        public string ActiveScan(string url, string contextName, string policyName)
        {
            Dictionary<string, string> args = new Dictionary<string, string>();
            args["url"] = url;
            args["recurse"] = "true";
            args["inScopeOnly"] = "true";
            args["scanPolicyName"] = policyName;
            args["method"] = "";
            args["postData"] = "";
            Dictionary<string, object> result = Action("ascan", "scan", args);
            return Json.Str(result, "scan");
        }

        public int ActiveStatus(string scanId)
        {
            Dictionary<string, string> args = new Dictionary<string, string>();
            args["scanId"] = scanId;
            Dictionary<string, object> result = View("ascan", "status", args);
            return Json.Int(result, "status");
        }

        public void ActiveStop(string scanId)
        {
            Dictionary<string, string> args = new Dictionary<string, string>();
            args["scanId"] = scanId;
            try { Action("ascan", "stop", args); } catch { }
        }

        public List<Dictionary<string, object>> Alerts(int count)
        {
            List<Dictionary<string, object>> list = new List<Dictionary<string, object>>();
            int start = 0;
            while (start < count)
            {
                Dictionary<string, string> args = new Dictionary<string, string>();
                args["start"] = start.ToString();
                args["count"] = Math.Min(500, count - start).ToString();
                Dictionary<string, object> result = View("core", "alerts", args);
                object[] items = Json.Array(result == null ? null : result.ContainsKey("alerts") ? result["alerts"] : null);
                if (items == null || items.Length == 0)
                {
                    break;
                }

                foreach (object item in items)
                {
                    Dictionary<string, object> alert = Json.Object(item);
                    if (alert != null)
                    {
                        list.Add(alert);
                    }
                }

                if (items.Length < 500)
                {
                    break;
                }
                start += items.Length;
            }
            return list;
        }

        public int CountUrls()
        {
            try
            {
                Dictionary<string, object> result = View("core", "urls", null);
                object[] items = Json.Array(result == null ? null : result.ContainsKey("urls") ? result["urls"] : null);
                return items == null ? 0 : items.Length;
            }
            catch
            {
                return 0;
            }
        }

        public Dictionary<string, object> View(string component, string operation, Dictionary<string, string> args)
        {
            return Request("view", component, operation, args);
        }

        public Dictionary<string, object> Action(string component, string operation, Dictionary<string, string> args)
        {
            return Request("action", component, operation, args);
        }

        private Dictionary<string, object> Request(string kind, string component, string operation,
            Dictionary<string, string> args)
        {
            StringBuilder url = new StringBuilder();
            url.Append(_baseUrl).Append(component).Append('/').Append(kind).Append('/')
               .Append(operation).Append("/?apikey=").Append(Uri.EscapeDataString(_key));

            if (args != null)
            {
                foreach (KeyValuePair<string, string> pair in args)
                {
                    url.Append('&').Append(Uri.EscapeDataString(pair.Key)).Append('=')
                       .Append(Uri.EscapeDataString(pair.Value == null ? "" : pair.Value));
                }
            }

            HttpWebRequest request = (HttpWebRequest)WebRequest.Create(url.ToString());
            request.Method = "GET";
            request.Proxy = null;
            request.KeepAlive = false;
            request.Timeout = 30000;
            request.ReadWriteTimeout = 30000;
            request.UserAgent = "ZapAudit/" + AppInfo.Version;

            string body;
            try
            {
                using (HttpWebResponse response = (HttpWebResponse)request.GetResponse())
                using (StreamReader reader = new StreamReader(response.GetResponseStream(), Encoding.UTF8))
                {
                    body = reader.ReadToEnd();
                }
            }
            catch (WebException ex)
            {
                string detail = "";
                if (ex.Response != null)
                {
                    try
                    {
                        using (StreamReader reader = new StreamReader(ex.Response.GetResponseStream(), Encoding.UTF8))
                        {
                            detail = reader.ReadToEnd();
                        }
                    }
                    catch { }
                }
                throw new ZapApiException("ZAP API " + component + "/" + operation + ": " +
                    ex.Message + (detail == "" ? "" : " — " + Fmt.Clip(detail, 300)));
            }

            if (string.IsNullOrEmpty(body))
            {
                return new Dictionary<string, object>();
            }

            object parsed;
            try
            {
                parsed = Json.Parse(body);
            }
            catch (Exception ex)
            {
                throw new ZapApiException("Некорректный ответ ZAP: " + ex.Message);
            }

            Dictionary<string, object> result = Json.Object(parsed);
            if (result == null)
            {
                throw new ZapApiException("Неожиданный ответ ZAP: " + Fmt.Clip(body, 300));
            }

            if (result.ContainsKey("code") && result.ContainsKey("message") &&
                !result.ContainsKey("Result") && !result.ContainsKey("version"))
            {
                throw new ZapApiException("ZAP: " + Json.Str(result, "message"));
            }

            return result;
        }
    }
}
