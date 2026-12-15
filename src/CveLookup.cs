using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using System.Threading;

namespace ZapAudit
{
    public sealed class CveLookupResult
    {
        public List<CveCandidate> Items = new List<CveCandidate>();
        public List<string> Products = new List<string>();
        public string Error;
    }

    public static class CveLookup
    {
        public static CveLookupResult Find(TargetInfo target, int maxProducts)
        {
            CveLookupResult result = new CveLookupResult();
            List<string> products = Products(target);
            if (products.Count == 0)
            {
                result.Error = "Не удалось определить технологию по заголовкам. CVE-поиск пропущен.";
                return result;
            }

            foreach (string product in products)
            {
                if (result.Products.Count >= maxProducts)
                {
                    break;
                }
                result.Products.Add(product);
            }

            for (int i = 0; i < result.Products.Count; i++)
            {
                if (i > 0)
                {
                    Thread.Sleep(6500);
                }

                try
                {
                    Query(result, result.Products[i]);
                }
                catch (Exception ex)
                {
                    if (string.IsNullOrEmpty(result.Error))
                    {
                        result.Error = ex.Message;
                    }
                }
            }

            result.Items.Sort(delegate(CveCandidate a, CveCandidate b)
            {
                return b.Published.CompareTo(a.Published);
            });

            if (result.Items.Count > 12)
            {
                result.Items.RemoveRange(12, result.Items.Count - 12);
            }

            if (result.Items.Count == 0 && string.IsNullOrEmpty(result.Error))
            {
                result.Error = "NVD не вернул CVE для определённых технологий.";
            }

            return result;
        }

        private static List<string> Products(TargetInfo target)
        {
            List<string> list = new List<string>();
            if (target == null)
            {
                return list;
            }

            string[] skip =
            {
                "cloudflare", "akamai", "sucuri", "imperva", "fastly", "cloudfront",
                "amazon", "aws", "google", "azure", "microsoft-azure", "nginx cloud",
                "openresty", "envoy", "haproxy", "varnish"
            };

            foreach (string tech in target.Technologies)
            {
                string product = tech;
                int slash = product.IndexOf('/');
                if (slash > 0)
                {
                    product = product.Substring(0, slash);
                }
                int space = product.IndexOf(' ');
                if (space > 0)
                {
                    product = product.Substring(0, space);
                }
                product = product.Trim();
                if (product.Length < 2)
                {
                    continue;
                }

                string lower = product.ToLowerInvariant();
                bool ignored = false;
                foreach (string word in skip)
                {
                    if (lower.Contains(word))
                    {
                        ignored = true;
                        break;
                    }
                }
                if (ignored)
                {
                    continue;
                }

                if (lower == "microsoft-iis") product = "IIS";
                if (lower == "asp.net") product = "ASP.NET";
                if (lower == "nginx") product = "nginx";
                if (lower == "apache") product = "Apache HTTP Server";

                bool exists = false;
                foreach (string existing in list)
                {
                    if (string.Equals(existing, product, StringComparison.OrdinalIgnoreCase))
                    {
                        exists = true;
                        break;
                    }
                }
                if (!exists)
                {
                    list.Add(product);
                }
                if (list.Count >= 4)
                {
                    break;
                }
            }

            return list;
        }

        private static void Query(CveLookupResult result, string product)
        {
            string start = DateTime.UtcNow.AddYears(-5).ToString("yyyy-MM-ddTHH:mm:ss.fff", CultureInfo.InvariantCulture);
            string end = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fff", CultureInfo.InvariantCulture);
            string url = "https://services.nvd.nist.gov/rest/json/cves/2.0" +
                         "?keywordSearch=" + Uri.EscapeDataString(product) +
                         "&resultsPerPage=20" +
                         "&pubStartDate=" + Uri.EscapeDataString(start) +
                         "&pubEndDate=" + Uri.EscapeDataString(end);

            string json = HttpUtil.GetText(url, 25000, null);
            if (string.IsNullOrEmpty(json))
            {
                if (string.IsNullOrEmpty(result.Error))
                {
                    result.Error = "NVD не ответил. Проверьте интернет или повторите позже.";
                }
                return;
            }

            Dictionary<string, object> root = Json.Object(Json.Parse(json));
            object[] vulnerabilities = Json.Array(
                root == null ? null : root.ContainsKey("vulnerabilities") ? root["vulnerabilities"] : null);
            if (vulnerabilities == null)
            {
                return;
            }

            foreach (object item in vulnerabilities)
            {
                Dictionary<string, object> wrapper = Json.Object(item);
                if (wrapper == null)
                {
                    continue;
                }
                Dictionary<string, object> cve = Json.Object(
                    wrapper.ContainsKey("cve") ? wrapper["cve"] : null);
                if (cve == null)
                {
                    continue;
                }

                CveCandidate candidate = new CveCandidate();
                candidate.Id = Json.Str(cve, "id");
                candidate.Url = "https://nvd.nist.gov/vuln/detail/" + candidate.Id;
                candidate.Product = product;

                object[] descriptions = Json.Array(
                    cve.ContainsKey("descriptions") ? cve["descriptions"] : null);
                if (descriptions != null)
                {
                    foreach (object description in descriptions)
                    {
                        Dictionary<string, object> obj = Json.Object(description);
                        if (obj != null && Json.Str(obj, "lang") == "en")
                        {
                            candidate.Summary = Json.Str(obj, "value");
                            break;
                        }
                    }
                }

                DateTime published;
                if (DateTime.TryParse(Json.Str(cve, "published"), CultureInfo.InvariantCulture,
                    DateTimeStyles.AdjustToUniversal, out published))
                {
                    candidate.Published = published;
                }

                candidate.Score = 0;
                candidate.Severity = "";
                Dictionary<string, object> metrics = Json.Object(
                    cve.ContainsKey("metrics") ? cve["metrics"] : null);
                if (metrics != null)
                {
                    string[] keys = { "cvssMetricV31", "cvssMetricV30", "cvssMetricV2" };
                    foreach (string key in keys)
                    {
                        object[] list = Json.Array(metrics.ContainsKey(key) ? metrics[key] : null);
                        if (list == null || list.Length == 0)
                        {
                            continue;
                        }
                        Dictionary<string, object> metric = Json.Object(list[0]);
                        if (metric == null)
                        {
                            continue;
                        }
                        Dictionary<string, object> data = Json.Object(
                            metric.ContainsKey("cvssData") ? metric["cvssData"] : null);
                        if (data != null)
                        {
                            candidate.Score = ParseDouble(Json.Str(data, "baseScore"));
                            candidate.Severity = Json.Str(data, "baseSeverity");
                        }
                        if (string.IsNullOrEmpty(candidate.Severity))
                        {
                            candidate.Severity = Json.Str(metric, "baseSeverity");
                        }
                        break;
                    }
                }

                if (!string.IsNullOrEmpty(candidate.Id))
                {
                    bool exists = false;
                    foreach (CveCandidate existing in result.Items)
                    {
                        if (existing.Id == candidate.Id)
                        {
                            exists = true;
                            break;
                        }
                    }
                    if (!exists)
                    {
                        result.Items.Add(candidate);
                    }
                }
            }
        }

        private static double ParseDouble(string value)
        {
            double parsed;
            double.TryParse(value, NumberStyles.Float, CultureInfo.InvariantCulture, out parsed);
            return parsed;
        }
    }
}
