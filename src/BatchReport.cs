using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace ZapAudit
{
    /// <summary>
    /// Сводный отчёт по списку сайтов: HTML для чтения и JSON для автоматизации.
    /// Сайты отсортированы по риску: сначала высокий, затем средний, низкий и инфо.
    /// </summary>
    public static class BatchReport
    {
        public static string BuildHtml(BatchResult batch)
        {
            List<BatchItem> items = batch == null ? new List<BatchItem>() : batch.SortedItems();
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("<!DOCTYPE html>");
            sb.AppendLine("<html lang=\"ru\"><head><meta charset=\"utf-8\">");
            sb.AppendLine("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
            sb.AppendLine("<title>ZAP Audit — список сайтов</title>");
            sb.AppendLine("<style>");
            sb.AppendLine("body{font-family:Segoe UI,Arial,sans-serif;background:#f1f5f9;color:#0f172a;margin:0;padding:28px;line-height:1.55}");
            sb.AppendLine(".wrap{max-width:1120px;margin:0 auto}");
            sb.AppendLine("h1{font-size:26px;margin:0 0 4px} h2{font-size:18px;margin:26px 0 10px}");
            sb.AppendLine(".muted{color:#64748b}.card{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:18px 20px;margin:12px 0}");
            sb.AppendLine("table{border-collapse:collapse;width:100%;font-size:13px} th,td{text-align:left;padding:7px 9px;border-bottom:1px solid #e2e8f0;vertical-align:top}");
            sb.AppendLine("th{color:#64748b;font-weight:600;background:#f8fafc}");
            sb.AppendLine(".grid{display:grid;grid-template-columns:repeat(6,1fr);gap:10px;margin:14px 0}");
            sb.AppendLine(".stat{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:12px 14px}");
            sb.AppendLine(".stat b{display:block;font-size:24px;margin-top:4px}");
            sb.AppendLine(".HIGH{color:#b91c1c}.MED{color:#b45309}.LOW{color:#0369a1}.INFO{color:#475569}");
            sb.AppendLine(".tag{display:inline-block;border-radius:999px;padding:2px 9px;font-size:11px;font-weight:700;color:#fff}");
            sb.AppendLine(".tag.HIGH{background:#dc2626}.tag.MED{background:#d97706}.tag.LOW{background:#0284c7}.tag.INFO{background:#64748b}");
            sb.AppendLine("tr.row-HIGH{background:#fef2f2} tr.row-MED{background:#fffbeb} tr.row-LOW{background:#eff6ff}");
            sb.AppendLine("tr.row-ERR{background:#fff7ed}");
            sb.AppendLine("details{border:1px solid #e2e8f0;border-radius:10px;background:#fff;margin:9px 0;padding:10px 14px}");
            sb.AppendLine("details.HIGH{border-left:5px solid #dc2626} details.MED{border-left:5px solid #d97706}");
            sb.AppendLine("details.LOW{border-left:5px solid #0284c7} details.INFO{border-left:5px solid #64748b}");
            sb.AppendLine("summary{cursor:pointer;font-weight:600} ul{margin:8px 0 0 18px;padding:0}");
            sb.AppendLine("li{margin:3px 0} code{background:#f1f5f9;padding:1px 5px;border-radius:4px;font-size:12px;word-break:break-all}");
            sb.AppendLine("a{color:#2563eb}.note{background:#fff7ed;border:1px solid #fed7aa;border-radius:8px;padding:12px 14px}");
            sb.AppendLine("@media(max-width:820px){.grid{grid-template-columns:repeat(3,1fr)}body{padding:14px}}");
            sb.AppendLine("</style></head><body><div class=\"wrap\">");

            sb.AppendLine("<h1>ZAP Audit <span class=\"muted\" style=\"font-size:14px\">v" +
                          Fmt.Html(AppInfo.Version) + "</span></h1>");
            sb.AppendLine("<div class=\"muted\">Пакетная проверка списка сайтов · " +
                          Fmt.Html(batch == null ? "" : batch.Source) + "</div>");
            sb.AppendLine("<div class=\"muted\">Начало: " +
                          Fmt.Html(batch == null ? "" : Fmt.Date(batch.Started)) +
                          " · Длительность: " +
                          Fmt.Html(batch == null ? "" : Fmt.Duration(batch.Finished - batch.Started)) +
                          " · Режим: " + (batch != null && batch.ActiveScan ? "активный" : "пассивный") +
                          " · Сайтов: " + (items.Count) + "</div>");

            if (batch != null && !string.IsNullOrEmpty(batch.Error))
            {
                sb.AppendLine("<div class=\"note\"><b>Замечание:</b> " + Fmt.Html(batch.Error) + "</div>");
            }

            int high = batch == null ? 0 : batch.CountSites(Risk.High);
            int medium = batch == null ? 0 : batch.CountSites(Risk.Medium);
            int low = batch == null ? 0 : batch.CountSites(Risk.Low);
            int info = batch == null ? 0 : batch.CountSites(Risk.Info);
            int errors = batch == null ? 0 : batch.CountErrors();

            sb.AppendLine("<div class=\"grid\">");
            Stat(sb, "Сайтов", items.Count, "");
            Stat(sb, "Высокий", high, "HIGH");
            Stat(sb, "Средний", medium, "MED");
            Stat(sb, "Низкий", low, "LOW");
            Stat(sb, "Инфо / чисто", info, "INFO");
            Stat(sb, "Ошибки", errors, "MED");
            sb.AppendLine("</div>");

            sb.AppendLine("<div class=\"card\"><h2 style=\"margin-top:0\">Сайты по риску</h2>");
            if (items.Count == 0)
            {
                sb.AppendLine("<p class=\"muted\">Список пуст: проверять было нечего.</p>");
            }
            else
            {
                sb.AppendLine("<table><tr><th>Риск</th><th>Сайт</th><th>Находок</th>" +
                              "<th>High / Med / Low / Info</th><th>HTTP</th><th>Статус</th></tr>");
                foreach (BatchItem item in items)
                {
                    string risk = item.Failed ? "ERR" : item.RiskShort;
                    string css = item.Failed ? "row-ERR" : "row-" + risk;
                    sb.AppendLine("<tr class=\"" + css + "\">");
                    sb.AppendLine("<td><span class=\"tag " + (item.Failed ? "MED" : risk) + "\">" +
                                  (item.Failed ? "ERR" : risk) + "</span></td>");
                    sb.AppendLine("<td>" + Fmt.Html(item.Url) +
                                  (string.IsNullOrEmpty(item.Source)
                                      ? ""
                                      : "<br><span class=\"muted\">" + Fmt.Html(item.Source) + "</span>") +
                                  "</td>");
                    sb.AppendLine("<td>" + item.FindingsCount + "</td>");
                    sb.AppendLine("<td>" + item.Count(Risk.High) + " / " + item.Count(Risk.Medium) +
                                  " / " + item.Count(Risk.Low) + " / " + item.Count(Risk.Info) + "</td>");
                    sb.AppendLine("<td>" + (item.Result == null || item.Result.Target == null
                        ? "—" : item.Result.Target.StatusCode.ToString()) + "</td>");
                    sb.AppendLine("<td>" + Fmt.Html(StatusText(item)) + "</td>");
                    sb.AppendLine("</tr>");
                }
                sb.AppendLine("</table>");
            }
            sb.AppendLine("</div>");

            if (items.Count > 0)
            {
                sb.AppendLine("<h2>Подробности по сайтам</h2>");
                foreach (BatchItem item in items)
                {
                    string css = item.Failed ? "MED" : item.RiskShort;
                    sb.AppendLine("<details class=\"" + css + "\">");
                    sb.AppendLine("<summary><span class=\"tag " + css + "\">" +
                                  (item.Failed ? "ERR" : item.RiskShort) + "</span> " +
                                  Fmt.Html(item.Url) + " · находок " + item.FindingsCount +
                                  " · " + Fmt.Html(Fmt.Duration(item.Finished - item.Started)) +
                                  "</summary>");
                    sb.AppendLine("<p class=\"muted\">" + Fmt.Html(StatusText(item)) + "</p>");
                    if (item.Result != null && item.Result.Target != null)
                    {
                        sb.AppendLine("<p class=\"muted\">HTTP " + item.Result.Target.StatusCode +
                                      " · " + Fmt.Html(item.Result.Target.FinalUrl) +
                                      (string.IsNullOrEmpty(item.Result.Target.Server)
                                          ? "" : " · сервер: " + Fmt.Html(item.Result.Target.Server)) +
                                      "</p>");
                    }
                    if (item.Result != null && item.Result.Findings.Count > 0)
                    {
                        sb.AppendLine("<ul>");
                        foreach (Finding finding in item.Result.Findings)
                        {
                            sb.AppendLine("<li><span class=\"" + finding.RiskShort + "\"><b>" +
                                          finding.RiskShort + "</b></span> " +
                                          Fmt.Html(finding.Title) +
                                          (string.IsNullOrEmpty(finding.Url)
                                              ? "" : " — <code>" + Fmt.Html(finding.Url) + "</code>") +
                                          "</li>");
                        }
                        sb.AppendLine("</ul>");
                    }
                    sb.AppendLine("</details>");
                }
            }

            sb.AppendLine("<div class=\"card\"><h2 style=\"margin-top:0\">Ограничения</h2>");
            sb.AppendLine("<ul class=\"muted\">");
            sb.AppendLine("<li>Проверка выполняется последовательно, по одному сайту; общий таймаут складывается из проверок.</li>");
            sb.AppendLine("<li>Ошибка одного сайта не отменяет остальные: в таблице будет статус «ошибка».</li>");
            sb.AppendLine("<li>Проверяются только страницы, доступные без авторизации и найденные пауком ZAP.</li>");
            sb.AppendLine("<li>Активный анализ и пробы запускаются только по явному подтверждению владельца.</li>");
            sb.AppendLine("<li>Находки требуют ручной проверки: возможны ложные срабатывания.</li>");
            sb.AppendLine("</ul></div>");
            sb.AppendLine("<p class=\"muted\">Сформировано ZapAudit. Проверка выполнена только для сервисов, " +
                          "на которые есть разрешение владельца.</p>");
            sb.AppendLine("</div></body></html>");
            return sb.ToString();
        }

        public static string BuildJson(BatchResult batch)
        {
            List<BatchItem> items = batch == null ? new List<BatchItem>() : batch.SortedItems();
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("{");
            sb.AppendLine("  \"tool\": \"ZapAudit\",");
            sb.AppendLine("  \"toolVersion\": \"" + Json.Escape(AppInfo.Version) + "\",");
            sb.AppendLine("  \"schemaVersion\": " + AppInfo.ReportSchema + ",");
            sb.AppendLine("  \"kind\": \"batch\",");
            sb.AppendLine("  \"generatedAt\": \"" +
                          Json.Escape(DateTime.Now.ToString("yyyy-MM-ddTHH:mm:ss")) + "\",");
            sb.AppendLine("  \"source\": \"" + Json.Escape(batch == null ? "" : batch.Source) + "\",");
            sb.AppendLine("  \"format\": \"" + Json.Escape(batch == null ? "" : batch.Format) + "\",");
            sb.AppendLine("  \"started\": \"" +
                          Json.Escape(batch == null ? "" : batch.Started.ToString("yyyy-MM-ddTHH:mm:ss")) + "\",");
            sb.AppendLine("  \"finished\": \"" +
                          Json.Escape(batch == null ? "" : batch.Finished.ToString("yyyy-MM-ddTHH:mm:ss")) + "\",");
            sb.AppendLine("  \"activeScan\": " + (batch != null && batch.ActiveScan ? "true" : "false") + ",");
            sb.AppendLine("  \"sitesTotal\": " + items.Count + ",");
            sb.AppendLine("  \"error\": \"" + Json.Escape(batch == null ? "" : batch.Error) + "\",");
            sb.AppendLine("  \"summary\": { \"high\": " + (batch == null ? 0 : batch.CountSites(Risk.High)) +
                          ", \"medium\": " + (batch == null ? 0 : batch.CountSites(Risk.Medium)) +
                          ", \"low\": " + (batch == null ? 0 : batch.CountSites(Risk.Low)) +
                          ", \"info\": " + (batch == null ? 0 : batch.CountSites(Risk.Info)) +
                          ", \"errors\": " + (batch == null ? 0 : batch.CountErrors()) +
                          ", \"findings\": " + (batch == null ? 0 : batch.TotalFindings) + " },");
            sb.AppendLine("  \"sites\": [");
            for (int i = 0; i < items.Count; i++)
            {
                BatchItem item = items[i];
                sb.AppendLine("    {");
                sb.AppendLine("      \"url\": \"" + Json.Escape(item.Url) + "\",");
                sb.AppendLine("      \"source\": \"" + Json.Escape(item.Source) + "\",");
                sb.AppendLine("      \"status\": \"" + Json.Escape(item.Status) + "\",");
                sb.AppendLine("      \"error\": \"" + Json.Escape(item.Error) + "\",");
                sb.AppendLine("      \"risk\": \"" + Json.Escape(item.RiskShort) + "\",");
                sb.AppendLine("      \"findings\": " + item.FindingsCount + ",");
                sb.AppendLine("      \"counts\": { \"high\": " + item.Count(Risk.High) +
                              ", \"medium\": " + item.Count(Risk.Medium) +
                              ", \"low\": " + item.Count(Risk.Low) +
                              ", \"info\": " + item.Count(Risk.Info) + " },");
                sb.AppendLine("      \"httpStatus\": " +
                              (item.Result == null || item.Result.Target == null
                                  ? "0" : item.Result.Target.StatusCode.ToString()) + ",");
                sb.AppendLine("      \"finalUrl\": \"" +
                              Json.Escape(item.Result == null || item.Result.Target == null
                                  ? "" : item.Result.Target.FinalUrl) + "\",");
                sb.AppendLine("      \"started\": \"" + Json.Escape(item.Started.ToString("yyyy-MM-ddTHH:mm:ss")) + "\",");
                sb.AppendLine("      \"finished\": \"" + Json.Escape(item.Finished.ToString("yyyy-MM-ddTHH:mm:ss")) + "\",");
                sb.AppendLine("      \"findingsList\": [");
                if (item.Result != null)
                {
                    for (int j = 0; j < item.Result.Findings.Count; j++)
                    {
                        Finding finding = item.Result.Findings[j];
                        sb.Append("        { \"title\": \"").Append(Json.Escape(finding.Title))
                          .Append("\", \"risk\": \"").Append(Json.Escape(finding.RiskShort))
                          .Append("\", \"url\": \"").Append(Json.Escape(finding.Url))
                          .Append("\" }");
                        if (j < item.Result.Findings.Count - 1)
                        {
                            sb.Append(',');
                        }
                        sb.AppendLine();
                    }
                }
                sb.AppendLine("      ]");
                sb.Append("    }");
                if (i < items.Count - 1)
                {
                    sb.Append(',');
                }
                sb.AppendLine();
            }
            sb.AppendLine("  ]");
            sb.AppendLine("}");
            return sb.ToString();
        }

        public static void SaveHtml(BatchResult batch, string path)
        {
            File.WriteAllText(path, BuildHtml(batch), new UTF8Encoding(true));
        }

        public static void SaveJson(BatchResult batch, string path)
        {
            File.WriteAllText(path, BuildJson(batch), new UTF8Encoding(true));
        }

        private static void Stat(StringBuilder sb, string label, int value, string css)
        {
            sb.AppendLine("<div class=\"stat\"><span class=\"muted\">" + Fmt.Html(label) +
                          "</span><b class=\"" + css + "\">" + value + "</b></div>");
        }

        private static string StatusText(BatchItem item)
        {
            if (item.Status == "pending")
            {
                return "ожидает проверки";
            }
            if (item.Status == "running")
            {
                return "проверяется";
            }
            if (item.Status == "cancelled")
            {
                return "отменено";
            }
            if (item.Status == "error")
            {
                return "ошибка: " + Fmt.Clip(item.Error, 300);
            }
            if (item.Result != null && !string.IsNullOrEmpty(item.Result.Error))
            {
                return "проверен с замечанием: " + Fmt.Clip(item.Result.Error, 300);
            }
            if (item.FindingsCount == 0)
            {
                return "проверен, находок нет";
            }
            return "проверен: " + item.FindingsCount + " находок";
        }
    }
}
