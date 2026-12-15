using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace ZapAudit
{
    public static class Report
    {
        public static string BuildHtml(ScanResult result)
        {
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("<!DOCTYPE html>");
            sb.AppendLine("<html lang=\"ru\"><head><meta charset=\"utf-8\">");
            sb.AppendLine("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
            sb.AppendLine("<title>ZAP Audit — " + Fmt.Html(UrlTools.HostOf(result.InputUrl)) + "</title>");
            sb.AppendLine("<style>");
            sb.AppendLine("body{font-family:Segoe UI,Arial,sans-serif;background:#f1f5f9;color:#0f172a;margin:0;padding:28px;line-height:1.55}");
            sb.AppendLine(".wrap{max-width:1080px;margin:0 auto}");
            sb.AppendLine("h1{font-size:26px;margin:0 0 4px} h2{font-size:18px;margin:28px 0 10px} h3{font-size:15px;margin:20px 0 6px}");
            sb.AppendLine(".muted{color:#64748b}.card{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:18px 20px;margin:12px 0}");
            sb.AppendLine("table{border-collapse:collapse;width:100%;font-size:13px} th,td{text-align:left;padding:7px 9px;border-bottom:1px solid #e2e8f0;vertical-align:top}");
            sb.AppendLine("th{color:#64748b;font-weight:600;background:#f8fafc}");
            sb.AppendLine(".grid{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:14px 0}");
            sb.AppendLine(".stat{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:12px 14px}");
            sb.AppendLine(".stat b{display:block;font-size:24px;margin-top:4px}");
            sb.AppendLine(".HIGH{color:#b91c1c}.MED{color:#b45309}.LOW{color:#0369a1}.INFO{color:#475569}");
            sb.AppendLine(".tag{display:inline-block;border-radius:999px;padding:2px 9px;font-size:11px;font-weight:700;color:#fff}");
            sb.AppendLine(".tag.HIGH{background:#dc2626}.tag.MED{background:#d97706}.tag.LOW{background:#0284c7}.tag.INFO{background:#64748b}");
            sb.AppendLine(".finding{border-left:4px solid #e2e8f0}.finding.HIGH{border-left-color:#dc2626}.finding.MED{border-left-color:#d97706}.finding.LOW{border-left-color:#0284c7}.finding.INFO{border-left-color:#64748b}");
            sb.AppendLine("code{background:#f1f5f9;padding:1px 5px;border-radius:4px;font-size:12px;word-break:break-all}");
            sb.AppendLine("a{color:#2563eb} .note{background:#fff7ed;border:1px solid #fed7aa;border-radius:8px;padding:12px 14px}");
            sb.AppendLine("@media(max-width:760px){.grid{grid-template-columns:repeat(2,1fr)}body{padding:14px}}");
            sb.AppendLine("</style></head><body><div class=\"wrap\">");

            sb.AppendLine("<h1>ZAP Audit <span class=\"muted\" style=\"font-size:14px\">v" + Fmt.Html(AppInfo.Version) + "</span></h1>");
            sb.AppendLine("<div class=\"muted\">Проверка безопасности сервиса · " + Fmt.Html(result.InputUrl) + "</div>");
            sb.AppendLine("<div class=\"muted\">Начало: " + Fmt.Html(Fmt.Date(result.Started)) +
                          " · Длительность: " + Fmt.Html(Fmt.Duration(result.Finished - result.Started)) +
                          " · Режим: " + (result.ActiveScan ? "активный" : "пассивный") + "</div>");

            if (!string.IsNullOrEmpty(result.Error))
            {
                sb.AppendLine("<div class=\"note\"><b>Замечание:</b> " + Fmt.Html(result.Error) + "</div>");
            }

            sb.AppendLine("<div class=\"grid\">");
            Stat(sb, "Высоких", result.Count(Risk.High), "HIGH");
            Stat(sb, "Средних", result.Count(Risk.Medium), "MED");
            Stat(sb, "Низких", result.Count(Risk.Low), "LOW");
            Stat(sb, "Информационных", result.Count(Risk.Info), "INFO");
            sb.AppendLine("</div>");

            sb.AppendLine("<div class=\"card\">");
            sb.AppendLine("<h2 style=\"margin-top:0\">Цель</h2>");
            TargetRows(sb, result);
            sb.AppendLine("</div>");

            sb.AppendLine("<div class=\"card\">");
            sb.AppendLine("<h2 style=\"margin-top:0\">Что проверялось</h2>");
            sb.AppendLine("<table><tr><th>Параметр</th><th>Значение</th></tr>");
            Row(sb, "OWASP ZAP", string.IsNullOrEmpty(result.ZapVersion) ? "не запускался" : result.ZapVersion);
            Row(sb, "Nuclei", NucleiSummary(result));
            Row(sb, "Ffuf", FfufSummary(result));
            Row(sb, "sqlmap", SqlmapSummary(result));
            Row(sb, "PayloadsAllTheThings", PayloadsSummary(result));
            Row(sb, "Пассивный XSS", XssSummary(result));
            Row(sb, "Запись трафика", PcapSummary(result));
            Row(sb, "Найдено страниц", Fmt.Number(result.PagesFound));
            Row(sb, "Режим", result.ActiveScan ? "паук + пассивный + активный анализ" : "паук + пассивный анализ");
            Row(sb, "Находок", Fmt.Number(result.Findings.Count));
            sb.AppendLine("</table>");
            if (result.Modules.Count > 0)
            {
                sb.AppendLine("<h3>Статус модулей</h3>");
                sb.AppendLine("<table><tr><th>Модуль</th><th>Статус</th><th>Примечание</th></tr>");
                foreach (ModuleState module in result.Modules)
                {
                    string css = ModuleStatus.IsProblem(module.Status) ? " class=\"HIGH\"" : "";
                    sb.AppendLine("<tr><td>" + Fmt.Html(module.Name) + "</td><td" + css + ">" +
                                  Fmt.Html(ModuleStatus.Text(module.Status)) + "</td><td>" +
                                  Fmt.Html(module.Note) + "</td></tr>");
                }
                sb.AppendLine("</table>");
            }
            sb.AppendLine("</div>");

            if (result.Findings.Count == 0)
            {
                sb.AppendLine("<div class=\"card\"><b>Находок нет.</b> Это не гарантирует отсутствие уязвимостей: " +
                              "проверялись только доступные без авторизации страницы.</div>");
            }
            else
            {
                sb.AppendLine("<h2>Находки</h2>");
                foreach (Finding finding in result.Findings)
                {
                    FindingHtml(sb, finding);
                }
            }

            sb.AppendLine("<div class=\"card\"><h2 style=\"margin-top:0\">Ограничения</h2>");
            sb.AppendLine("<ul class=\"muted\">");
            sb.AppendLine("<li>Проверяются только страницы, доступные без авторизации и найденные пауком ZAP.</li>");
            sb.AppendLine("<li>Активный анализ может быть неполным для JavaScript-приложений и API без OpenAPI-схемы.</li>");
            sb.AppendLine("<li>CDN/WAF может скрывать origin и влиять на результаты.</li>");
            sb.AppendLine("<li>Находки ZAP и Nuclei требуют ручной проверки: возможны ложные срабатывания.</li>");
            sb.AppendLine("<li>Шаблоны Nuclei проверяют известные признаки; они не заменяют анализ бизнес-логики.</li>");
            sb.AppendLine("<li>Ffuf находит только пути из указанного словаря. sqlmap проверяет только URL с параметрами " +
                          "в режиме обнаружения, без дампа данных; отрицательный результат не гарантирует отсутствие инъекции.</li>");
            sb.AppendLine("<li>Отчёт не заменяет пентест с авторизованным доступом и анализом бизнес-логики.</li>");
            sb.AppendLine("</ul></div>");

            sb.AppendLine("<p class=\"muted\">Сформировано ZapAudit. Проверка выполнена только для указанного владельцем сервиса. " +
                          "Не используйте отчёт как разрешение на атаку чужих систем.</p>");
            sb.AppendLine("</div></body></html>");
            return sb.ToString();
        }

        public static string BuildJson(ScanResult result)
        {
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("{");
            sb.AppendLine("  \"tool\": \"ZapAudit\",");
            sb.AppendLine("  \"toolVersion\": \"" + Json.Escape(AppInfo.Version) + "\",");
            sb.AppendLine("  \"schemaVersion\": " + AppInfo.ReportSchema + ",");
            sb.AppendLine("  \"generatedAt\": \"" + Json.Escape(DateTime.Now.ToString("yyyy-MM-ddTHH:mm:ss")) + "\",");
            sb.AppendLine("  \"inputUrl\": \"" + Json.Escape(result.InputUrl) + "\",");
            sb.AppendLine("  \"started\": \"" + Json.Escape(result.Started.ToString("yyyy-MM-ddTHH:mm:ss")) + "\",");
            sb.AppendLine("  \"finished\": \"" + Json.Escape(result.Finished.ToString("yyyy-MM-ddTHH:mm:ss")) + "\",");
            sb.AppendLine("  \"activeScan\": " + (result.ActiveScan ? "true" : "false") + ",");
            sb.AppendLine("  \"includeSubdomains\": " + (result.IncludeSubdomains ? "true" : "false") + ",");
            sb.AppendLine("  \"zapVersion\": \"" + Json.Escape(result.ZapVersion) + "\",");
            sb.AppendLine("  \"nucleiVersion\": \"" + Json.Escape(result.NucleiVersion) + "\",");
            sb.AppendLine("  \"nucleiTemplates\": " + result.NucleiTemplateCount + ",");
            sb.AppendLine("  \"nucleiNote\": \"" + Json.Escape(result.NucleiNote) + "\",");
            sb.AppendLine("  \"ffufVersion\": \"" + Json.Escape(result.FfufVersion) + "\",");
            sb.AppendLine("  \"ffufPaths\": " + result.FfufPaths + ",");
            sb.AppendLine("  \"ffufNote\": \"" + Json.Escape(result.FfufNote) + "\",");
            sb.AppendLine("  \"sqlmapUrls\": " + result.SqlmapUrls + ",");
            sb.AppendLine("  \"sqlmapNote\": \"" + Json.Escape(result.SqlmapNote) + "\",");
            sb.AppendLine("  \"sqlmapVersion\": \"" + Json.Escape(result.SqlmapVersion) + "\",");
            sb.AppendLine("  \"payloadsVersion\": \"" + Json.Escape(result.PayloadsVersion) + "\",");
            sb.AppendLine("  \"payloadsEntries\": " + result.PayloadsEntries + ",");
            sb.AppendLine("  \"payloadsCategories\": " + result.PayloadsCategories + ",");
            sb.AppendLine("  \"payloadsNote\": \"" + Json.Escape(result.PayloadsNote) + "\",");
            sb.AppendLine("  \"probeRequests\": " + result.ProbeRequests + ",");
            sb.AppendLine("  \"probeUrls\": " + result.ProbeUrls + ",");
            sb.AppendLine("  \"probeNote\": \"" + Json.Escape(result.ProbeNote) + "\",");
            sb.AppendLine("  \"xssUrls\": " + result.XssUrls + ",");
            sb.AppendLine("  \"xssNote\": \"" + Json.Escape(result.XssNote) + "\",");
            sb.AppendLine("  \"pcapVersion\": \"" + Json.Escape(result.PcapVersion) + "\",");
            sb.AppendLine("  \"pcapPath\": \"" + Json.Escape(result.PcapPath) + "\",");
            sb.AppendLine("  \"pcapPackets\": " + result.PcapPackets + ",");
            sb.AppendLine("  \"pcapNote\": \"" + Json.Escape(result.PcapNote) + "\",");
            sb.AppendLine("  \"modules\": [");
            for (int i = 0; i < result.Modules.Count; i++)
            {
                ModuleState module = result.Modules[i];
                sb.Append("    { \"name\": \"").Append(Json.Escape(module.Name))
                  .Append("\", \"status\": \"").Append(Json.Escape(module.Status))
                  .Append("\", \"note\": \"").Append(Json.Escape(module.Note)).Append("\" }");
                if (i < result.Modules.Count - 1)
                {
                    sb.Append(",");
                }
                sb.AppendLine();
            }
            sb.AppendLine("  ],");
            sb.AppendLine("  \"pagesFound\": " + result.PagesFound + ",");
            sb.AppendLine("  \"discoveredUrls\": [");
            for (int i = 0; i < result.DiscoveredUrls.Count; i++)
            {
                sb.Append("    \"").Append(Json.Escape(result.DiscoveredUrls[i])).Append("\"");
                if (i < result.DiscoveredUrls.Count - 1)
                {
                    sb.Append(",");
                }
                sb.AppendLine();
            }
            sb.AppendLine("  ],");
            sb.AppendLine("  \"error\": \"" + Json.Escape(result.Error) + "\",");
            sb.AppendLine("  \"target\": {");
            TargetJson(sb, result.Target);
            sb.AppendLine("  },");
            sb.AppendLine("  \"summary\": { \"high\": " + result.Count(Risk.High) +
                          ", \"medium\": " + result.Count(Risk.Medium) +
                          ", \"low\": " + result.Count(Risk.Low) +
                          ", \"info\": " + result.Count(Risk.Info) + " },");
            sb.AppendLine("  \"findings\": [");

            for (int i = 0; i < result.Findings.Count; i++)
            {
                Finding finding = result.Findings[i];
                sb.AppendLine("    {");
                sb.AppendLine("      \"id\": \"" + Json.Escape(finding.Id) + "\",");
                sb.AppendLine("      \"title\": \"" + Json.Escape(finding.Title) + "\",");
                sb.AppendLine("      \"risk\": \"" + finding.RiskShort + "\",");
                sb.AppendLine("      \"confidence\": \"" + Json.Escape(finding.Confidence) + "\",");
                sb.AppendLine("      \"source\": \"" + Json.Escape(finding.Source) + "\",");
                sb.AppendLine("      \"url\": \"" + Json.Escape(finding.Url) + "\",");
                sb.AppendLine("      \"occurrences\": " + finding.Occurrences + ",");
                sb.AppendLine("      \"urls\": [");
                for (int j = 0; j < finding.Urls.Count; j++)
                {
                    sb.Append("        \"").Append(Json.Escape(finding.Urls[j])).Append("\"");
                    if (j < finding.Urls.Count - 1) sb.Append(',');
                    sb.AppendLine();
                }
                sb.AppendLine("      ],");
                sb.AppendLine("      \"method\": \"" + Json.Escape(finding.Method) + "\",");
                sb.AppendLine("      \"param\": \"" + Json.Escape(finding.Param) + "\",");
                sb.AppendLine("      \"cwe\": \"" + Json.Escape(finding.CweId) + "\",");
                sb.AppendLine("      \"pluginId\": \"" + Json.Escape(finding.PluginId) + "\",");
                sb.AppendLine("      \"evidence\": \"" + Json.Escape(finding.Evidence) + "\",");
                sb.AppendLine("      \"attack\": \"" + Json.Escape(finding.Attack) + "\",");
                sb.AppendLine("      \"description\": \"" + Json.Escape(finding.Description) + "\",");
                sb.AppendLine("      \"impact\": \"" + Json.Escape(finding.Impact) + "\",");
                sb.AppendLine("      \"verify\": \"" + Json.Escape(finding.Verify) + "\",");
                sb.AppendLine("      \"fix\": \"" + Json.Escape(finding.Fix) + "\",");
                sb.AppendLine("      \"links\": [");
                for (int j = 0; j < finding.Links.Count; j++)
                {
                    sb.Append("        \"").Append(Json.Escape(finding.Links[j])).Append("\"");
                    if (j < finding.Links.Count - 1) sb.Append(',');
                    sb.AppendLine();
                }
                sb.AppendLine("      ]");
                sb.Append("    }");
                if (i < result.Findings.Count - 1) sb.Append(',');
                sb.AppendLine();
            }

            sb.AppendLine("  ]");
            sb.AppendLine("}");
            return sb.ToString();
        }

        /// <summary>
        /// SARIF 2.1.0 — формат результатов сканирования для GitHub/GitLab code scanning и
        /// других CI. Уровни: High → error, Medium → warning, Low/Info → note.
        /// </summary>
        public static string BuildSarif(ScanResult result)
        {
            List<string> ruleIds = new List<string>();
            List<Finding> ruleSamples = new List<Finding>();
            foreach (Finding finding in result.Findings)
            {
                string id = SarifRuleId(finding);
                if (!ruleIds.Contains(id))
                {
                    ruleIds.Add(id);
                    ruleSamples.Add(finding);
                }
            }

            StringBuilder sb = new StringBuilder();
            sb.AppendLine("{");
            sb.AppendLine("  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",");
            sb.AppendLine("  \"version\": \"2.1.0\",");
            sb.AppendLine("  \"runs\": [ {");
            sb.AppendLine("    \"tool\": { \"driver\": {");
            sb.AppendLine("      \"name\": \"ZapAudit\",");
            sb.AppendLine("      \"version\": \"" + Json.Escape(AppInfo.Version) + "\",");
            sb.AppendLine("      \"rules\": [");
            for (int i = 0; i < ruleSamples.Count; i++)
            {
                Finding sample = ruleSamples[i];
                sb.Append("        { \"id\": \"").Append(Json.Escape(ruleIds[i])).Append("\"");
                sb.Append(", \"name\": \"").Append(Json.Escape(Fmt.Clip(sample.Title, 120))).Append("\"");
                sb.Append(", \"shortDescription\": { \"text\": \"").Append(Json.Escape(Fmt.Clip(sample.Title, 200))).Append("\" }");
                sb.Append(", \"fullDescription\": { \"text\": \"").Append(Json.Escape(Fmt.Clip(sample.Description, 1000))).Append("\" }");
                sb.Append(", \"help\": { \"text\": \"").Append(Json.Escape(Fmt.Clip(sample.Fix, 1500))).Append("\" }");
                if (sample.Links.Count > 0)
                {
                    sb.Append(", \"helpUri\": \"").Append(Json.Escape(sample.Links[0])).Append("\"");
                }
                sb.Append(", \"properties\": { \"security-severity\": \"").Append(SecuritySeverity(sample.Risk)).Append("\"");
                sb.Append(", \"tags\": [\"security\"");
                if (!string.IsNullOrEmpty(sample.CweId))
                {
                    string cwe = sample.CweId.StartsWith("CWE-", StringComparison.OrdinalIgnoreCase)
                        ? sample.CweId : "CWE-" + sample.CweId;
                    sb.Append(", \"").Append(Json.Escape(cwe)).Append("\"");
                }
                sb.Append("] } }");
                if (i < ruleSamples.Count - 1)
                {
                    sb.Append(",");
                }
                sb.AppendLine();
            }
            sb.AppendLine("      ]");
            sb.AppendLine("    } },");
            sb.AppendLine("    \"results\": [");
            for (int i = 0; i < result.Findings.Count; i++)
            {
                Finding finding = result.Findings[i];
                string uri = !string.IsNullOrEmpty(finding.Url) ? finding.Url
                    : (finding.Urls.Count > 0 ? finding.Urls[0] : result.InputUrl);
                string message = finding.Title +
                    (string.IsNullOrEmpty(finding.Param) ? "" : " · параметр " + finding.Param) +
                    (string.IsNullOrEmpty(finding.Evidence) ? "" : " · " + finding.Evidence);
                sb.Append("      { \"ruleId\": \"").Append(Json.Escape(SarifRuleId(finding))).Append("\"");
                sb.Append(", \"level\": \"").Append(SarifLevel(finding.Risk)).Append("\"");
                sb.Append(", \"message\": { \"text\": \"").Append(Json.Escape(Fmt.Clip(message, 1000))).Append("\" }");
                sb.Append(", \"locations\": [ { \"physicalLocation\": { \"artifactLocation\": { \"uri\": \"")
                  .Append(Json.Escape(uri)).Append("\" } } } ]");
                sb.Append(", \"properties\": { \"risk\": \"").Append(finding.RiskShort).Append("\"");
                sb.Append(", \"confidence\": \"").Append(Json.Escape(finding.Confidence)).Append("\"");
                sb.Append(", \"source\": \"").Append(Json.Escape(finding.Source)).Append("\"");
                sb.Append(", \"occurrences\": ").Append(finding.Occurrences).Append(" } }");
                if (i < result.Findings.Count - 1)
                {
                    sb.Append(",");
                }
                sb.AppendLine();
            }
            sb.AppendLine("    ]");
            sb.AppendLine("  } ]");
            sb.AppendLine("}");
            return sb.ToString();
        }

        public static void SaveSarif(ScanResult result, string path)
        {
            File.WriteAllText(path, BuildSarif(result), new UTF8Encoding(false));
        }

        private static string SarifRuleId(Finding finding)
        {
            string id = !string.IsNullOrEmpty(finding.Key) ? finding.Key
                : (!string.IsNullOrEmpty(finding.PluginId) ? finding.PluginId : finding.Title);
            return "zapaudit/" + (id ?? "finding");
        }

        public static string SarifLevel(Risk risk)
        {
            switch (risk)
            {
                case Risk.High: return "error";
                case Risk.Medium: return "warning";
                default: return "note";
            }
        }

        private static string SecuritySeverity(Risk risk)
        {
            switch (risk)
            {
                case Risk.High: return "8.0";
                case Risk.Medium: return "5.0";
                case Risk.Low: return "3.0";
                default: return "0.0";
            }
        }

        public static void SaveHtml(ScanResult result, string path)
        {
            File.WriteAllText(path, BuildHtml(result), new UTF8Encoding(true));
        }

        public static void SaveJson(ScanResult result, string path)
        {
            File.WriteAllText(path, BuildJson(result), new UTF8Encoding(true));
        }

        private static void Stat(StringBuilder sb, string label, int value, string css)
        {
            sb.AppendLine("<div class=\"stat\"><span class=\"muted\">" + Fmt.Html(label) +
                          "</span><b class=\"" + css + "\">" + value + "</b></div>");
        }

        private static string NucleiSummary(ScanResult result)
        {
            if (string.IsNullOrEmpty(result.NucleiVersion))
            {
                return string.IsNullOrEmpty(result.NucleiNote)
                    ? "не запускался"
                    : result.NucleiNote;
            }

            string text = "v" + result.NucleiVersion;
            if (result.NucleiTemplateCount > 0)
            {
                text += " · шаблонов: " + Fmt.Number(result.NucleiTemplateCount);
            }
            if (!string.IsNullOrEmpty(result.NucleiNote))
            {
                text += " · " + result.NucleiNote;
            }
            return text;
        }

        private static string PayloadsSummary(ScanResult result)
        {
            if (result.ProbeRequests == 0 && result.PayloadsEntries == 0)
            {
                return string.IsNullOrEmpty(result.PayloadsNote) ? "не запускались" : result.PayloadsNote;
            }
            string text = "запросов: " + Fmt.Number(result.ProbeRequests) + " · URL: " + Fmt.Number(result.ProbeUrls);
            if (result.PayloadsEntries > 0)
            {
                text += " · библиотека: " + Fmt.Number(result.PayloadsEntries) + " записей, " +
                        Fmt.Number(result.PayloadsCategories) + " категорий";
            }
            else
            {
                text += " · только встроенные payload'ы";
            }
            if (!string.IsNullOrEmpty(result.ProbeNote))
            {
                text += " · " + result.ProbeNote;
            }
            return text;
        }

        private static string FfufSummary(ScanResult result)
        {
            if (string.IsNullOrEmpty(result.FfufVersion))
            {
                return string.IsNullOrEmpty(result.FfufNote) ? "не запускался" : result.FfufNote;
            }

            string text = "v" + result.FfufVersion;
            if (result.FfufPaths > 0)
            {
                text += " · путей: " + Fmt.Number(result.FfufPaths);
            }
            if (!string.IsNullOrEmpty(result.FfufNote))
            {
                text += " · " + result.FfufNote;
            }
            return text;
        }

        private static string SqlmapSummary(ScanResult result)
        {
            if (result.SqlmapUrls == 0)
            {
                return string.IsNullOrEmpty(result.SqlmapNote) ? "не запускался" : result.SqlmapNote;
            }

            string text = (string.IsNullOrEmpty(result.SqlmapVersion) ? "" : "v" + result.SqlmapVersion + " · ") +
                          "URL: " + Fmt.Number(result.SqlmapUrls);
            if (!string.IsNullOrEmpty(result.SqlmapNote))
            {
                text += " · " + result.SqlmapNote;
            }
            return text;
        }

        private static string XssSummary(ScanResult result)
        {
            return string.IsNullOrEmpty(result.XssNote) ? "не запускался" : result.XssNote;
        }

        private static string PcapSummary(ScanResult result)
        {
            if (string.IsNullOrEmpty(result.PcapPath) && result.PcapPackets == 0)
            {
                return string.IsNullOrEmpty(result.PcapNote) ? "не записывалась" : result.PcapNote;
            }

            string text = "";
            if (!string.IsNullOrEmpty(result.PcapVersion))
            {
                text += "v" + result.PcapVersion + " · ";
            }
            if (!string.IsNullOrEmpty(result.PcapPath))
            {
                text += result.PcapPath + " · пакетов: " + Fmt.Number(result.PcapPackets);
            }
            if (!string.IsNullOrEmpty(result.PcapNote))
            {
                text += (text.Length == 0 ? "" : " · ") + result.PcapNote;
            }
            return text;
        }

        private static void TargetRows(StringBuilder sb, ScanResult result)
        {
            TargetInfo target = result.Target;
            if (target == null)
            {
                sb.AppendLine("<p class=\"muted\">Данные о цели недоступны.</p>");
                return;
            }

            sb.AppendLine("<table><tr><th>Параметр</th><th>Значение</th></tr>");
            Row(sb, "Адрес", target.InputUrl);
            Row(sb, "Финальный URL", target.FinalUrl);
            Row(sb, "HTTP-код", target.StatusCode.ToString());
            Row(sb, "Заголовок", string.IsNullOrEmpty(target.PageTitle) ? "—" : target.PageTitle);
            Row(sb, "Сервер", string.IsNullOrEmpty(target.Server) ? "—" : target.Server);
            Row(sb, "Технологии", target.Technologies.Count == 0 ? "—" : string.Join(", ", target.Technologies.ToArray()));

            foreach (IpDetails ip in target.Addresses)
            {
                string text = ip.Address;
                if (!string.IsNullOrEmpty(ip.Country))
                {
                    text += " · " + ip.Country + (string.IsNullOrEmpty(ip.City) ? "" : ", " + ip.City);
                }
                if (!string.IsNullOrEmpty(ip.Org)) text += " · " + ip.Org;
                if (!string.IsNullOrEmpty(ip.Asn)) text += " · " + ip.Asn;
                if (ip.IsCdn) text += " · CDN/WAF";
                Row(sb, "IP", text);
            }

            if (target.CdnDetected)
            {
                Row(sb, "CDN/WAF", target.CdnNote);
            }
            if (target.TlsExpires.HasValue)
            {
                Row(sb, "TLS-сертификат", "до " + Fmt.Date(target.TlsExpires.Value) +
                    (string.IsNullOrEmpty(target.TlsIssuer) ? "" : " · " + target.TlsIssuer));
            }
            sb.AppendLine("</table>");

            if (target.Headers.Count > 0)
            {
                sb.AppendLine("<h3>Заголовки ответа</h3><table><tr><th>Заголовок</th><th>Значение</th></tr>");
                foreach (HeaderItem header in target.Headers)
                {
                    Row(sb, header.Name, header.Value);
                }
                sb.AppendLine("</table>");
            }
        }

        private static void FindingHtml(StringBuilder sb, Finding finding)
        {
            string css = finding.RiskShort;
            sb.AppendLine("<div class=\"card finding " + css + "\">");
            sb.AppendLine("<span class=\"tag " + css + "\">" + finding.RiskText.ToUpperInvariant() + "</span> " +
                          "<b style=\"font-size:16px\">" + Fmt.Html(finding.Title) + "</b>");
            sb.AppendLine("<div class=\"muted\" style=\"font-size:12px;margin:6px 0 12px\">" +
                          Fmt.Html(finding.Source) +
                          (string.IsNullOrEmpty(finding.Confidence) ? "" : " · уверенность: " + Fmt.Html(finding.Confidence)) +
                          (string.IsNullOrEmpty(finding.CweId) || finding.CweId == "0" ? "" : " · CWE-" + Fmt.Html(finding.CweId)) +
                          (finding.Urls.Count > 1 ? " · адресов: " + finding.Urls.Count : "") +
                          "</div>");

            sb.AppendLine("<table>");
            if (!string.IsNullOrEmpty(finding.Url)) Row(sb, "URL", finding.Url);
            if (finding.Urls.Count > 1) UrlsRow(sb, finding.Urls);
            if (!string.IsNullOrEmpty(finding.Method)) Row(sb, "Метод", finding.Method);
            if (!string.IsNullOrEmpty(finding.Param)) Row(sb, "Параметр", finding.Param);
            if (!string.IsNullOrEmpty(finding.Evidence)) Row(sb, "Доказательство", finding.Evidence);
            if (!string.IsNullOrEmpty(finding.Attack)) Row(sb, "Тестовый ввод", finding.Attack);
            sb.AppendLine("</table>");

            Section(sb, "Что это", finding.Description);
            Section(sb, "Как проверить", finding.Verify);
            Section(sb, "Чем опасно", finding.Impact);
            Section(sb, "Как исправить", string.IsNullOrEmpty(finding.Fix) ? finding.Solution : finding.Fix);

            if (finding.Links.Count > 0)
            {
                sb.AppendLine("<h3>Ссылки</h3><ul>");
                foreach (string link in finding.Links)
                {
                    sb.AppendLine("<li><a href=\"" + Fmt.Html(link) + "\" target=\"_blank\" rel=\"noopener noreferrer\">" +
                                  Fmt.Html(link) + "</a></li>");
                }
                sb.AppendLine("</ul>");
            }

            sb.AppendLine("</div>");
        }

        private static void Section(StringBuilder sb, string title, string text)
        {
            if (string.IsNullOrEmpty(text))
            {
                return;
            }
            sb.AppendLine("<h3>" + Fmt.Html(title) + "</h3>");
            sb.AppendLine("<div>" + Fmt.Html(text).Replace("\n", "<br>") + "</div>");
        }

        private static void Row(StringBuilder sb, string name, string value)
        {
            sb.AppendLine("<tr><td class=\"muted\">" + Fmt.Html(name) + "</td><td>" +
                          Fmt.Html(value) + "</td></tr>");
        }

        private static void UrlsRow(StringBuilder sb, List<string> urls)
        {
            StringBuilder cells = new StringBuilder();
            int limit = Math.Min(10, urls.Count);
            for (int i = 0; i < limit; i++)
            {
                if (i > 0)
                {
                    cells.Append("<br>");
                }
                cells.Append(Fmt.Html(urls[i]));
            }
            if (urls.Count > limit)
            {
                cells.Append("<br>… ещё " + (urls.Count - limit));
            }
            sb.AppendLine("<tr><td class=\"muted\">Адреса</td><td>" + cells + "</td></tr>");
        }

        private static void TargetJson(StringBuilder sb, TargetInfo target)
        {
            if (target == null)
            {
                sb.AppendLine("    \"available\": false");
                return;
            }

            sb.AppendLine("    \"host\": \"" + Json.Escape(target.Host) + "\",");
            sb.AppendLine("    \"finalUrl\": \"" + Json.Escape(target.FinalUrl) + "\",");
            sb.AppendLine("    \"statusCode\": " + target.StatusCode + ",");
            sb.AppendLine("    \"server\": \"" + Json.Escape(target.Server) + "\",");
            sb.AppendLine("    \"poweredBy\": \"" + Json.Escape(target.PoweredBy) + "\",");
            sb.AppendLine("    \"title\": \"" + Json.Escape(target.PageTitle) + "\",");
            sb.AppendLine("    \"cdn\": " + (target.CdnDetected ? "true" : "false") + ",");
            sb.AppendLine("    \"technologies\": [");
            for (int i = 0; i < target.Technologies.Count; i++)
            {
                sb.Append("      \"").Append(Json.Escape(target.Technologies[i])).Append("\"");
                if (i < target.Technologies.Count - 1) sb.Append(',');
                sb.AppendLine();
            }
            sb.AppendLine("    ],");
            sb.AppendLine("    \"addresses\": [");
            for (int i = 0; i < target.Addresses.Count; i++)
            {
                IpDetails ip = target.Addresses[i];
                sb.AppendLine("      { \"address\": \"" + Json.Escape(ip.Address) +
                              "\", \"country\": \"" + Json.Escape(ip.Country) +
                              "\", \"city\": \"" + Json.Escape(ip.City) +
                              "\", \"org\": \"" + Json.Escape(ip.Org) +
                              "\", \"asn\": \"" + Json.Escape(ip.Asn) +
                              "\", \"cdn\": " + (ip.IsCdn ? "true" : "false") + " }");
                if (i < target.Addresses.Count - 1) sb.AppendLine(",");
            }
            sb.AppendLine("    ]");
        }
    }
}
