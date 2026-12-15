# ZapAudit

Настольное приложение для Windows, которое проверяет безопасность **своего** сайта
или сервиса: определяет IP и местоположение, анализирует HTTP/TLS, запускает
OWASP ZAP и (по желанию) Nuclei, ffuf, sqlmap и безопасные пробы по библиотеке
PayloadsAllTheThings, а затем формирует отчёт HTML/JSON. Отдельный режим измеряет
поведение сервиса под управляемой нагрузкой k6. Для нескольких сайтов сразу есть
пакетная проверка: список берётся из Excel, Word, TXT/CSV или вставляется вручную,
результаты группируются по риску — сначала сайты с высоким риском.

> ⚠️ **Только свои сервисы.** Запускайте проверку лишь для своих сервисов или при
> наличии письменного разрешения. Проверка чужих сайтов без разрешения может быть
> незаконной. Приложение не является DDoS-инструментом, не меняет IP, не использует
> прокси, ботнеты и не обходит блокировки.

---

## Статус проекта

| Параметр | Значение |
|---|---|
| Версия сборки | 1.6 (`AppInfo.Version`: GUI, CLI `--version`, отчёты) |
| Платформа | Windows 10/11 x64 |
| Стек | C# 5, WinForms, .NET Framework 4.8 |
| Сборка | `csc.exe` из .NET Framework, portable EXE, без установщика |
| Самотест | **258 / 258** |
| Запись трафика | Wireshark/tshark 5.0.0 (опционально, автопоиск) |
| Последняя проверка | 15.12.2026 (см. §13) |
| VCS | git не инициализирован — рекомендуется `git init` (`.gitignore` уже есть) |

---

## 1. Что делает

- **Цель**: DNS, A/AAAA, reverse DNS, страна/город/провайдер/ASN, признаки CDN/WAF;
  HTTPS, сертификат, редирект, заголовки безопасности, cookie.
- **OWASP ZAP** (headless): паук, пассивный анализ, активный анализ по явному
  подтверждению, низкая агрессивность, ограничение по времени.
- **Nuclei** (опционально): CVE, панели, конфиги, утечки, ошибки настройки.
- **ffuf** (опционально): поиск скрытых путей по словарю (панели, бэкапы, `.git`, `.env`).
- **sqlmap** (опционально): **только обнаружение** SQL-инъекций на URL с параметрами,
  без дампа данных, чтения файлов и команд ОС.
- **PayloadsAllTheThings** (опционально): библиотека payload'ов с поиском и
  **безопасными** пробами (XSS, SSTI, open redirect, CRLF, traversal, SQL error).
- **CVE** (опционально): кандидаты из NVD по баннерам/технологиям.
- **Пассивный XSS**: поиск отражений параметров в HTML без отправки payload'ов.
- **Wireshark** (опционально): запись трафика скана в `.pcapng` для разбора в Wireshark.
- **Нагрузка k6**: `constant-arrival-rate`, 1–200 req/s, 10–300 с, один источник.
- **Список сайтов**: проверка нескольких адресов из Excel (`.xlsx`/`.xls`), Word
  (`.docx`/`.doc`), TXT/CSV/TSV или вставленного текста; домены вида `edo.adm.uz`
  нормализуются в `https://edo.adm.uz/`, результаты группируются по риску.
- **Отчёты**: автономный HTML, машиночитаемый JSON (схема v2) и SARIF 2.1.0 для CI.

---

## 2. Политика безопасности и границы (non-goals)

Разрешено:

- пассивный анализ и ограниченный активный анализ **своих** сервисов;
- обнаружение проблем без эксплуатации и без изменения данных;
- безопасные пробы из неразрушительных категорий payload'ов;
- пассивный поиск отражений параметров в HTML (без отправки payload'ов);
- запись собственного трафика в pcap для разбора в Wireshark (только при явном включении).

Запрещено (и не реализовано намеренно):

- DDoS, флуд, распределённая нагрузка, смена IP, прокси, ботнеты;
- обход блокировок, rate limit и WAF;
- эксплуатация RCE, SSRF, XXE, десериализации, загрузки файлов, обхода авторизации;
- дамп БД, чтение файлов, `--os-shell`, `--sql-shell`, запись/изменение данных;
- автоматические пробы по опасным категориям библиотеки payload'ов.

Все активные действия требуют подтверждения: флаг `--authorized` в CLI, галочка
в GUI для скана и отдельный диалог подтверждения для проб на вкладке «Payloads».
Без подтверждения ни скан, ни пробы не запускаются.

---

## 3. Возможности по модулям

### ZAP
`ZapManager` поднимает headless ZAP на локальном порту (по умолчанию 8090),
`ZapClient` создаёт контекст, ограничивает область (host, опционально поддомены),
исключает `logout|logoff|signout|exit`, запускает паука и пассивный анализ,
опционально активный с политикой `ZapAuditLow`. Алерты преобразуются в `Finding`
через `KnowledgeBase.FromZap` и объединяются с предпроверкой.

### ZAP: пути от ffuf
Если включён ffuf, он выполняется **до** ZAP. Найденные пути (до 40, только в области
скана) передаются в ZAP через `core/action/accessUrl`, поэтому паук и активный анализ
видят их так же, как ссылки со страниц.

### Nuclei
Отдельный процесс `nuclei.exe`, JSONL-вывод парсится в общую модель. Исключены
теги `tech,dos,fuzz`, отключён interactsh (`-ni`), ограничены таймауты, повторы,
параллельность и скорость. Отсутствие exe не прерывает скан.

### ffuf
GET-запросы по словарю (`tools\wordlists\common.txt`), ограничение скорости и
потоков, JSON-вывод → пути → `Finding` по имени (`/login`, `/admin`, `.env`,
`.git`, бэкапы и т.п.). Только обнаружение, без входа и изменения данных.

### sqlmap
Портативный Python + `sqlmap.py` из `tools`. Проверяются URL с параметрами,
собранные пауком/ffuf (не более 6, приоритет `id`, `item`, `search`, `file`).
Фиксировано: `--level=1 --risk=1 --technique=BE --timeout=10 --retries=1`,
без `--dump`, `--file-read`, `--os-shell`, `--sql-shell`. Положительный результат
даёт находку High с параметром, типом инъекции, payload и СУБД.

### Wireshark (запись трафика)
`CaptureLocator` находит `tshark.exe` / `dumpcap.exe` в PATH, в реестре Wireshark,
в `C:\Program Files\Wireshark` и рядом с EXE, читает версию и список интерфейсов,
для `127.0.0.1` выбирает loopback. `WiresharkCapture` запускает `dumpcap`
(запасной вариант — `tshark`) с BPF-фильтром `host <IP> and tcp port <порт>`
и пишет `.pcapng` в `%LOCALAPPDATA%\ZapAudit\captures`. Остановка — завершение
процесса; файл остаётся валидным, число пакетов считается через `capinfos`.
Запись необязательна: если Wireshark не найден или запись не удалась, скан
продолжается, модуль `wireshark` получает `missing`/`failed`, а причина попадает
в отчёт. Включается галочкой «Запись трафика (pcap)» на странице «Проверка»,
флагом `--pcap` или настройкой `PcapEnabled`; кнопка «Открыть pcap» открывает файл.

Страница «Трафик» (кнопка в шапке «Проверки») показывает найденные `tshark`,
`dumpcap`, `capinfos` и `Wireshark.exe`, версию, число сетевых интерфейсов и наличие
loopback, последний `.pcapng`, его размер, число пакетов, BPF-фильтр и версию tshark.
Там же — объяснение, что именно попадает в файл, и кнопки «Открыть в Wireshark» /
«Папка захватов». Сведения обновляются после каждого скана.

### Пассивный XSS
`PassiveXss` ничего не отправляет: берёт адрес цели и до 3 найденных пауком URL
с параметрами **в том виде, как они есть**, делает обычный GET и ищет значения
параметров в HTML-ответе. Если значение вернулось буквально и содержит символы
разметки (`< > " ' `), это Medium: браузер исполнит такую строку как HTML.
Отражение внутри `<script>` или внутри тега — Low, в обычном тексте — Info
(сигнал, экранирование которого нельзя проверить без запуска). Уже
экранированное отражение (`&lt;…&gt;`) находкой не считается; JSON/text/CSS
не анализируются.

Включается по умолчанию, отключается флагом `--no-xss` или галочкой
«Пассивный XSS» в настройках. Статус — модуль `xss`, в отчёте есть строка
«Пассивный XSS». Ограничения: только `http/https` и хосты цели, таймаут 6 с,
не более 3 URL, тело до 256 КБ, без редиректов и без изменения параметров.

### PayloadsAllTheThings
Библиотека индексируется по требованию (`PayloadLibrary.Load`), ошибки отдельных
файлов не прерывают загрузку. Вкладка «Payloads»: поиск, фильтр по категориям,
таблица, предпросмотр, копирование. Безопасные пробы (`PayloadProbeEngine`):

| Проба | Payload'ы | Признак | Риск |
|---|---|---|---|
| XSS | встроенные + библиотека (фильтр) | payload буквально в ответе с `Content-Type` HTML/SVG | Medium |
| SSTI | только встроенные: `{{A*B}}`, `${A*B}`, `<%= A*B %>`… | вычисленное `A*B`; множители случайные на каждый запуск | High |
| Redirect | встроенные + библиотека (фильтр) | `Location` на чужой хост (в т. ч. `//user@host`) | Medium |
| CRLF | только встроенные | отдельный заголовок `ZapAudit-Probe` в ответе | Medium |
| Traversal | встроенные + библиотека (только `/etc/passwd`, `win.ini`) | `root:x:0:0:`, `[fonts]`+`[extensions]` | High |
| SQL error | только встроенные кавычки | сигнатура ошибки СУБД (ограниченные regex с таймаутом) | High |

Перед пробами для каждого URL запрашивается **базовый ответ** (исходный адрес без
изменений). Признак, который уже есть в базовом ответе (текст «SQL syntax» в справке,
число на странице, строка passwd), находкой не считается. Не считаются находками и:
URL- или HTML-кодированное отражение, отражение в JSON/text, маркер CRLF внутри
`Location` или в теле страницы.

**Фильтр безопасности библиотеки** (`PayloadProbeEngine.IsSafeLibraryPayload`): из
PayloadsAllTheThings автоматически берутся только XSS, redirect и traversal. Отклоняются
payload'ы с выполнением кода (`popen`, `eval(`, `__globals__`, `Runtime`…), командами ОС,
SQL-изменением данных и задержками (`DROP`, `UPDATE`, `SLEEP(`, `WAITFOR`…), внешними
скриптами и обращением к cookie, схемами `file:`/`gopher:`/`data:`, внутренними адресами
(`169.254.*`, `localhost`) и чтением чего-либо, кроме `/etc/passwd`/`win.ini`. SSTI, SQL и
CRLF из библиотеки не отправляются никогда. Если библиотека не найдена, пробы идут на
встроенных payload'ах.

Ограничения: только `http/https`, только хосты цели, `AllowAutoRedirect=false`,
таймаут на запрос, лимит запросов (120, включая базовые) и URL (8), максимум
2 параметра на URL, остановка после 8 подряд сетевых ошибок. Опасные категории
(RCE, SSRF, XXE, десериализация, upload, auth bypass) **не запускаются** — только просмотр.

### k6
`constant-arrival-rate`, один адрес, один источник. Лимиты 1–200 req/s и 10–300 с,
не более 200 VU. Отправляется обычный `HTTP GET` с `redirects: 5`, таймаутом 10 с
и штатным `User-Agent` k6; тело, cookie и данные на сервере не меняются.
Страница «Нагрузка» до запуска явно перечисляет, что уйдёт на сервер (адрес,
скорость, длительность, число запросов, редиректы, таймаут, один источник).

Во время прогона k6 пишет поток `--out json`, ZapAudit читает его и показывает
**живые** метрики: число запросов, фактический RPS, ошибки, p95, VUs, отправленные
и полученные байты. Итог берётся из `--summary-export`: RPS, ошибки, avg/p95/p99/max,
VU, `data_sent`/`data_received`. Результат сохраняется в отдельный JSON.

### Пакетная проверка списка сайтов
Страница «Список» (CLI: `--batch`) проверяет несколько адресов подряд тем же
движком (`AuditEngine.Run`), что и одиночная проверка. Источник списка:

| Формат | Как читается |
|---|---|
| `.xlsx` / `.xlsm` | ZIP + `sharedStrings.xml` и `xl/worksheets/*.xml` (имена листов из `workbook.xml`); ячейки — по одной |
| `.docx` / `.docm` | ZIP + `word/document.xml`, абзацы и таблицы |
| `.xls`, `.doc`, `.ppt`, `.msg` | извлечение строк из двоичного файла (UTF-16LE + ASCII) |
| `.txt`, `.csv`, `.tsv`, `.json`, `.xml`, `.html`, `.rtf`, `*` | как текст; неизвестное расширение — по содержимому (текст или двоичные строки) |

`BatchParser` ищет в каждой строке URL или домен и нормализует его тем же
`UrlTools.TryNormalize`: `edo.adm.uz` → `https://edo.adm.uz/`, `http://` и порт
сохраняются, фрагмент отбрасывается. Отбрасываются: строки без адреса, e-mail,
имена файлов (`report.pdf`), служебные расширения (`png`, `css`, `exe`, `zip`…),
комментарии `#` и `//`. Маркеры списка (`- `, `• `, `1. `) снимаются, дубли
удаляются (без учёта регистра). Пропущенные строки показываются в диалоге и в
журнале — молча ничего не теряется.

Запуск **последовательный**: один сайт — один экземпляр ZAP (параллельный запуск
невозможен, `ZapManager` не поднимает второй ZAP). Ошибка или таймаут одного сайта
не прерывает пакет: элемент получает статус `error`, в таблице и отчёте он помечен
отдельно. Запись pcap в пакете по умолчанию выключена (иначе на каждый сайт был бы
свой файл), включается только явным `--pcap`.

Результаты группируются по **максимальному риску сайта**: High → Medium → Low →
Info, внутри группы — по числу находок. В GUI строки окрашены (красная — высокий
риск, жёлтая — средний, синяя — низкий), есть фильтр по риску и переход к находкам
или данным цели выбранного сайта. Пакетный отчёт — отдельный `BatchReport`
(HTML + JSON, `kind: "batch"`, схема v2), см. §11.

### CVE
`CveLookup` ищет кандидатов в NVD по баннерам/технологиям. Это кандидаты, а не
подтверждение уязвимости.

---

## 4. Архитектура и поток данных

```
CLI (CliMain) / GUI (MainForm)
        │  ScanOptions
        ▼
AuditEngine.Run(options, progress, token, log)
        ├─ UrlTools.TryNormalize
        ├─ WiresharkCapture.Start (опционально) ─► pcapng + фильтр
        ├─ Preflight.Analyze ───────────────► TargetInfo + preflight Findings
        ├─ FfufScanner.Scan   (опционально) ─► Findings + DiscoveredUrls
        │
        ├─ ZapManager.Start / ZapClient
        │     ├─ NewContext / Include / Exclude
        │     ├─ AccessUrl (пути от ffuf)
        │     ├─ SpiderScan → SpiderResults/Urls → DiscoveredUrls
        │     ├─ PassiveRecordsToScan (ожидание)
        │     ├─ ActiveScan (опционально)
        │     └─ Alerts → KnowledgeBase.FromZap
        │
        ├─ NucleiScanner.Scan (опционально) ─► Findings
        ├─ SqlmapScanner.Scan (опционально) ─► Findings
        ├─ PassiveXss.Scan (по умолчанию) ──► отражения в HTML + модуль xss
        ├─ PayloadProbeEngine.Run (опционально) ─► Findings
        └─ CveLookup (опционально) ─────────► CveCandidate[]
        │   finally: WiresharkCapture.Stop ─► pcapPackets через capinfos
        │
        ▼
KnowledgeBase.Merge / AddSecondary  (дедупликация и группировка)
        │   + ScanResult.Modules (статус каждого модуля)
        ▼
Report.BuildHtml / Report.BuildJson / Report.BuildSarif
```

Пакетный режим — надстройка над этим потоком, движок сайта не дублируется:

```
BatchParser.ParseFile (Excel / Word / текст)
        │  BatchEntry[]
        ▼
BatchRunner.Run(entries, template, progress, token, log)   — последовательно
        │
        ├─ ScanOptions.Copy() + Url = entry.Url
        ├─ AuditEngine.Run(...)          — свой ZAP на каждый сайт
        │     └─ ошибка/отмена → item.Status = error/cancelled, пакет идёт дальше
        ▼
BatchResult  ──►  BatchReport.BuildHtml / BuildJson   (kind: "batch")
```

### Ключевые инварианты

1. URL нормализуется один раз (`UrlTools`): только `http/https`, без логина/пароля.
2. Область сканирования ограничена хостом цели; поддомены — только по флагу.
3. Любая ошибка инструмента не должна ронять весь скан: причина пишется в
   `result.*Note`/`result.Error`, выполнение продолжается.
4. Отмена (`CancellationToken`) проверяется в циклах ожидания и пробах.
5. Все внешние процессы запускаются с таймаутом и без `shell`; аргументы экранируются
   `ProcessRunner.Quote` (правила `CommandLineToArgvW`); процессы привязаны к Windows
   Job Object (`ChildProcessJob`) и завершаются вместе с ZapAudit, даже при аварийном выходе.
6. Активные действия (скан, пробы, нагрузка) — только после подтверждения владения.
7. Отчёт экранирует пользовательские данные (`Fmt.Html`, `Json.Escape`).
8. Каждый модуль сообщает статус (`ok`, `disabled`, `skipped`, `missing`, `timeout`,
   `failed`); «не отработал» не должен выглядеть как «нет находок».

---

## 5. Карта исходников

Все файлы — `src\*.cs`, namespace `ZapAudit`.

| Файл | Роль | Ключевые символы |
|---|---|---|
| `Program.cs` | Точка входа GUI/CLI | `Program.Main` |
| `Cli.cs` | CLI, разбор флагов, проверки инструментов | `CliMain`, `CheckZap/Nuclei/K6/Ffuf/Sqlmap/Payloads`, `RunScan`, `RunLoadTest` |
| `MainForm.cs` | Каркас GUI, навигация, скан | `BuildShell`, `BuildScanPage`, `StartScan`, `OnScanDone` |
| `MainForm.Settings.cs` | Страница настроек | `BuildSettingsPage`, `Browse*`, сохранение конфига |
| `MainForm.Findings.cs` | Список находок и подробности | `BuildFindingsPage`, `FillFindings` |
| `MainForm.Target.cs` | IP/заголовки/cookie | `BuildTargetPage`, `LoadTarget` |
| `MainForm.Cve.cs` | Страница CVE | `BuildCvePage` |
| `MainForm.Load.cs` | Вкладка нагрузки | `BuildLoadPage`, `LoadTestRunner` UI |
| `MainForm.Batch.cs` | Страница «Список» | `BuildBatchPage`, `StartBatch`, `OnBatchProgress/OnBatchDone`, `FillBatchGrid`, `BatchTextDialog` |
| `Batch.cs` | Список сайтов: парсинг и запуск | `BatchParser.ParseFile/ParseText/TryNormalizeEntry/Extract`, `BatchRunner.Run`, `BatchEntry`, `BatchItem`, `BatchResult` |
| `BatchReport.cs` | Пакетный HTML/JSON | `BuildHtml`, `BuildJson`, `SaveHtml`, `SaveJson` |
| `MainForm.Payloads.cs` | Вкладка Payloads | `BuildPayloadsPage`, `LoadPayloadLibrary`, `RunProbes` |
| `MainForm.Log.cs` | Журнал | `BuildLogPage`, `AppendLog` |
| `Models.cs` | Модели данных и форматирование | `AppInfo`, `ModuleStatus`, `ModuleState`, `Risk`, `Finding`, `ScanOptions`, `ScanResult`, `Fmt` |
| `Config.cs` | Конфиг и хранение | `AppConfig`, `Config.Load/Save`, `ZapLocator` |
| `AuditEngine.cs` | Оркестратор | `Run`, `RunNuclei`, `RunFfuf`, `RunSqlmap`, `RunPayloadProbes`, `SeedZap`, `UrlInScope` |
| `Preflight.cs` | DNS/HTTP/TLS/заголовки/cookie | `Analyze`, `TargetInfo` |
| `ZapManager.cs` | Запуск/остановка ZAP | `Start`, `Stop`, `Version` |
| `ZapClient.cs` | REST-клиент ZAP | `NewContext`, `SpiderScan`, `Alerts`, `ActiveScan` |
| `KnowledgeBase.cs` | Нормализация находок | `FromZap`, `Merge`, `AddSecondary`, `ParseRisk` |
| `NucleiScanner.cs` | Nuclei | `Scan`, `Check`, `FromJson`, `NucleiLocator` |
| `Discovery.cs` | ffuf | `FfufScanner`, `FfufLocator`, `ParseResults` |
| `SqlmapScanner.cs` | sqlmap | `Scan`, `Check`, `ParseOutput`, `SqlmapLocator` |
| `Capture.cs` | Wireshark и pcap | `CaptureLocator`, `WiresharkCapture`, `BuildFilter`, `PickInterface` |
| `PassiveXss.cs` | Пассивный XSS | `PassiveXss.Scan`, `AnalyzePage`, `QueryPairs`, `ContextOf`, `HasMarkup` |
| `Payloads.cs` | Библиотека и безопасные пробы | `PayloadLibrary`, `PayloadProbeEngine` (`Analyze`, `IsSafeLibraryPayload`, `SstiFor`), `HttpProbe`, `ProbeOptions` |
| `LoadTest.cs` | k6 | `LoadTestRunner`, `BuildScript`, `K6Locator` |
| `Report.cs` | HTML/JSON/SARIF | `BuildHtml`, `BuildJson`, `BuildSarif`, `Save*` |
| `SelfTest.cs` | Встроенный самотест | `Run`, `Test*` |
| `CveLookup.cs` | NVD | `Find`, `CveLookupResult` |
| `ExternalProcess.cs` | Запуск процессов | `ProcessRunner.Run`, `Quote`, `Kill`, `ChildProcessJob` |
| `Json.cs` | Минимальный JSON | `Parse`, `Write`, `Escape`, `Str/Int/Bool` |
| `Trace.cs` | Лог и каталог данных | `Trace.Directory`, `Trace.Write` |
| `design\Theme.cs` | Палитры GUI (тёмная/светлая), `ThemeMode` | `Theme.Bg/Card/CardAlt/Input/Border/Accent/Text/Muted/RiskColor`, `Theme.SetMode` |
| `design\Ui.cs` | Тёмные контролы и хелперы | `Ui.Card/Label/Button/TextBox/Grid`, `DarkListView`, `DarkCheckBox`, `DarkNumericBox`, `DarkProgressBar`, `Ui.Polish` |

Точки расширения: новый сканер — отдельный класс + вызов в `AuditEngine.Run` +
поля в `ScanResult` + блок в `Report` + флаг в `ScanOptions`/`Cli` + настройки GUI.

---

## 6. Модель данных

- `ScanOptions` — параметры скана (URL, активность, таймауты, пути инструментов,
  лимиты проб, флаги Nuclei/ffuf/sqlmap/Payloads, пассивный XSS, запись трафика).
- `ScanResult` — результат: `Target`, `Findings`, `DiscoveredUrls`, версии и
  примечания инструментов (`Nuclei*`, `Ffuf*`, `Sqlmap*`, `Payloads*`, `Probe*`,
  `Pcap*`, `Xss*`), `Modules` (статусы модулей), `IncludeSubdomains`, `Error`, `Log`.
- `Finding` — `Id/Key/Title/Risk/Confidence/Url/Urls/Occurrences/Method/Param/`
  `Attack/Evidence/Description/Impact/Verify/Fix/Reference/CweId/PluginId/Source`.
- `TargetInfo` — адрес, финальный URL, статус, TLS, заголовки, cookie, IP-детали.
- `Risk` — `Info < Low < Medium < High`; `CountAtLeast` используется в `--fail-on`.
- `ProbeOptions` / `ProbeRunResult` — лимиты и результат безопасных проб.
- `BatchEntry` (входная строка списка: `Input`, `Url`, `Source`), `BatchItem`
  (сайт в пакете: `Status`, `Result`, `Error`, `MaxRisk`, `RiskShort`),
  `BatchResult` (весь пакет: `Items`, `CountSites`, `CountErrors`, `SortedItems`).
  `Status`: `pending` → `running` → `ok` | `error` | `cancelled`.

Группировка: `KnowledgeBase.Merge` объединяет одинаковые находки по ключу и
накапливает `Urls`/`Occurrences`, не повышая риск.

---

## 7. Конфигурация и хранение

Каталог данных: `%LOCALAPPDATA%\ZapAudit\` (`Trace.Directory`).

- `config.json` — настройки (`AppConfig`);
- `app.log` — журнал (`Trace.LogPath`);
- временные сеансы ZAP.

Ключи `config.json`:

`ZapDirectory`, `JavaPath`, `ZapPort`, `ActiveTimeoutMinutes`,
`InternetEnrichment`, `LastUrl`, `NucleiEnabled`, `NucleiPath`,
`NucleiTimeoutMinutes`, `K6Path`, `LoadRate`, `LoadDurationSeconds`,
`FfufEnabled`, `FfufPath`, `FfufWordlist`, `SqlmapEnabled`, `SqlmapPython`,
`SqlmapScript`, `SqlmapTimeoutMinutes`, `PayloadProbesEnabled`, `PayloadsPath`,
`ProbePayloadLimit`, `ProbeTimeoutSeconds`, `PcapEnabled`, `TsharkPath`,
`CaptureInterface`, `PassiveXss`, `ThemeName`, `LastBatchFile`.

Валидация при загрузке: порт 1024–65000, таймауты в допустимых диапазонах,
несуществующие пути словарей сбрасываются. Ошибки чтения конфига не фатальны.

---

## 8. Сборка

Требуется только Windows + .NET Framework 4.x (входит в Windows 10/11).

```powershell
cd ZapAudit-1.4
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
```

Скрипт:

1. конвертирует исходники в UTF-8 с BOM (компилятор читает их как ANSI иначе);
2. собирает `dist\ZapAudit.exe` (`/target:winexe`, `/main:ZapAudit.Program`);
3. собирает `dist\zapaudit-cli.exe` (`/target:exe`, `/main:ZapAudit.CliMain`);
4. копирует README и portable-инструменты из `tools`: Nuclei, k6, ffuf,
   словари, sqlmap, Python, PayloadsAllTheThings.

Ссылки на `System.IO.Compression.dll` и `System.IO.Compression.FileSystem.dll`
нужны пакетному режиму: `.xlsx` и `.docx` читаются через `ZipFile`, без внешних
библиотек.

**Важно:** компилятор — C# 5. Нельзя использовать синтаксис новее: интерполяцию
строк `$"..."`, `nameof`, `?.`, `using var`, кортежи, pattern matching,
expression-bodied члены, локальные функции. Иначе сборка падает.

ZAP не входит в комплект: нужен установленный OWASP ZAP + Java. Путь задаётся
автопоиском или в настройках (`ZapDirectory`).

Wireshark тоже не входит в комплект. Если он установлен (обычный установщик или
portable-папка), `CaptureLocator` найдёт `tshark`/`dumpcap` сам; путь можно задать
в настройках (`TsharkPath`). Без Wireshark приложение работает как раньше — запись
трафика просто недоступна.

---

## 9. Запуск GUI

1. `dist\ZapAudit.exe`.
2. «Настройки» → проверить, что ZAP найден; «Проверить ZAP» запускает тест.
   Там же блок Wireshark: включение записи, путь к `tshark.exe` и «Проверить Wireshark»,
   и галочка «Пассивный XSS».
3. «Проверка» → адрес → галочка подтверждения → «Проверить».
   Галочка «Запись трафика (pcap)» включает запись, кнопка «Открыть pcap» открывает
   `.pcapng`, кнопка «Трафик» — страницу с инструментами, фильтром и последней записью.
4. «Находки» → подробности, адреса, рекомендации.
5. «Сохранить HTML» / «Сохранить JSON».

Пакетная проверка: «Список» → «Выбрать файл…» (Excel/Word/TXT/CSV) или
«Вставить список» → галочка подтверждения → «Запустить». Таблица сортируется по
риску, фильтр сверху, строки окрашены по максимальному риску сайта; кнопки
«Находки» / «Цель» открывают данные выбранного сайта, «HTML» / «JSON» сохраняют
сводный отчёт, «Остановить» завершает текущий сайт и прекращает пакет.

Страницы: Проверка, Список, Нагрузка, Находки, Цель, CVE, Payloads, Журнал,
Настройки и служебная «Трафик» (из шапки «Проверки»). Переключение светлой/тёмной
темы —
ссылка в сайдбаре под названием; выбор сохраняется в `config.json` и применяется
при следующем запуске. Палитра: тёмная — фон `#0B1120`, карточки `#111A2C`,
акцент `#7C6CFF`; светлая — фон `#F2F5FA`, карточки `#FFFFFF`, акцент `#5B4BE0`.
Списки, чекбоксы, числовые поля, полосы прокрутки и кнопки перекрашиваются
без пересборки страниц (`design\Theme.cs`, `design\Ui.cs`).

Активный анализ и пробы — только на стенде/копии: они отправляют тестовые атаки.

---

## 10. CLI

`dist\zapaudit-cli.exe` повторяет сценарий без интерфейса.

```powershell
# Пассивная проверка, HTML + JSON
zapaudit-cli.exe --scan https://example.com --authorized `
  --out report.html --json report.json

# Активная проверка (лимит 15 минут)
zapaudit-cli.exe --scan https://example.com --authorized --active --timeout 15

# ffuf + sqlmap + отчёты
zapaudit-cli.exe --scan https://example.com --authorized --ffuf --sqlmap `
  --sqlmap-timeout 10 --out report.html --json report.json

# Безопасные пробы по библиотеке payload'ов
zapaudit-cli.exe --scan "https://example.com/search?q=test" --authorized `
  --payloads --probe-limit 3 --probe-timeout 6

# Запись трафика в pcapng (Wireshark/tshark)
zapaudit-cli.exe --scan https://example.com --authorized `
  --pcap .\captures\audit.pcapng --capture-interface loopback

# Пассивный XSS-сканер включён по умолчанию; отключить — --no-xss
zapaudit-cli.exe --scan "https://example.com/search?q=%3Cb%3Etest%3C%2Fb%3E" `
  --authorized --xss --json report.json

# Нагрузка: 20 req/s, 30 с, один источник
zapaudit-cli.exe --load-test https://example.com --authorized `
  --rate 20 --duration 30 --load-out load.json

# Список сайтов из Excel/Word/TXT: последовательно, с отчётом по рискам
zapaudit-cli.exe --batch .\sites.xlsx --authorized `
  --out list.html --json list.json

# Пакет в CI: код 3, если хотя бы один сайт имеет находки High и выше
zapaudit-cli.exe --batch .\sites.txt --authorized --fail-on high --strict

# Проверки инструментов и самотест
zapaudit-cli.exe --check-zap
zapaudit-cli.exe --check-nuclei
zapaudit-cli.exe --check-k6
zapaudit-cli.exe --check-ffuf
zapaudit-cli.exe --check-sqlmap
zapaudit-cli.exe --check-payloads
zapaudit-cli.exe --check-wireshark
zapaudit-cli.exe --selftest

# CI: код 3 при находках High и выше
zapaudit-cli.exe --scan https://staging.example.com --authorized --fail-on high

# CI строго: код 4, если включённый модуль не отработал; SARIF для code scanning
zapaudit-cli.exe --scan https://staging.example.com --authorized --nuclei --ffuf `
  --fail-on high --strict --sarif zapaudit.sarif --json report.json
```

Флаги:

| Флаг | Назначение |
|---|---|
| `--scan <url>` | цель проверки |
| `--authorized` | подтверждение права на проверку (обязательно) |
| `--active` | активный анализ ZAP |
| `--timeout <мин>` | лимит активного анализа, 3–60 |
| `--subdomains` | включить поддомены в область |
| `--no-geo` | без геоданных |
| `--cve` | кандидаты CVE из NVD |
| `--out <html>`, `--json <json>` | отчёты |
| `--fail-on critical\|high\|medium\|low\|info` | код 3 при находках не ниже уровня; опечатка — код 1 |
| `--strict` | код 4, если включённый модуль `missing`/`timeout`/`failed` |
| `--sarif <файл>` | отчёт SARIF 2.1.0 |
| `--version` | версия ZapAudit |
| `--nuclei`, `--no-nuclei` | включить/выключить Nuclei |
| `--nuclei-path`, `--nuclei-timeout` | путь и лимит Nuclei |
| `--ffuf`, `--no-ffuf` | включить/выключить ffuf |
| `--ffuf-path`, `--wordlist` | путь ffuf и словарь |
| `--sqlmap`, `--no-sqlmap` | включить/выключить sqlmap |
| `--sqlmap-timeout`, `--sqlmap-python`, `--sqlmap-script` | параметры sqlmap |
| `--payloads`, `--no-payloads` | безопасные пробы по библиотеке |
| `--payloads-dir` | папка PayloadsAllTheThings |
| `--probe-limit <1–5>`, `--probe-timeout <3–30>` | лимиты проб |
| `--pcap [файл]`, `--no-pcap` | запись трафика в `.pcapng` (по умолчанию в каталог данных) |
| `--tshark-path`, `--capture-interface` | путь к `tshark.exe` и интерфейс (по умолчанию loopback) |
| `--check-wireshark` | найти Wireshark, версию, интерфейсы |
| `--xss`, `--no-xss` | пассивный XSS-сканер (по умолчанию включён) |
| `--zap-dir`, `--java` | путь ZAP и Java |
| `--load-test`, `--rate`, `--duration`, `--load-out`, `--k6-path` | нагрузка |
| `--batch <файл>` | пакетная проверка списка (Excel, Word, TXT/CSV) |
| `--check-*`, `--selftest` | проверки |

Коды возврата: `0` — успех, `1` — ошибка/нет ZAP/неверные аргументы, `2` — отменено,
`3` — `--fail-on`, `4` — `--strict`. Приоритет: `3` → `4` → `1` → `0`.
В пакетном режиме `--fail-on` срабатывает, если **хотя бы один** сайт имеет находки
не ниже уровня; `--strict` даёт код 4 при ошибках отдельных сайтов (остальные при
этом всё равно проверяются).

---

## 11. Отчёты

### HTML
Сводка по рискам, данные цели (IP, гео, TLS, заголовки, cookie), версии и
примечания ZAP/Nuclei/ffuf/sqlmap/Payloads, строка «Пассивный XSS» (сколько URL
проверено и сколько отражений), строка «Запись трафика» (версия,
путь к `.pcapng`, число пакетов, фильтр), таблица статусов модулей, находки с группировкой по URL,
доказательство, сценарий проверки, влияние, исправление, ссылки. Текст
экранируется (`Fmt.Html`).

### JSON (схема v2)
Ключи: `tool`, `toolVersion`, `schemaVersion` (= 2), `generatedAt`, `inputUrl`,
`started`, `finished`, `activeScan`, `includeSubdomains`, `zapVersion`,
`nucleiVersion`, `nucleiTemplates`, `nucleiNote`, `ffufVersion`, `ffufPaths`,
`ffufNote`, `sqlmapUrls`, `sqlmapNote`, `sqlmapVersion`, `payloadsVersion`,
`payloadsEntries`, `payloadsCategories`, `payloadsNote`, `probeRequests`,
`probeUrls`, `probeNote`, `xssUrls`, `xssNote`, `pcapVersion`, `pcapPath`,
`pcapPackets`, `pcapNote`, `modules[]` (`name/status/note`), `pagesFound`,
`discoveredUrls`, `error`, `target`, `summary`, `findings[]`
(`id/title/risk/confidence/source/url/occurrences/urls/method/param/cwe/pluginId/`
`evidence/attack/description/impact/verify/fix/links`).

### SARIF 2.1.0
`--sarif <файл>`: правила по ключу находки (без дублей), `security-severity` и тег CWE
в правилах; уровни High → `error`, Medium → `warning`, Low/Info → `note`. Проверено
валидатором по официальной схеме OASIS `sarif-schema-2.1.0.json`.

### Пакетный отчёт (HTML + JSON)
Отдельный документ по списку сайтов: сводка (всего сайтов, High/Medium/Low/Info,
ошибки, находки), таблица сайтов, отсортированная по риску (строка High подсвечена
красным, Medium — жёлтым, Low — синим, ошибка — оранжевым), и раскрывающиеся блоки
с находками каждого сайта.

JSON — `schemaVersion: 2`, `kind: "batch"`: `tool`, `toolVersion`, `generatedAt`,
`source`, `format`, `started`, `finished`, `activeScan`, `sitesTotal`, `error`,
`summary` (`high/medium/low/info/errors/findings`), `sites[]`
(`url/source/status/error/risk/findings/counts/httpStatus/finalUrl/started/finished/`
`findingsList[]`). Формат одиночного отчёта не менялся, поэтому потребители
различают файлы по `kind`.

---

## 12. Тестовый стенд

`test-target\TestTarget.exe` — намеренно уязвимый HTTP-сервер на
`http://127.0.0.1:8099/`.

```powershell
Start-Process .\test-target\TestTarget.exe -WindowStyle Hidden
# второй стенд на другом порту — для пакетной проверки списка
Start-Process .\test-target\TestTarget.exe -ArgumentList 8100 -WindowStyle Hidden
# остановить:
Get-Process TestTarget -ErrorAction SilentlyContinue | Stop-Process -Force
```

| Endpoint | Назначение |
|---|---|
| `/search?q=` | отражённый XSS |
| `/item?id=` | JSON-ответ |
| `/redirect?url=` | открытый редирект |
| `/sqli?id=` | boolean-based blind SQLi |
| `/comment` (GET/POST) | отражение ввода |
| `/files?name=` | path traversal (имитация `/etc/passwd`) |
| `/tpl?name=` | SSTI (имитация: вычисляет только `{{A*B}}`) |
| `/redirect?url=` | также CRLF: значение пишется в `Location` без фильтра |
| `/login`, `/robots.txt` | скрытые/служебные пути |
| `/` | главная со ссылками |

**Отрицательные контроли** (страница `/controls`) — здесь находок быть **не должно**:

| Endpoint | Что проверяет |
|---|---|
| `/echo?q=` | ввод возвращается только URL-кодированным → не XSS |
| `/api/echo?q=` | отражение в `application/json` → не XSS |
| `/docs?topic=` | текст «SQL syntax» есть на странице всегда → не SQL-ошибка |
| `/safe-redirect?next=` | разрешены только относительные пути → не open redirect |

---

## 13. Проверка и доказательства

### Версия 1.6 (15.12.2026)

Проверено на Windows, .NET Framework 4.8, сборка через `build.ps1`:

- Сборка GUI и CLI: **0 ошибок, 0 предупреждений**.
- `--selftest`: **258/258** (+35 к 1.5: разбор и нормализация списка сайтов,
  дедупликация, CSV/TXT, реальные `.xlsx`/`.docx` через `ZipArchive`, старый `.xls`,
  пакетные HTML/JSON, сортировка и подсветка строк по риску, коды возврата).
- Пакетный прогон `--batch` на двух TestTarget (8099 и 8100), список из 7 строк
  с дублем, произвольным текстом и именем файла:
  - в проверку попало **2 уникальных сайта** (дубль и мусор отброшены),
  - **35 находок**: `8100` — HIGH, 29 находок; `8099` — MEDIUM, 6 находок;
  - ошибок сайтов **0**, общее время **19 мин 42 с** (ZAP запускается на каждый сайт);
  - HTML: строки окрашены по риску, у HIGH метка и подсветка; JSON: `kind="batch"`,
    `schemaVersion=2`, `sitesTotal=2`, `summary.findings=35`, `summary.high=1`,
    `summary.medium=1`, `summary.errors=0`.
- Проверка нормализации и разбора (файлы создавались программно):

  | Вход | Результат |
  |---|---|
  | `edo.adm.uz` | `https://edo.adm.uz/` |
  | `1. test.uz/` | `https://test.uz/` (маркер списка снят, домен цел) |
  | `127.0.0.1:8099` | `https://127.0.0.1:8099/` (первый октет не потерян) |
  | `https://example.com/app;note` | `https://example.com/app` (примечание отброшено) |
  | `file: logo.png`, `report.pdf`, `просто текст` | отклонены |
  | старый `.xls` с UTF-16LE и двоичным шумом | адреса извлечены без мусора в URL |

- Коды возврата пакета (проверено вызовом `ExitCodeForBatch` на наборах результатов):
  0 — чисто/ниже порога/смешанный набор с успехом, 3 — находки не ниже `--fail-on`,
  1 — упали все сайты, 4 — `--strict` и ошибка сайта; признак отмены распознаётся
  (отчёты сохраняются, код 2). Отрицательные сценарии CLI — нет файла, нет
  `--authorized`, опечатка `--fail-on`, пустой список — сообщение и код 1.
- GUI страницы «Список»: таблица заполнена пятью сайтами (High/Medium/Low/Info/ошибка),
  фильтр «Высокий риск» оставляет одну строку; проверено при **1120×700** и **1000×700**
  в обеих темах. Пиксельные пробы: тёмная — сайдбар `8,13,24`, фон `17,26,44`;
  светлая — сайдбар `250,251,254`, фон `255,255,255`; переключение темы и запись
  в `config.json` работают. Колонка «Время» показывает компактную длительность
  (`3м 0с`) без обрезки, полное значение — в подсказке; ряд карточек статистики
  и полоса прогресса помещаются в карточки, текст деталей не наезжает на кнопки.
- Одиночная проверка, «Трафик», k6 и Payloads не менялись; их проверки 1.5 в самотесте
  сохранены (258 включает прежние 223).

### Версия 1.5 (12.12.2026)

Проверено на Windows, .NET Framework 4.8, сборка через `build.ps1`:

- Сборка GUI и CLI: **0 ошибок, 0 предупреждений**.
- `--selftest`: **223/223** (+17 к промежуточной сборке 206: живые метрики k6,
  разбор `--out json`, переключение палитры и перекраска дерева контролов, объём трафика).
- `--check-wireshark`: tshark **5.0.0**, dumpcap найден, 13 интерфейсов, loopback есть.
- Сквозной скан `http://127.0.0.1:8099/ --authorized --pcap`:
  22 страницы, 29 находок (High — SQL-инъекция, Medium — XSS в `text`);
  `wireshark=ok`, `.pcapng` — **225 пакетов, 26,7 МБ**, `capinfos` читает файл,
  `pcapVersion/pcapPath/pcapPackets/pcapNote` есть в JSON, строка «Запись трафика» — в HTML.
  Страница «Трафик» показала tshark v5.0.0, фильтр `host 127.0.0.1 and tcp port 8099`,
  размер и 225 пакетов; «Открыть в Wireshark» активирована.
- Нагрузка `http://127.0.0.1:8099/ --rate 10 --duration 10`: 101 запрос, RPS 10,1,
  ошибок 0%, p95 1 мс, отправлено 7 КБ / получено 70 КБ; в CLI живые строки
  «k6: N запросов · RPS · ошибок · p95 · VUs · отправлено/получено» обновлялись каждые 400 мс.
  Повторный прогон `--rate 5 --duration 10 --load-out`: 51 запрос, RPS 5,1,
  итог CLI — «Трафик: отправлено 3,5 КБ · получено 34,7 КБ», поля `dataSentBytes`/
  `dataReceivedBytes`/`dataTotal` есть в JSON.
- Светлая и тёмная темы проверены программно (`DrawToBitmap` + пиксельные пробы
  и чтение цветов контролов): фон, сайдбар, карточки, журнал, чекбоксы, ссылки
  и кнопки меняются; выбор сохраняется в `config.json`.
- Компоновка проверена при **1120×700** и минимальном **1000×700** в обеих темах:
  аудит `Bounds`/`PreferredSize` не нашёл обрезанных подписей и контролов,
  выходящих за карточки; длинные подписи Wireshark/Payloads переносятся,
  высота карточек пересчитывается.
- GUI: окно открывается, все страницы (включая «Трафик») отрисованы в обеих темах;
  системным остаётся только выпадающий список ComboBox.

### Версия 1.4 (09.12.2026)

Проверено вне Windows: исходники собраны Roslyn `csc` с `-langversion:5` против
reference assemblies .NET Framework 4.8 (обе цели: `ZapAudit.exe` и `zapaudit-cli.exe`,
0 ошибок, 0 предупреждений), CLI и стенд запущены под Mono:

- `--selftest`: **173/173** (было 104; +69 проверок: SSTI, анализ проб, фильтр
  безопасности, экранирование аргументов, статусы модулей и коды выхода, область скана,
  JSON v2, HTML, SARIF).
- Пробы на стенде, сравнение со сборкой 1.3 на тех же URL:

  | Endpoint | 1.3 | 1.4 |
  |---|---|---|
  | `/search` XSS | XSS + ложный CRLF | XSS |
  | `/tpl` SSTI | **пропущен**, ложный CRLF | SSTI High |
  | `/redirect` | redirect + CRLF | redirect + CRLF |
  | `/files` traversal | traversal + ложный CRLF | traversal |
  | `/item` SQL error | SQL + ложный CRLF | SQL |
  | `/echo` (контроль) | **ложные** XSS и CRLF | чисто |
  | `/api/echo` (контроль) | **ложные** XSS и CRLF | чисто |
  | `/docs` (контроль) | **ложные** SQL High и CRLF | чисто |
  | `/safe-redirect` (контроль) | чисто | чисто |

- sqlmap 1.10.12 на `/sqli?id=1`: находка High в `id`, `sqlmapVersion` в JSON.
- `--strict` без ZAP → код 4 с причиной; `--fail-on hihg` → код 1 с подсказкой.
- SARIF валиден по официальной схеме 2.1.0.

**Не проверено в этой сессии, нужно на Windows:** ZAP (передача путей ffuf через
`accessUrl`, статус `zap=ok`), ffuf до ZAP, Nuclei, Job Object (`ChildProcessJob`),
GUI (подпись v1.4, диалог подтверждения проб). Сценарий — §15.2.

### Версия 1.3

Выполнено в этой сборке (09.12.2026):

- Сборка `build.ps1`: **0 ошибок, 0 предупреждений**.
- `--selftest`: **104/104**.
- `--check-sqlmap`: Python и `sqlmap.py` найдены, **sqlmap 1.10**.
- `--check-payloads`: **66 категорий, 202 файла, 25 284 записи**.
- Сквозной скан `http://127.0.0.1:8099/sqli?id=1` с `--sqlmap`:
  - 6 URL с параметрами, 18 находок;
  - **High: SQL-инъекция в параметре `id`**, `source=sqlmap`;
  - HTML и JSON сохранены, раздел sqlmap и находка присутствуют.
- Запуск GUI: процесс стартует, окно открывается.

Ранее по проекту (исторические прогоны, не перепроверялись в этой сессии):
ZAP 2.17.1 (пассивный/активный скан), Nuclei 3.11.1 (локальные шаблоны),
ffuf 2.3.0 (`/login`, `/robots.txt`, `/files`), k6 2.4.0 (50 запросов, 0 ошибок).

---

## 14. Известные ограничения

1. Основной сценарий рассчитан на установленный ZAP; без него скан продолжается
   по остальным модулям, но помечается ошибкой.
2. sqlmap — только обнаружение; отрицательный результат не гарантирует
   отсутствия инъекции.
3. ffuf находит только пути из словаря.
4. Payloads-пробы — только безопасные категории; опасные — только просмотр.
5. Нет авторизации и обхода JS-приложений; API без схемы покрывается неполно.
6. Возможны ложные срабатывания ZAP/Nuclei/ffuf/sqlmap — нужна ручная проверка.
7. Нагрузка идёт с одного IP и зависит от канала/железа.
8. Нет внешнего фреймворка тестов: проверки встроены в `--selftest`.
9. Отчёт не заменяет полноценный пентест.
10. Запись трафика требует установленного Wireshark (Npcap); на некоторых адаптерах
    захват доступен только администратору. Без Wireshark скан работает как обычно.
11. Переводы README (`README_CN/ES/ID/JP/KR/PT-BR/TR`) описывают версию 1.3.
12. Пакетная проверка идёт **последовательно**: один сайт — один запуск ZAP,
    поэтому общее время = сумма проверок (для 10 сайтов это десятки минут).
13. `.xls`/`.doc` читаются эвристически (строки из двоичного файла): адреса
    в картинках, формулах и защищённых листах могут не найтись. Для `.xlsx`/`.docx`
    чтение точное.
14. Список из веб-страницы с JavaScript-рендерингом не читается — текст страницы
    разбирается как есть, без выполнения скриптов.

---

## 15. Задание проверяющей нейросети

Ты — ревьюер и соавтор. Проект нужно проверить, найти дефекты и, при необходимости,
аккуратно дополнить. Ниже — правила, порядок действий и чек-лист.

### 15.1. Жёсткие правила

1. **Стек не менять:** C# 5, WinForms, .NET Framework 4.8, `csc.exe`.
   Запрещён синтаксис новее C# 5: `$"..."`, `nameof`, `?.`, `using var`, кортежи,
   pattern matching, локальные функции, expression-bodied члены.
2. Собирать только `build.ps1`; не переводить проект на `dotnet`/SDK-style.
3. Не ослаблять подтверждение владения (`--authorized` / галочка GUI / диалог проб).
4. Не добавлять тяжёлые зависимости и не менять системные настройки.
5. Сохранять русские тексты интерфейса и отчётов, стиль и структуру кода.
6. Любое изменение проверять: сборка → `--selftest` → e2e на тестовом стенде,
   включая отрицательные контроли (§12).
7. Не ослаблять фильтр `IsSafeLibraryPayload` и не отправлять SSTI/SQL/CRLF из библиотеки.

### 15.2. Воспроизведение

```powershell
cd ZapAudit-1.4
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
cd dist
.\zapaudit-cli.exe --selftest
.\zapaudit-cli.exe --check-sqlmap
.\zapaudit-cli.exe --check-payloads
Start-Process ..\test-target\TestTarget.exe -WindowStyle Hidden
Start-Sleep 2
.\zapaudit-cli.exe --scan "http://127.0.0.1:8099/sqli?id=1" --authorized `
  --sqlmap --no-nuclei --sqlmap-timeout 2 --timeout 5 `
  --out check.html --json check.json
Get-Process TestTarget | Stop-Process -Force
```

Ожидается: сборка без ошибок; самотест 258/258; sqlmap 1.10; в JSON
`sqlmapUrls > 0`, `sqlmapVersion` заполнен и находка `source=sqlmap` с риском HIGH.

Запись трафика (если установлен Wireshark):

```powershell
.\zapaudit-cli.exe --check-wireshark
Start-Process ..\test-target\TestTarget.exe -WindowStyle Hidden
Start-Sleep 2
.\zapaudit-cli.exe --scan "http://127.0.0.1:8099/sqli?id=1" --authorized `
  --pcap .\check.pcapng --capture-interface loopback `
  --no-nuclei --timeout 5 --json check-pcap.json
& "C:\Program Files\Wireshark\capinfos.exe" -c -u .\check.pcapng
Get-Process TestTarget | Stop-Process -Force
```

Ожидается: `wireshark=ok`, файл `.pcapng` создан, `capinfos` показывает пакеты,
в JSON заполнены `pcapPath`, `pcapPackets`, `pcapNote`.

Пробы и отрицательные контроли:

```powershell
Start-Process ..\test-target\TestTarget.exe -WindowStyle Hidden
foreach ($u in 'search?q=hello','tpl?name=guest','redirect?url=/home','files?name=readme.txt',
               'item?id=1','echo?q=hello','api/echo?q=hello','docs?topic=sql','safe-redirect?next=/home') {
  .\zapaudit-cli.exe --scan ("http://127.0.0.1:8099/" + $u) --authorized --payloads `
    --no-nuclei --no-geo --json ("probe-" + ($u -replace '[?=/]','_') + ".json")
}
Get-Process TestTarget | Stop-Process -Force
```

Ожидается: находки по §12 на положительных эндпоинтах, ни одной находки
`source=PayloadsAllTheThings` на `/echo`, `/api/echo`, `/docs`, `/safe-redirect`.

Пакетная проверка списка (два стенда: 8099 и 8100):

```powershell
Start-Process ..\test-target\TestTarget.exe -WindowStyle Hidden
Start-Process ..\test-target\TestTarget.exe -ArgumentList 8100 -WindowStyle Hidden
Start-Sleep 2
@"
# комментарий
127.0.0.1:8099
http://127.0.0.1:8100/
127.0.0.1:8099
просто текст
report.pdf
"@ | Set-Content -Encoding UTF8 ..\sites.txt
.\zapaudit-cli.exe --batch ..\sites.txt --authorized --no-nuclei --timeout 3 `
  --out list.html --json list.json
Get-Process TestTarget | Stop-Process -Force
```

Ожидается: в списке **два** сайта (дубль отброшен, текст и имя файла пропущены),
оба проверены, в `list.json` `kind="batch"`, `sitesTotal=2`, `summary.findings > 0`,
в `list.html` строки окрашены по риску; код возврата 0 (или 3 с `--fail-on high`).
Ошибка одного сайта не мешает проверке второго: строка получает статус `error`.

### 15.3. Чек-лист

**Сборка и корректность**
- [ ] Сборка без ошибок и предупреждений (`/warn:4`).
- [ ] Нет синтаксиса новее C# 5.
- [ ] Нет дублирующихся классов/методов, мёртвого кода.
- [ ] Все ветки `CliMain` имеют реализацию (например, `--check-sqlmap` → `CheckSqlmap`).

**Безопасность**
- [ ] Аргументы внешних процессов экранируются; нет конкатенации без кавычек.
- [ ] Область скана ограничена хостом; поддомены — только по флагу.
- [ ] Payload-пробы не выходят на чужие хосты, без редиректов и follow-up.
- [ ] Отчёт экранирует HTML/JSON (XSS в отчёте невозможен).
- [ ] Нет секретов и паролей в коде/конфиге/логах.
- [ ] Опасные категории payload'ов не запускаются автоматически.

**Устойчивость**
- [ ] Отсутствие инструмента не прерывает скан, причина в отчёте.
- [ ] Битый/огромный файл библиотеки payload'ов не роняет загрузку.
- [ ] Таймауты и отмена работают; процессы завершаются.
- [ ] Ошибки сети не приводят к бесконечным циклам (есть лимиты).
- [ ] Кириллица/длинные пути/пробелы в путях не ломают запуск.

**Отчёты**
- [ ] HTML и JSON соответствуют фактическим данным.
- [ ] Группировка находок сохраняет адреса и счётчики.
- [x] Поля статистики Payloads в JSON (§11) и тест на них — 1.4.
- [ ] Даты, версии и примечания инструментов заполняются.

**Тесты**
- [ ] `--selftest` покрывает новые функции (парсеры, анализ проб, JSON).
- [ ] Добавленные тесты детерминированы и не требуют сети/ZAP.

**GUI**
- [ ] Все страницы открываются, элементы помещаются при 1000×700 и DPI 125%.
- [ ] Кнопки блокируются во время скана, отмена работает.
- [ ] Страница «Список»: загрузка файла, вставка текста, прогресс, фильтр по риску,
      цвета строк (High — красный, Medium — жёлтый, Low — синий), отчёты HTML/JSON.
- [ ] Новые настройки сохраняются в `config.json` и восстанавливаются.
- [ ] Тёмная тема без светлых артефактов; запись трафика и «Проверить Wireshark» работают.

**Документация**
- [ ] README соответствует коду (флаги, пути, лимиты, версии).
- [ ] Ограничения и non-goals описаны честно.

### 15.4. Definition of Done

- Сборка чистая, `--selftest` не ниже 173/173 (с учётом новых тестов; в 1.5 — 206).
- E2E-сценарий из §15.2 проходит, отчёт содержит находку sqlmap; при включённом
  pcap создаётся валидный `.pcapng` с пакетами.
- Нет регрессий в GUI/CLI и в политике безопасности.
- Изменения описаны в README; спорные места отмечены явно.

---

## 16. Сторонние компоненты

> ⚠️ **sqlmap и распространение.** Лицензия sqlmap (GPLv2 с пояснениями) считает
> производной работой программу, которая запускает sqlmap и разбирает его результаты.
> ZapAudit делает именно это. Если ZapAudit распространяется или продаётся вместе с
> sqlmap, нужно либо открыть ZapAudit под GPLv2, либо получить коммерческую лицензию
> sqlmap, либо не включать sqlmap в комплект (пользователь ставит его сам). k6 (AGPL-3.0)
> при поставке требует текст лицензии и ссылку на исходники. Это не юридическая
> консультация — перед коммерческим использованием уточните у юриста.

| Компонент | Лицензия | Источник |
|---|---|---|
| OWASP ZAP | Apache-2.0 | https://www.zaproxy.org/ |
| Nuclei | MIT | https://github.com/projectdiscovery/nuclei |
| nuclei-templates | MIT | https://github.com/projectdiscovery/nuclei-templates |
| k6 | AGPL-3.0 | https://github.com/grafana/k6 |
| ffuf | Apache-2.0 | https://github.com/ffuf/ffuf |
| sqlmap | GPL-2.0 | https://github.com/sqlmapproject/sqlmap |
| Python | PSF | https://www.python.org/ |
| PayloadsAllTheThings | MIT | https://github.com/swisskyrepo/PayloadsAllTheThings |
| Wireshark / tshark (не входит в комплект) | GPL-2.0 | https://www.wireshark.org/ |
| NVD API | — | https://nvd.nist.gov/ |

---

## 17. История изменений

### 1.5 (10.12.2026)

Добавлено:
- **Светлая и тёмная тема GUI**: палитра в `design\Theme.cs` (тёмная — фон
  `#0B1120`, карточки `#111A2C`, акцент `#7C6CFF`; светлая — `#F2F5FA` / `#FFFFFF`
  / `#5B4BE0`), переключение ссылкой в сайдбаре, сохранение в `config.json`.
  `Ui.Retheme` перекрашивает существующее дерево контролов и переключает
  системные полосы прокрутки без пересборки страниц.
- **Тёмная тема GUI** (базовая): тёмные списки, чекбоксы, числовые поля, полосы
  прогресса и прокрутки — `design\Ui.cs`, общий проход `Ui.Polish`.
- **Wireshark**: `Capture.cs` — поиск `tshark`/`dumpcap`, версия, интерфейсы,
  BPF-фильтр, запись `.pcapng` во время скана, подсчёт пакетов через `capinfos`,
  статус модуля `wireshark`; pcap-поля в HTML и JSON. На «Проверке» — строка
  состояния (инструмент, версия, dumpcap, интерфейс, фильтр, папка), на отдельной
  странице «Трафик» — инструменты, число интерфейсов, последний файл, пакеты,
  размер и кнопки открытия.
- **k6: видимые метрики**: поток `--out json` читается на лету, страница «Нагрузка»
  показывает живые запросы, RPS, ошибки, p95, VUs и объём отправлено/получено;
  блок «Что отправляется» перечисляет `HTTP GET`, адрес, скорость, длительность,
  редиректы, таймаут и один источник. Итог дополнен `data_sent`/`data_received`,
  CLI печатает строку «Трафик: отправлено … · получено …».
- **Payloads: понятнее на странице**: постоянная подсказка о локальном поиске,
  безопасных пробах и категориях «только просмотр»; сводка «master · записи ·
  категории · файлы»; расширенный диалог «Как это работает?».
- **Пассивный XSS**: `PassiveXss.cs` — анализ уже полученных HTML-ответов на
  отражение параметров (`<`, `>`, `"`, `'`), контексты text/tag/script, экранирование;
  находки Medium/Low/Info, модуль `xss`, поля `xssUrls`/`xssNote` в отчётах.
- CLI: `--pcap [файл]`, `--no-pcap`, `--tshark-path`, `--capture-interface`,
  `--check-wireshark`, `--xss`, `--no-xss`.
- GUI: галочка «Запись трафика (pcap)», кнопка «Открыть pcap», блок Wireshark
  в настройках с проверкой инструмента; галочка «Пассивный XSS» в настройках.
- Самотест: 223 проверки (BPF, разбор `tshark -D`, выбор интерфейса, pcap-настройки,
  пассивный XSS и его контексты, живые метрики k6, палитры и объём трафика).

Изменено:
- Версия приложения — 1.5.
- Таблицы и списки: тёмные заголовки, чередование строк, корректные ширины колонок
  при изменении размера окна; панель фильтров Payloads стала компактнее.
- Страница «Цель»: системный `TabControl` заменён собственными кнопками-вкладками
  (он рисовал светлую полосу).

### 1.4 (09.12.2026)

Исправлено:
- **SSTI-проба не срабатывала никогда**: ожидалось `62711761`, а 7919×7919 = `62710561`.
  Теперь множители случайные на каждый запуск, ответ вычисляется в коде.
- **Пробы брали из библиотеки небезопасные payload'ы**: SQL с `OR … OR` (может задеть
  все строки в UPDATE/DELETE), UNION-запросы, `Set-Cookie`-инъекции; фильтра от SSTI с
  выполнением кода не было. SSTI/SQL/CRLF — только встроенные, остальное через
  `IsSafeLibraryPayload`.
- Ложные срабатывания проб: CRLF по маркеру в теле/`Location`, XSS по URL-кодированному
  и JSON-отражению, SQL/traversal/SSTI по тексту, который и так есть на странице
  (добавлен базовый ответ), `postgresql.*error` через всю страницу, `ora-0` в словах.
- Вкладка «Payloads» запускала пробы без подтверждения права на проверку.
- Фильтр алертов ZAP по подстроке хоста пропускал `example.com.evil.org`.
- Аргументы внешних процессов не экранировались (путь с `\` в конце или URL с кавычкой
  ломали запуск).
- `--fail-on` с опечаткой молча становился `info`.
- `sqlmapVersion` нигде не заполнялся; статистики Payloads не было ни в JSON, ни в HTML.
- `Confidence` у проб всегда был «Средняя» (одинаковые ветки тернарного оператора).

Добавлено:
- Статусы модулей (`modules[]` в JSON, таблица в HTML, строка в CLI) и флаг `--strict`.
- SARIF 2.1.0 (`--sarif`), JSON-схема v2 (`schemaVersion`, `toolVersion`), `--version`.
- ffuf до ZAP и передача найденных путей в ZAP.
- Windows Job Object: внешние процессы завершаются вместе с ZapAudit.
- Пробы без библиотеки работают на встроенных payload'ах.
- Тестовый стенд: SSTI, отрицательные контроли; самотест 104 → 173.

## 18. Дисклеймер

ZapAudit не даёт гарантий и не заменяет аудит. Используйте только на своих
сервисах или при наличии письменного разрешения. Автор не несёт ответственности
за использование против чужих систем.
