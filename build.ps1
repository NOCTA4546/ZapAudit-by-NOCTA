[CmdletBinding()]
param(
    [switch]$Clean
)

$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$src = Join-Path $root 'src'
$design = Join-Path $root 'design'   # отдельная папка оформления (тема, UI-фабрики)
$dist = Join-Path $root 'dist'

$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) {
    $csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe'
}
if (-not (Test-Path $csc)) {
    throw 'Не найден csc.exe. Нужен .NET Framework 4.x (входит в Windows 10/11).'
}

if ($Clean -and (Test-Path $dist)) {
    Remove-Item $dist -Recurse -Force
}
New-Item -ItemType Directory -Force $dist | Out-Null

# Компилятор .NET Framework читает файлы без BOM как ANSI.
$sourceDirs = @($src)
if (Test-Path $design) { $sourceDirs += $design }
foreach ($dir in $sourceDirs) {
    Get-ChildItem $dir -Filter *.cs | ForEach-Object {
        $text = [IO.File]::ReadAllText($_.FullName, [Text.Encoding]::UTF8)
        [IO.File]::WriteAllText($_.FullName, $text, (New-Object Text.UTF8Encoding($true)))
    }
}

$files = @()
foreach ($dir in $sourceDirs) {
    $files += @(Get-ChildItem $dir -Filter *.cs | ForEach-Object { $_.FullName })
}
$base = @(
    '/nologo', '/optimize+', '/warn:4',
    '/r:System.dll',
    '/r:System.Core.dll',
    '/r:System.Drawing.dll',
    '/r:System.Windows.Forms.dll',
    '/r:System.Web.Extensions.dll',
    '/r:System.Security.dll',
    '/r:System.IO.Compression.dll',
    '/r:System.IO.Compression.FileSystem.dll'
)

$gui = Join-Path $dist 'ZapAudit.exe'
$cli = Join-Path $dist 'zapaudit-cli.exe'

& $csc ($base + @('/target:winexe', '/main:ZapAudit.Program', ('/out:' + $gui)) + $files)
if ($LASTEXITCODE -ne 0) {
    throw 'Сборка ZapAudit.exe завершилась с ошибкой.'
}

& $csc ($base + @('/target:exe', '/main:ZapAudit.CliMain', ('/out:' + $cli)) + $files)
if ($LASTEXITCODE -ne 0) {
    throw 'Сборка zapaudit-cli.exe завершилась с ошибкой.'
}

# Тестовый стенд: намеренно уязвимый сервер на 127.0.0.1:8099 для e2e-проверок (§12, §15.2).
$targetSrc = Join-Path $root 'test-target\TestTarget.cs'
if (Test-Path $targetSrc) {
    $targetExe = Join-Path $root 'test-target\TestTarget.exe'
    & $csc @('/nologo', '/optimize+', '/warn:4', '/target:exe', ('/out:' + $targetExe), $targetSrc)
    if ($LASTEXITCODE -ne 0) {
        Write-Warning 'Тестовый стенд не пересобран (возможно, TestTarget.exe сейчас запущен).'
    }
}

$readme = Join-Path $root 'README.md'
if (Test-Path $readme) {
    Copy-Item $readme (Join-Path $dist 'README.md') -Force
}

# Portable Nuclei кладём рядом, чтобы дополнительный сканер работал без установки.
$nuclei = Join-Path $root 'tools\nuclei.exe'
if (Test-Path $nuclei) {
    $tools = Join-Path $dist 'tools'
    New-Item -ItemType Directory -Force $tools | Out-Null
    Copy-Item $nuclei (Join-Path $tools 'nuclei.exe') -Force
    foreach ($extra in @('LICENSE.md', 'README.md')) {
        $source = Join-Path $root ('tools\' + $extra)
        if (Test-Path $source) {
            Copy-Item $source (Join-Path $tools $extra) -Force
        }
    }
}

# Portable k6 — управляемая нагрузочная проверка с одного источника.
$k6 = Join-Path $root 'tools\k6.exe'
if (Test-Path $k6) {
    $tools = Join-Path $dist 'tools'
    New-Item -ItemType Directory -Force $tools | Out-Null
    Copy-Item $k6 (Join-Path $tools 'k6.exe') -Force
}

# Ffuf — поиск скрытых путей по внешнему словарю.
$ffuf = Join-Path $root 'tools\ffuf.exe'
if (Test-Path $ffuf) {
    $tools = Join-Path $dist 'tools'
    New-Item -ItemType Directory -Force $tools | Out-Null
    Copy-Item $ffuf (Join-Path $tools 'ffuf.exe') -Force
}
$wordlists = Join-Path $root 'tools\wordlists'
if (Test-Path $wordlists) {
    $tools = Join-Path $dist 'tools'
    New-Item -ItemType Directory -Force $tools | Out-Null
    if (Test-Path (Join-Path $tools 'wordlists')) {
        Remove-Item (Join-Path $tools 'wordlists') -Recurse -Force
    }
    Copy-Item $wordlists (Join-Path $tools 'wordlists') -Recurse -Force
}

# sqlmap и portable Python — обнаружение SQL-инъекций без дампа данных.
$sqlmap = Join-Path $root 'tools\sqlmap\sqlmap.py'
if (Test-Path $sqlmap) {
    $tools = Join-Path $dist 'tools'
    New-Item -ItemType Directory -Force $tools | Out-Null
    if (Test-Path (Join-Path $tools 'sqlmap')) {
        Remove-Item (Join-Path $tools 'sqlmap') -Recurse -Force
    }
    Copy-Item (Join-Path $root 'tools\sqlmap') (Join-Path $tools 'sqlmap') -Recurse -Force
}
$pythonExe = Join-Path $root 'tools\python\python.exe'
if (Test-Path $pythonExe) {
    $tools = Join-Path $dist 'tools'
    New-Item -ItemType Directory -Force $tools | Out-Null
    if (Test-Path (Join-Path $tools 'python')) {
        Remove-Item (Join-Path $tools 'python') -Recurse -Force
    }
    Copy-Item (Join-Path $root 'tools\python') (Join-Path $tools 'python') -Recurse -Force
}

# PayloadsAllTheThings — библиотека payload'ов для поиска и безопасных проб.
$payloads = Join-Path $root 'tools\payloads\PayloadsAllTheThings-master'
if (Test-Path $payloads) {
    New-Item -ItemType Directory -Force (Join-Path $dist 'tools') | Out-Null
    if (Test-Path (Join-Path $dist 'tools\payloads')) {
        Remove-Item (Join-Path $dist 'tools\payloads') -Recurse -Force
    }
    New-Item -ItemType Directory -Force (Join-Path $dist 'tools\payloads') | Out-Null
    Copy-Item $payloads (Join-Path $dist 'tools\payloads') -Recurse -Force
}

Write-Host ''
Write-Host 'Сборка готова:' -ForegroundColor Green
Write-Host ('  ' + $gui)
Write-Host ('  ' + $cli)
