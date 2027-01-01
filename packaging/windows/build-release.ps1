<#
.SYNOPSIS
    Build a runnable Windows release archive for Obscura Local.

.DESCRIPTION
    Compiles the release binary, assembles a self-contained folder with the
    executable, the example configuration and the license, then packs it into
    a versioned .zip archive. The archive is the runnable application: unzip
    it and start obscura-local.exe.

.PARAMETER Version
    Version used in the archive name. Defaults to the Cargo package version.

.PARAMETER SkipBuild
    Reuse the binary already present in target/release.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File packaging\windows\build-release.ps1
#>
[CmdletBinding()]
param(
    [string]$Version,
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"

$root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$binary = Join-Path $root "target\release\obscura-local.exe"
$distRoot = Join-Path $root "dist"

if (-not $Version) {
    $cargo = Get-Content (Join-Path $root "Cargo.toml") -Raw
    if ($cargo -match '(?m)^version\s*=\s*"([^"]+)"') {
        $Version = $Matches[1]
    } else {
        throw "cannot determine the version from Cargo.toml"
    }
}

if (-not $SkipBuild) {
    Write-Host "==> Building the release binary"
    Push-Location $root
    try {
        cargo build --release
        if ($LASTEXITCODE -ne 0) { throw "cargo build --release failed" }
    } finally {
        Pop-Location
    }
}

if (-not (Test-Path $binary)) {
    throw "release binary not found: $binary"
}

$stage = Join-Path $distRoot "obscura-local-$Version-windows-x64"
$archive = Join-Path $distRoot "obscura-local-$Version-windows-x64.zip"

Write-Host "==> Assembling $stage"
if (Test-Path $stage) {
    # Best effort: a loaded WinDivert64.sys driver keeps its file locked, so
    # leftover files are skipped and overwritten below only when possible.
    Get-ChildItem $stage -Force | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
}
New-Item -ItemType Directory -Path $stage -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $stage "config") -Force | Out-Null

function Copy-Payload {
    param([string]$Source, [string]$Target)
    if (-not (Test-Path $Source)) { throw "missing payload file: $Source" }
    try {
        Copy-Item $Source $Target -Force -ErrorAction Stop
    } catch {
        $existing = Test-Path $Target
        if ($existing -and ((Get-Item $Target).Length -eq (Get-Item $Source).Length)) {
            Write-Host "    (kept locked file $Target)"
        } else {
            throw
        }
    }
}

Copy-Payload $binary (Join-Path $stage "obscura-local.exe")
Copy-Payload (Join-Path $root "config\obscura.toml") (Join-Path $stage "config\obscura.toml")
Copy-Payload (Join-Path $root "LICENSE") (Join-Path $stage "LICENSE")
Copy-Payload (Join-Path $root "README.md") (Join-Path $stage "README.md")

# WinDivert (LGPL-3.0): DLL and driver for the DPI bypass feature.
$windivert = Join-Path $root "vendor\windivert"
if (Test-Path (Join-Path $windivert "x64\WinDivert.dll")) {
    Copy-Payload (Join-Path $windivert "x64\WinDivert.dll") (Join-Path $stage "WinDivert.dll")
    Copy-Payload (Join-Path $windivert "x64\WinDivert64.sys") (Join-Path $stage "WinDivert64.sys")
    Copy-Payload (Join-Path $windivert "LICENSE") (Join-Path $stage "WinDivert-LICENSE.txt")
}

$readme = @"
Obscura Local $Version — Windows x64
====================================

Запуск без установки:

  1. Распакуйте архив в удобную папку.
  2. Запустите obscura-local.exe — Windows запросит права администратора
     (UAC), откроется графическая панель без консольного окна.
  3. На заглавной странице одна круглая кнопка включает/выключает обход DPI.
     Под ней — разделы «Настройки», «DNS», «Диагностика» и «Журнал».
  4. Закрытие окна сворачивает программу в трей: обход и DNS-служба
     продолжают работать в фоне. Клик по иконке в трее возвращает окно,
     меню иконки — включить/выключить обход или выйти («Выход»).

Быстрая проверка из командной строки (вывод печатается в консоль, из которой
запущена команда):

  obscura-local.exe version
  obscura-local.exe resolve example.com A
  obscura-local.exe check example.com
  obscura-local.exe dnssec cloudflare.com
  obscura-local.exe serve -b 127.0.0.1:5353

Системный DNS:

  obscura-local.exe dns status
  obscura-local.exe dns recover    # вернуть настройки после сбоя

Обход DPI (локальная десинхронизация TLS, не VPN):

  obscura-local.exe dpi status     # состояние и настройки
  obscura-local.exe dpi test       # проверить доступ и подобрать стратегию
  obscura-local.exe dpi run        # запустить движок (Ctrl+C — остановка)

По умолчанию включён универсальный автоподбор (mode = "smart") и автозапуск:
для каждого нового домена (SNI) движок сам проверяет прямой доступ (250 мс),
а затем пробует техники в порядке профиля сервиса (в стиле Flowseal/zapret):
для YouTube/googlevideo первыми идут fake-badseq-split/disorder и tlsrec, для
Discord — split2/disorder2, для остальных — общий набор; свой порядок можно
задать списком strategy_candidates в [dpi]. Пробы идут через настоящий
TLS-обмен небольшим пулом воркеров (до 6 одновременных проб на хост), а
фейковый ClientHello строится из ClientHello самого браузера заменой SNI на
www.google.com (сохраняется TLS-отпечаток браузера), с padding до длины
настоящего сегмента и 11 повторами. Выбор занимает около секунды, сайты,
которые открываются напрямую, не трогаются, а выбранная техника запоминается
для домена и его базового домена (например, для всех rr*.googlevideo.com) и
сохраняется в dpi-cache.toml рядом с конфигом — после перезапуска настройка
   не требуется. Если быстрый подбор не подтвердил стратегию, применяется
   техника, обязательно делящая настоящий ClientHello (обычно fake+split2 с
   badseq): чистый фейк, выученный для другого домена, в резерв не берётся. В
   журнале для заблокированного хоста пишется причина прямого теста (адрес
   недоступен / сервер не ответил / рукопожатие не завершено), а фоновая проба
   продолжает искать до 5 секунд и при успехе повторно отправляет ClientHello.
   Если хост снова зависает, движок запоминает неудачную стратегию и
   переключает хост (и его базовый домен с соседними поддоменами) на
   следующую из профиля, пропуская уже проверенные неудачные. Содержимое
   настоящего ClientHello не меняется, поэтому TLS-рукопожатие (включая
   TLS 1.3) остаётся целым.
Закрытие окна сворачивает программу в трей — обход продолжает работать;
полностью выключить обход можно круглой кнопкой на главной или пунктом
«Выход» в меню иконки в трее. Кнопка «ВЫКЛЮЧИТЬ» сразу снимает перехват
WinDivert; уже открытые соединения браузера могут жить до перезапуска
браузера, поэтому после включения/выключения обхода перезапустите браузер
(или закройте вкладки).
Обрабатываются все TCP-порты, поэтому обход работает для браузеров, игр и
любых приложений. WinDivert.dll и WinDivert64.sys лежат рядом с
obscura-local.exe (уже в архиве).
Поддерживаются IPv4 и IPv6, а также большие ClientHello (2 КБ), разбитые на
несколько TCP-сегментов. Подробности — раздел «Обход DPI» в README.md.

Релизная сборка всегда запускается от администратора (манифест
requireAdministrator, запрос UAC). Для системного DNS используйте --system-dns;
исходные настройки сохраняются в снимок и восстанавливаются при остановке.

Конфигурация: config\obscura.toml (пример с комментариями).

Ограничения: это не VPN; обход блокировок по IP не гарантируется; DoH/DoT
шифруют только участок до резолвера. Обход DPI помогает только при
фильтрации по SNI/DPI. Подробности — README.md.
"@

Set-Content -Path (Join-Path $stage "START-HERE.txt") -Value $readme -Encoding UTF8

Write-Host "==> Creating $archive"
if (Test-Path $archive) { Remove-Item $archive -Force }
Compress-Archive -Path (Join-Path $stage "*") -DestinationPath $archive -CompressionLevel Optimal

$size = (Get-Item $archive).Length
Write-Host ""
Write-Host "Archive: $archive"
Write-Host ("Size:    {0:N1} MB" -f ($size / 1MB))
Write-Host "SHA256:  $((Get-FileHash $archive -Algorithm SHA256).Hash)"
