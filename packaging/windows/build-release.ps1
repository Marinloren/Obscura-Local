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
if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory -Path $stage | Out-Null
New-Item -ItemType Directory -Path (Join-Path $stage "config") | Out-Null

Copy-Item $binary (Join-Path $stage "obscura-local.exe")
Copy-Item (Join-Path $root "config\obscura.toml") (Join-Path $stage "config\obscura.toml")
Copy-Item (Join-Path $root "LICENSE") (Join-Path $stage "LICENSE")
Copy-Item (Join-Path $root "README.md") (Join-Path $stage "README.md")

$readme = @"
Obscura Local $Version — Windows x64
====================================

Запуск без установки:

  1. Распакуйте архив в удобную папку.
  2. Запустите obscura-local.exe — откроется графическая панель.

Быстрая проверка из командной строки:

  obscura-local.exe version
  obscura-local.exe resolve example.com A
  obscura-local.exe check example.com
  obscura-local.exe dnssec cloudflare.com
  obscura-local.exe serve -b 127.0.0.1:5353

Системный DNS:

  obscura-local.exe dns status
  obscura-local.exe dns recover    # вернуть настройки после сбоя

Порт 53 требует запуска от администратора. Для системного DNS используйте
--system-dns (тоже от администратора); исходные настройки сохраняются в
снимок и восстанавливаются при остановке.

Конфигурация: config\obscura.toml (пример с комментариями).

Ограничения: это не VPN; обход блокировок по IP/SNI/DPI не гарантируется;
DoH/DoT шифруют только участок до резолвера. Подробности — README.md.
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
