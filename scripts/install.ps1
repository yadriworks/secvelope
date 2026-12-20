# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
# Ringwall Windows PowerShell installer (Tier 1 policy gate, receipts, and CLI).
# Usage:
#   irm https://raw.githubusercontent.com/yadriworks/ringwall/main/scripts/install.ps1 | iex
#   .\scripts\install.ps1 -Profile developer -Prefix "$env:LOCALAPPDATA\Ringwall"
param(
  [ValidateSet('developer', 'team', 'enterprise')]
  [string]$Profile = 'developer',
  [string]$Prefix = "$env:LOCALAPPDATA\Ringwall",
  [string]$Ref = 'main',
  [string]$Source = '',
  [switch]$NoSetup
)

$ErrorActionPreference = 'Stop'
$RepoUrl = 'https://github.com/yadriworks/ringwall'

function Assert-SupportedNode {
  $nodeCmd = Get-Command node -ErrorAction SilentlyContinue
  if (-not $nodeCmd) {
    throw "Node.js 22.14.0 or newer is required. Install Node.js 22 LTS from https://nodejs.org/ and retry."
  }
  $verRaw = (& node -p "process.versions.node").Trim()
  $parts = $verRaw.Split('.')
  $major = [int]$parts[0]
  $minor = [int]$parts[1]
  if ($major -lt 22 -or ($major -eq 22 -and $minor -lt 14)) {
    throw "Node.js 22.14.0 or newer is required (Node 20 is end-of-life; found v$verRaw)."
  }
  Write-Host "Using Node.js v$verRaw"
}

Assert-SupportedNode

$work = Join-Path ([System.IO.Path]::GetTempPath()) ("ringwall-install-" + [System.Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work -Force | Out-Null

try {
  if ($Source) {
    $srcDir = (Resolve-Path -LiteralPath $Source -ErrorAction Stop).Path
  } else {
    $zipPath = Join-Path $work "ringwall.zip"
    Write-Host "Downloading Ringwall ($Ref) from $RepoUrl ..."
    Invoke-WebRequest -Uri "$RepoUrl/archive/$Ref.zip" -OutFile $zipPath -UseBasicParsing
    Expand-Archive -Path $zipPath -DestinationPath (Join-Path $work "src") -Force
    $srcDir = (Get-ChildItem -Path (Join-Path $work "src") -Directory | Select-Object -First 1).FullName
  }

  $appDir = Join-Path $Prefix "app"
  $binDir = Join-Path $Prefix "bin"
  New-Item -ItemType Directory -Path $appDir -Force | Out-Null
  New-Item -ItemType Directory -Path $binDir -Force | Out-Null

  Copy-Item -Path (Join-Path $srcDir "packages\cli\*") -Destination $appDir -Recurse -Force
  $coreDest = Join-Path $appDir "node_modules\@yadriworks\ringwall-core"
  New-Item -ItemType Directory -Path $coreDest -Force | Out-Null
  Copy-Item -Path (Join-Path $srcDir "packages\core\*") -Destination $coreDest -Recurse -Force

  $cmdShim = "@echo off`r`nsetlocal`r`nnode `"%~dp0..\app\bin\ringwall.cjs`" %*`r`nexit /b %ERRORLEVEL%`r`n"
  $ps1Shim = '& node (Join-Path $PSScriptRoot "../app/bin/ringwall.cjs") @args' + "`r`nexit `$LASTEXITCODE`r`n"
  Set-Content -Path (Join-Path $binDir "ringwall.cmd") -Value $cmdShim -Encoding ASCII -NoNewline
  Set-Content -Path (Join-Path $binDir "ringwall.ps1") -Value $ps1Shim -Encoding UTF8 -NoNewline

  Write-Host "Installed Ringwall CLI to $binDir"
  Write-Host "Add $binDir to your User PATH, then run 'ringwall --version' and 'ringwall init' inside a project folder."
  Write-Host "Native Windows support is experimental. Use a private project directory with restricted NTFS permissions. Kernel confinement (ringwall run) requires Linux."
} finally {
  Remove-Item -Path $work -Recurse -Force -ErrorAction SilentlyContinue
}
