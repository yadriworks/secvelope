# SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
# SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
# Double-click Install.cmd in the extracted source folder, or use PowerShell:
#   .\scripts\install.ps1 -Source . -Prefix "$env:LOCALAPPDATA\Secvelope"
# -NoSetup skips the disposable demo. Installation never initializes the current folder.
param(
  [ValidateSet('developer', 'team', 'enterprise')]
  [Alias('Profile')]
  [string]$InstallProfile = 'developer',
  [string]$Prefix = "$env:LOCALAPPDATA\Secvelope",
  [string]$Ref = 'main',
  [string]$Source = '',
  [switch]$NoSetup
)

$ErrorActionPreference = 'Stop'
$RepoUrl = 'https://github.com/yadriworks/secvelope'
$upgrade = 'Install Node.js 24 from https://nodejs.org/en/download and reopen Install.cmd.'
$node = Get-Command -Name node.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $node) { throw "Node.js 22.14.0 or newer is required. $upgrade" }
$nodePath = $node.Source
$version = & $nodePath -p 'process.versions.node'
if ($LASTEXITCODE -ne 0 -or $version -notmatch '^(\d+)\.(\d+)\.\d+$') {
  throw "Could not check Node.js. $upgrade"
}
if ([version]$version -lt [version]'22.14.0') {
  throw "Node.js 22.14.0 or newer is required. Found v$version. $upgrade"
}
Write-Host "Using Node.js v$version"

$work = Join-Path ([System.IO.Path]::GetTempPath()) ("secvelope-install-" + [System.Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
try {
  if ($Source) {
    $srcDir = (Resolve-Path -LiteralPath $Source).Path
  } else {
    $zipPath = Join-Path $work "secvelope.zip"
    Write-Host "Downloading Secvelope ($Ref) from $RepoUrl ..."
    Invoke-WebRequest -Uri "$RepoUrl/archive/$Ref.zip" -OutFile $zipPath -UseBasicParsing
    Expand-Archive -LiteralPath $zipPath -DestinationPath (Join-Path $work "src")
    $srcDir = (Get-ChildItem -LiteralPath (Join-Path $work "src") -Directory | Select-Object -First 1).FullName
  }

  $cli = Join-Path $srcDir 'packages\cli'
  $core = Join-Path $srcDir 'packages\core'
  $preview = Join-Path $srcDir 'scripts\preview-check.js'
  foreach ($file in @((Join-Path $cli 'bin\secvelope.cjs'), (Join-Path $core 'index.js'), $preview)) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw 'Extract the complete source archive and reopen Install.cmd.' }
  }

  $appDir = Join-Path $Prefix 'app'
  $binDir = Join-Path $Prefix 'bin'
  $coreDest = Join-Path $appDir 'node_modules\@yadriworks\secvelope-core'
  foreach ($folder in @($appDir, $binDir, $coreDest)) {
    New-Item -ItemType Directory -Path $folder -Force | Out-Null
  }
  foreach ($item in @($cli, $core)) {
    $destination = if ($item -eq $cli) { $appDir } else { $coreDest }
    foreach ($entry in (Get-ChildItem -LiteralPath $item)) {
      if ($entry.Name -ne 'node_modules') {
        Copy-Item -LiteralPath $entry.FullName -Destination $destination -Recurse -Force
      }
    }
  }

  $cmdShim = "@echo off`r`nsetlocal DisableDelayedExpansion`r`nset NoDefaultCurrentDirectoryInExePath=1`r`nnode.exe `"%~dp0..\app\bin\secvelope.cjs`" %*`r`nexit /b %ERRORLEVEL%`r`n"
  $ps1Shim = '& node.exe (Join-Path $PSScriptRoot "../app/bin/secvelope.cjs") @args' + "`r`nexit `$LASTEXITCODE`r`n"
  $launcher = Join-Path $binDir 'secvelope.cmd'
  Set-Content -LiteralPath $launcher -Value $cmdShim -Encoding ASCII -NoNewline
  Set-Content -LiteralPath (Join-Path $binDir 'secvelope.ps1') -Value $ps1Shim -Encoding UTF8 -NoNewline

  $installed = & $launcher --version
  if ($LASTEXITCODE -ne 0 -or $installed -notmatch '^secvelope \d+\.\d+\.\d+') {
    throw 'Secvelope did not pass its installed version check.'
  }
  if (-not $NoSetup) {
    $entry = Join-Path $appDir 'bin\secvelope.cjs'
    & $nodePath -e 'require(process.argv[1]).verifyPreview(process.argv[2], process.argv[3])' $preview $entry $work
    if ($LASTEXITCODE -ne 0) { throw 'The installed CLI did not pass its offline demo.' }
    Write-Host 'Allowed README.md. Blocked .env. Verified two signed decisions offline.'
  }
  $invoke = "& '" + (Resolve-Path -LiteralPath $launcher).Path.Replace("'", "''") + "'"
  Write-Host "Installed $installed. Your PATH and projects are unchanged."
  Write-Host 'Run this in PowerShell to see the commands.'
  Write-Host "$invoke --help"
  Write-Host 'To start protecting a project, open its folder in PowerShell and run'
  Write-Host "$invoke init"
  Write-Host 'Native Windows support is experimental. Use a private folder with restricted NTFS permissions. Kernel confinement requires Linux.'
} finally {
  Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
