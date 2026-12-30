@rem SPDX-License-Identifier: LicenseRef-Secvelope-Personal-1.0
@rem SPDX-FileCopyrightText: 2024-2026 YadriWorks Inc.
@echo off
setlocal DisableDelayedExpansion
set "setup="
if /i "%~1"=="-NoSetup" set "setup=-NoSetup"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -File "%~dp0scripts\install.ps1" -Source "%~dp0." %setup%
set "result=%ERRORLEVEL%"
if not "%result%"=="0" echo Installation failed. If PowerShell scripts are restricted, run node . in the extracted folder to try the demo.
if not defined CI if "%~1"=="" pause
exit /b %result%
