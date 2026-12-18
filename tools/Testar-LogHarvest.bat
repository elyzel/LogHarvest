@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "PSModulePath="
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0Testar-LogHarvest.ps1" -CenarioCompleto %*
set "resultado=%errorlevel%"
pause
exit /b %resultado%
