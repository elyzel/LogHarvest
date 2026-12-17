@echo off
setlocal EnableExtensions DisableDelayedExpansion

pushd "%~dp0" || (
    echo Nao foi possivel abrir a pasta do LogHarvest.
    pause
    exit /b 1
)

if not exist "WinLogExtractor.ps1" (
    echo WinLogExtractor.ps1 nao foi encontrado na pasta do iniciador.
    popd
    pause
    exit /b 1
)

rem Carrega os modulos padrao do Windows PowerShell mesmo se chamado pelo pwsh.
set "PSModulePath="
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -ExecutionPolicy Bypass -File ".\WinLogExtractor.ps1" %*
set "result=%errorlevel%"
popd

if not "%result%"=="0" pause
exit /b %result%
