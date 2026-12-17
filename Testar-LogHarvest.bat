@echo off
setlocal EnableExtensions DisableDelayedExpansion

pushd "%~dp0" || (
    echo Nao foi possivel abrir a pasta do LogHarvest.
    pause
    exit /b 1
)

if not exist "tools\Test-LogHarvest.ps1" (
    echo O script tools\Test-LogHarvest.ps1 nao foi encontrado.
    popd
    pause
    exit /b 1
)

if not exist "output\" mkdir "output"
if not exist "output\" (
    echo Nao foi possivel criar a pasta output.
    popd
    pause
    exit /b 1
)

echo Relatorio de testes: output\teste-logharvest.json
rem Deixa o Windows PowerShell carregar os modulos padrao mesmo ao iniciar pelo PowerShell 7.
set "PSModulePath="
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File ".\tools\Test-LogHarvest.ps1" -BothPowerShells -Native -ReportPath ".\output\teste-logharvest.json"
set "result=%errorlevel%"
popd

if "%result%"=="0" (
    echo Suite concluida.
) else (
    echo A suite retornou o codigo %result%. Confira o resumo acima.
)
pause
exit /b %result%
