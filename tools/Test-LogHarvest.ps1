<#
.SYNOPSIS
Runs the LogHarvest Windows verification suite with isolated fixtures.
.PARAMETER BothPowerShells
Runs Windows PowerShell 5.1 and PowerShell 7 when available.
.PARAMETER Native
Also reads the local System log and validates real TXT and EVTX exports.
.PARAMETER SystemStart
Start of the native test window. Defaults to seven days ago.
.PARAMETER SystemEnd
End of the native test window. Defaults to the current time.
.PARAMETER ReportPath
Optional JSON report path.
#>
[CmdletBinding()]
param(
    [switch]$BothPowerShells,
    [switch]$Native,
    [datetime]$SystemStart = (Get-Date).AddDays(-7),
    [datetime]$SystemEnd = (Get-Date),
    [string]$ReportPath
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
Set-StrictMode -Version Latest
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Esta suite requer Windows.' }
if ($Native -and $SystemStart -ge $SystemEnd) { throw 'SystemStart deve ser anterior a SystemEnd.' }

$tests = @(
    @{ Name = 'Consultas e formatos'; File = 'Test-EventQuery.ps1' }
    @{ Name = 'Pacote forense, autenticacao, persistencia, PowerShell e triagem'; File = 'Test-ForensicTriage.ps1' }
    @{ Name = 'Visitas e downloads de navegador'; File = 'Test-BrowserSqliteFallback.ps1' }
    @{ Name = 'Unidades presentes e historico'; File = 'Test-WindowsStorage.ps1' }
    @{ Name = 'Criacao de contas'; File = 'Test-AccountCreation.ps1' }
    @{ Name = 'Artefatos ActivitiesCache'; File = 'Test-ActivityCacheSnapshot.ps1' }
    @{ Name = 'Historico de exportacao e SHA-256'; File = 'Test-HarvestHistory.ps1' }
)
if ($Native) {
    $tests[0].Arguments = @('-Native','-SystemStart',$SystemStart.ToString('o'),'-SystemEnd',$SystemEnd.ToString('o'))
}

$current = (Get-Process -Id $PID).Path
$executables = if ($BothPowerShells) { 'powershell.exe','pwsh.exe' } else { $current }
$results = [Collections.Generic.List[object]]::new()
foreach ($executable in $executables) {
    $engine = Get-Command -Name $executable -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $engine) {
        $results.Add([pscustomobject]@{ PowerShell = $executable; Teste = 'Suite'; Status = 'IGNORADO'; Codigo = $null; DuracaoMs = $null })
        continue
    }
    $version = & $engine.Source -NoProfile -NonInteractive -Command '$PSVersionTable.PSVersion.ToString()'
    foreach ($test in $tests) {
        Write-Host "`n[$version] $($test.Name)"
        $timer = [Diagnostics.Stopwatch]::StartNew()
        $testArguments = @()
        if ($test.ContainsKey('Arguments')) { $testArguments = $test.Arguments }
        & $engine.Source -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot $test.File) @testArguments
        $code = $LASTEXITCODE
        $results.Add([pscustomobject]@{
            PowerShell = $version; Teste = $test.Name; Status = if ($code -eq 0) { 'OK' } else { 'FALHOU' }
            Codigo = $code; DuracaoMs = $timer.ElapsedMilliseconds
        })
    }
}

$results | Format-Table -AutoSize
if ($ReportPath) {
    $report = [ordered]@{ ExecutadoUtc = [datetime]::UtcNow.ToString('o'); TesteNativo = [bool]$Native; Resultados = $results.ToArray() }
    [IO.File]::WriteAllText([IO.Path]::GetFullPath($ReportPath), (ConvertTo-Json -InputObject $report -Depth 4), [Text.UTF8Encoding]::new($false))
}
if ($results.Status -contains 'FALHOU' -or $results.Status -notcontains 'OK') { exit 1 }
