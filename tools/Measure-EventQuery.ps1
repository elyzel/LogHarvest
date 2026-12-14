[CmdletBinding()]
param(
    [string]$BaselineCommit = 'a8a05f1',
    [datetime]$SystemStart = [datetime]'2026-12-07',
    [datetime]$SystemEnd = [datetime]'2026-12-14'
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$baseline = (git -C $repo show "${BaselineCommit}:src/Windows/EventQuery.psm1") -join [Environment]::NewLine
if ($LASTEXITCODE) { throw 'Baseline not found' }
$baseline = $baseline.TrimStart([char]0xFEFF)
$current = [IO.File]::ReadAllText((Join-Path $repo 'src/Windows/EventQuery.psm1'))
$previous = New-Module -Name QueryBaseline -ScriptBlock ([scriptblock]::Create($baseline))
$updated = New-Module -Name QueryUpdated -ScriptBlock ([scriptblock]::Create($current))
$scenarios = @(
    @{ Name='All historico'; Query=@{LogName='*';Start=[datetime]'2000-01-01';End=[datetime]'2000-01-02';MaxEvents=1} }
    @{ Name='System 25'; Query=@{LogName='System';Start=$SystemStart;End=$SystemEnd;MaxEvents=25} }
)
"PowerShell $($PSVersionTable.PSVersion)"
foreach ($scenario in $scenarios) {
    $samples = [Collections.Generic.List[object]]::new()
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        foreach ($module in $previous,$updated) {
            $measured = & $module {
                param($Query)
                $warnings = @()
                $records = @()
                $status = 'OK'
                $timer = [Diagnostics.Stopwatch]::StartNew()
                try { $records = @(Invoke-LogQuery @Query -Silent -Quick -WarningVariable warnings) }
                catch { $status = $_.FullyQualifiedErrorId }
                $timer.Stop()
                $keys = ($records | ForEach-Object { "$($_.LogName)/$($_.RecordId)" }) -join '|'
                @{ Duration = $timer.ElapsedMilliseconds; State = $status; Count = $records.Count; Warnings = $warnings.Count; Keys = $keys }
            } $scenario.Query
            $samples.Add([pscustomobject]@{ Version=$module.Name; Duration=$measured.Duration; State=$measured.State; Count=$measured.Count; Warnings=$measured.Warnings; Keys=$measured.Keys })
        }
    }
    foreach ($set in ($samples | Group-Object Version)) {
        $times = @($set.Group.Duration | Sort-Object)
        $counts = $set.Group | ForEach-Object Count
        "$($scenario.Name) $($set.Name) mediana=$($times[1])ms faixa=$($times[0])-$($times[2])ms estado=$($set.Group.State -join ',') eventos=$($counts -join ',') avisos=$($set.Group.Warnings -join ',')"
    }
    "$($scenario.Name) conjuntos ordenados distintos: $(@($samples | Select-Object -ExpandProperty Keys -Unique).Count)"
}
