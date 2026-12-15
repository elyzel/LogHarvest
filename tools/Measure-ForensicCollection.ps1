[CmdletBinding()]
param(
    [string]$ProjectRoot,
    [ValidateRange(3, 100)][int]$Runs = 3,
    [datetime]$Start = [datetime]'2026-12-07',
    [datetime]$End = [datetime]'2026-12-14',
    [ValidateRange(1, 2147483647)][int]$MaxEvents = 25,
    [ValidateSet('Full','Triage')][string]$Depth = 'Full'
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw 'This benchmark uses the native Windows System channel.'
}

if (-not $ProjectRoot) { $ProjectRoot = Join-Path $PSScriptRoot '..' }
$repo = (Resolve-Path -LiteralPath $ProjectRoot).Path
Import-Module (Join-Path $repo 'src/Forensics/Providers/Provider.Windows.psm1')
$import = Import-Module (Join-Path $repo 'src/Forensics/Collection.psm1') -PassThru -Force
& $import {
    function script:Import-PowerShellDataFile {
        param($LiteralPath)
        $plan = Microsoft.PowerShell.Utility\Import-PowerShellDataFile -LiteralPath $LiteralPath
        $system = $plan.Sources | Where-Object Key -eq 'System' | Select-Object -First 1
        $system.Remove('Ids')
        if ($system.ContainsKey('TriageIds')) { $system.Remove('TriageIds') }
        $plan.Sources = @($system)
        $plan
    }
    function script:Get-WindowsForensicCollector {}
    function script:Import-Module {}
    function script:Export-ForensicFileArtifacts {
        param($Platform, $Profile, $Range, $Directory)
        @{ Files = @(); Steps = @() }
    }
}

$parent = [IO.Path]::GetTempPath()
$scratch = Join-Path $parent ('logharvest-benchmark-' + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($scratch)
try {
    $samples = @(for ($i = 1; $i -le $Runs; $i++) {
        $settings = @{
            Platform = 'Windows'; Profile = 'Persistence'; CaseId = 'BENCH'; Examiner = 'Benchmark'
            Range = [pscustomobject]@{ Start = $Start; End = $End }
            Directory = $scratch; MaxEvents = $MaxEvents; Silent = $true
        }
        if ($Depth -ne 'Full') { $settings.Depth = $Depth }
        $startUtc = [datetimeoffset]::UtcNow
        $duration = [Diagnostics.Stopwatch]::StartNew()
        $case = Invoke-ForensicCollection @settings
        $duration.Stop()
        if ($case.Status -ne ('Conclu{0}do' -f [char]237) -or $case.EventCount -ne $MaxEvents) {
            throw "Unexpected benchmark result: $($case.Status), $($case.EventCount) events."
        }
        $raw = Get-ChildItem -LiteralPath (Join-Path $case.Path '03_raw') -Filter '*.evtx' -File
        $ids = @(Get-WinEvent -Path $raw.FullName | ForEach-Object { try { $_.RecordId } finally { $_.Dispose() } })
        $flushed = Get-Content -LiteralPath (Join-Path $case.Path '00_manifest/collection.log') |
            Where-Object { $_ -match '^\S+ \[[^\]]+\] Brutos/System ' } | Select-Object -First 1
        if (-not $flushed -or $ids.Count -ne $MaxEvents) { throw 'Missing validated System EVTX.' }
        $published = [datetimeoffset]::Parse(($flushed -split ' ', 2)[0])
        $ledgerMs = $null
        $manifest = Get-Content -LiteralPath (Join-Path $case.Path '00_manifest/case.json') -Raw | ConvertFrom-Json
        if ($manifest.PSObject.Properties['HarvestHistory']) {
            $ledgerMs = $manifest.HarvestWriteMs
            $records = @(Get-Content -LiteralPath (Join-Path $case.Path $manifest.HarvestHistory) | ForEach-Object { ConvertFrom-Json $_ })
            if ($records.Count -ne $case.ExportHistory.Count -or $records.Count -eq 0) { throw 'History and terminal counts differ.' }
            foreach ($state in $manifest.HarvestTotals.PSObject.Properties) {
                if ($state.Value -ne @($records | Where-Object status -eq $state.Name).Count) { throw 'History and manifest totals differ.' }
            }
            foreach ($file in ($records | ForEach-Object outputFiles)) {
                if ((Get-FileHash -LiteralPath (Join-Path $case.Path $file.path)).Hash -ne $file.sha256) {
                    throw 'An evidence hash differs from the history.'
                }
            }
            foreach ($line in (Get-Content -LiteralPath $case.HashFile)) {
                $hash, $file = $line -split '  ', 2
                if ((Get-FileHash -LiteralPath (Join-Path $case.Path $file)).Hash -ne $hash) { throw 'A package checksum differs.' }
            }
        }
        $process = Get-Process -Id $PID
        [pscustomobject]@{
            DurationMs = $duration.ElapsedMilliseconds; FirstEvtxMs = [math]::Round(($published - $startUtc).TotalMilliseconds)
            Events = $case.EventCount; EvtxBytes = $raw.Length; PeakProcessBytes = $process.PeakWorkingSet64
            Selection = $ids -join ','; LedgerMs = $ledgerMs
        }
    })
    if (@($samples | Select-Object -ExpandProperty Selection -Unique).Count -ne 1) {
        throw 'The retained System records changed between runs.'
    }
    $source = Join-Path $repo 'src/Forensics/Collection.psm1'
    [pscustomobject]@{
        PowerShell = $PSVersionTable.PSVersion.ToString(); Depth = $Depth; Channel = 'System'
        StartUtc = $Start.ToUniversalTime().ToString('o'); EndUtc = $End.ToUniversalTime().ToString('o')
        Limit = $MaxEvents; Formats = 'EVTX/CSV/JSON/HTML'
        CollectionSha256 = (Get-FileHash -LiteralPath $source).Hash
        SelectionSha256 = [Convert]::ToBase64String([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($samples[0].Selection)))
        Samples = @($samples | Select-Object DurationMs,FirstEvtxMs,Events,EvtxBytes,PeakProcessBytes,LedgerMs)
    } | ConvertTo-Json -Depth 4
}
finally {
    Remove-Module -ModuleInfo $import
    $resolved = (Resolve-Path -LiteralPath $scratch).Path
    if ($resolved -eq $scratch -and $resolved.StartsWith((Join-Path $parent 'logharvest-benchmark-'), [StringComparison]::OrdinalIgnoreCase)) {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
