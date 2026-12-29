[CmdletBinding()]
param(
    [string]$ProjectRoot,
    [ValidateRange(3, 100)][int]$Runs = 3,
    [datetime]$Start = [datetime]'2026-12-07',
    [datetime]$End = [datetime]'2026-12-14',
    [ValidateRange(0, 2147483647)][int]$MaxEvents = 25,
    [ValidateSet('Full','Triage')][string]$Depth = 'Full',
    [switch]$Operational,
    [string]$OutputPath
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if (-not $ProjectRoot) { $ProjectRoot = Join-Path $PSScriptRoot '..' }
$repo = (Resolve-Path -LiteralPath $ProjectRoot).Path
$isWindowsHost = [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT
if ($Operational) {
    if ($Start -ge $End -or -not $OutputPath) { throw 'Specify a valid Start, End and OutputPath.' }
    $platform = if ($isWindowsHost) { 'Windows' } else { 'Ubuntu' }
    $collection = Join-Path $repo 'src/Forensics/Collection.psm1'
    Import-Module $collection -Force
    $output = [IO.Directory]::CreateDirectory($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)).FullName
    $startUtc = $Start.ToUniversalTime()
    $endUtc = $End.ToUniversalTime()
    $range = if ($isWindowsHost) {
        [pscustomobject]@{ Start = $startUtc.ToLocalTime(); End = $endUtc.ToLocalTime() }
    }
    else { [pscustomobject]@{ Start = $startUtc; End = $endUtc } }
    $segments = @(
        @{ Name = 'File artifacts'; Start = '$artifactCount = 0'; End = 'Save-CaseHarvestSteps $history $metadata $stepStart -Method ''Cópia de arquivos''' }
        @{ Name = 'Browser reading'; Start = '$visits = @()'; End = '$metadata.BrowserVisitCount = ' }
        @{ Name = 'Browser export'; Start = '$metadata.BrowserVisitCount = '; End = 'Save-CaseHarvestSteps $history $metadata $stepStart -Method ''SQLite''' }
        @{ Name = 'Log coverage'; Start = '$coverageStart = '; End = 'Save-CaseHarvestSteps $history $metadata $coverageStart ' }
        @{ Name = 'Password change audit'; Start = '$audit = Get-PasswordChangeAudit'; End = 'Save-CaseHarvestSteps $history $metadata $stepStart -Method ''Correlação de eventos'' -TimeCriterion' }
        @{ Name = 'Consolidated export'; Start = '$metadata.EventCount = $ordered.Count'; End = 'Save-CaseHarvestSteps $history $metadata $stepStart -Method ''Consolidação de eventos''' }
        @{ Name = 'Indicators'; Start = '$indicators = @(foreach'; End = '$metadata.Status = ''Concluído''' }
        @{ Name = 'Package hashes'; Start = '$hashes = foreach'; End = '[IO.File]::Move($hashTempPath,$hashPath)' }
    )
    $frequency = [Diagnostics.Stopwatch]::Frequency
    $breakpoints = [Collections.Generic.List[object]]::new()
    $timestamps = @{}
    try {
        foreach ($segment in $segments) {
            foreach ($side in 'Start','End') {
                $anchor = $segment[$side]
                if ($timestamps.ContainsKey($anchor)) { continue }
                $matches = @(Select-String -LiteralPath $collection -Pattern ('^\s*' + [regex]::Escape($anchor)))
                if ($matches.Count -ne 1) { throw "Expected one timing point for '$anchor', found $($matches.Count)." }
                $timestamps[$anchor] = [Collections.Generic.List[long]]::new()
                $action = { $timestamps[$anchor].Add([Diagnostics.Stopwatch]::GetTimestamp()) }.GetNewClosure()
                $breakpoints.Add((Set-PSBreakpoint -Script $collection -Line $matches[0].LineNumber -Action $action))
            }
        }
        $samples = @(for ($run = 1; $run -le $Runs; $run++) {
            foreach ($points in $timestamps.Values) { $points.Clear() }
            $timer = [Diagnostics.Stopwatch]::StartNew()
            $case = Invoke-ForensicCollection -Platform $platform -Profile Full -Depth $Depth -CaseId "BENCH-$Depth-$run" -Examiner Benchmark -Range $range -Directory $output -MaxEvents $MaxEvents -Silent
            $timer.Stop()
            $manifest = Get-Content -LiteralPath (Join-Path $case.Path '00_manifest/case.json') -Raw | ConvertFrom-Json
            $history = @(Get-Content -LiteralPath (Join-Path $case.Path $manifest.HarvestHistory) -Encoding UTF8 | ForEach-Object { ConvertFrom-Json $_ })
            $phases = @(foreach ($segment in $segments) {
                $begin = $timestamps[$segment.Start]
                $finish = $timestamps[$segment.End]
                if ($begin.Count -ne $finish.Count -or $begin.Count -gt 1) { throw "Invalid timing for '$($segment.Name)'." }
                if ($begin.Count) {
                    [pscustomobject]@{ Phase = $segment.Name; Ms = 1000 * ($finish[0] - $begin[0]) / $frequency }
                }
            })
            $historyRows = @($history | Select-Object phase,sourceKey,status,recordCount,durationMs)
            $eventDigest = (Get-FileHash -LiteralPath (Join-Path $case.Path '02_events/events.json')).Hash
            $hashCount = 0
            foreach ($line in (Get-Content -LiteralPath $case.HashFile -Encoding UTF8)) {
                $hash, $file = $line -split '  ', 2
                if ((Get-FileHash -LiteralPath (Join-Path $case.Path $file)).Hash -ne $hash) {
                    throw 'An output checksum differs from the manifest.'
                }
                $hashCount++
            }
            [pscustomobject]@{
                Run = $run; DurationMs = $timer.Elapsed.TotalMilliseconds; Status = $case.Status
                Records = $case.EventCount; PeakProcessBytes = (Get-Process -Id $PID).PeakWorkingSet64
                EventSha256 = $eventDigest; VerifiedFiles = $hashCount; LedgerMs = $manifest.HarvestWriteMs
                Sources = $historyRows; Phases = $phases
            }
        })
        [pscustomobject]@{
            PowerShell = $PSVersionTable.PSVersion.ToString(); Platform = $platform; Depth = $Depth; Profile = 'Full'
            StartUtc = $startUtc.ToString('o'); EndUtc = $endUtc.ToString('o'); Limit = $MaxEvents; Samples = $samples
        } | ConvertTo-Json -Depth 7
    }
    finally { foreach ($breakpoint in $breakpoints) { Remove-PSBreakpoint -Breakpoint $breakpoint } }
    return
}

if (-not $isWindowsHost -or $MaxEvents -eq 0 -or $OutputPath) {
    throw 'The controlled benchmark uses the Windows System channel and needs a positive limit. OutputPath requires Operational.'
}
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
        Limit = $MaxEvents; Formats = 'EVTX/CSV/JSON'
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
