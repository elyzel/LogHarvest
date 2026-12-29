[CmdletBinding(DefaultParameterSetName='Controlled')]
param(
    [Parameter(ParameterSetName='Controlled')]
    [string]$BaselineCommit = 'a8a05f1',
    [Parameter(ParameterSetName='Controlled')]
    [datetime]$SystemStart = [datetime]'2026-12-07',
    [Parameter(ParameterSetName='Controlled')]
    [datetime]$SystemEnd = [datetime]'2026-12-14',
    [Parameter(Mandatory, ParameterSetName='Operational')]
    [switch]$Operational,
    [Parameter(Mandatory, ParameterSetName='Operational')]
    [datetime]$Start,
    [Parameter(Mandatory, ParameterSetName='Operational')]
    [datetime]$End,
    [Parameter(Mandatory, ParameterSetName='Operational')]
    [string]$OutputPath,
    [Parameter(ParameterSetName='Operational')]
    [ValidateRange(1,100)][int]$Runs = 3,
    [Parameter(ParameterSetName='Operational')]
    [ValidateRange(0,2147483647)][int]$MaxEvents = 0
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
if ($Operational) {
    if ($Start -ge $End) { throw 'Start must precede End.' }
    $startUtc = $Start.ToUniversalTime()
    $endUtc = $End.ToUniversalTime()
    $output = [IO.Directory]::CreateDirectory($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)).FullName
    $isWindowsHost = [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT
    $range = if ($isWindowsHost) {
        # Get-WinEvent expects local wall-clock values, as supplied by the menu.
        [pscustomobject]@{ Start = $startUtc.ToLocalTime(); End = $endUtc.ToLocalTime() }
    }
    else { [pscustomobject]@{ Start = $startUtc; End = $endUtc } }
    if ($isWindowsHost) {
        $extract = Join-Path $repo 'src/Windows/Extraction.psm1'
        $queryModule = Join-Path $repo 'src/Windows/EventQuery.psm1'
        $catalog = (Import-PowerShellDataFile (Join-Path $repo 'config/LogCatalog.psd1')).Logs
        $selected = @($catalog | Where-Object Key -in 'System','Application')
        $all = @($catalog | Where-Object Key -eq 'All')
        $modes = @(
            @{ Mode = 'Quick'; Sources = $selected; Quick = $true }
            @{ Mode = 'Specific'; Sources = $selected; Quick = $false }
            @{ Mode = 'Complete'; Sources = $all; Quick = $false }
        )
        $markers = @(
            @{ File = $queryModule; Anchor = '$channels = [Collections.'; Key = 'DiscoveryStart' }
            @{ File = $queryModule; Anchor = '$events = [Collections.'; Key = 'DiscoveryEnd' }
            @{ File = $queryModule; Anchor = '$readErrors = @()'; Key = 'ReadStart' }
            @{ File = $queryModule; Anchor = '$channelErrors = '; Key = 'ReadEnd' }
            @{ File = $queryModule; Anchor = '$events | Sort-Object'; Key = 'SortStart' }
            @{ File = $extract; Anchor = '$events = @(Invoke-LogQuery'; Key = 'QueryStart' }
            @{ File = $queryModule; Anchor = 'if ($ChannelResults) { $ChannelResults.Value'; Key = 'QueryEnd' }
            @{ File = $extract; Anchor = '$file = Export-LogEvent'; Key = 'ExportStart' }
            @{ File = $extract; Anchor = '$files.Add($file)'; Key = 'ExportEnd' }
        )
    }
    else {
        if ($MaxEvents -ne 0) { throw 'Ubuntu extraction does not accept a limit. Use MaxEvents 0 for a shared comparison.' }
        $extract = Join-Path $repo 'src/Forensics/UbuntuExtraction.psm1'
        $selected = (Import-PowerShellDataFile (Join-Path $repo 'config/Forensic.Ubuntu.psd1')).Sources
        $all = @(@{ Key = 'All'; Matches = @(); Files = @($selected | ForEach-Object Files | Select-Object -Unique) })
        $modes = @(@{ Mode = 'Specific'; Sources = $selected }, @{ Mode = 'Complete'; Sources = $all })
        $markers = @(
            @{ File = $extract; Anchor = '$events = @(Get-UbuntuForensicEvent'; Key = 'QueryStart' }
            @{ File = $extract; Anchor = '$count = $events.Count'; Key = 'QueryEnd' }
            @{ File = $extract; Anchor = '[void][IO.Directory]::CreateDirectory'; Key = 'ExportStart' }
            @{ File = $extract; Anchor = '$files = @($path)'; Key = 'ExportEnd' }
        )
    }
    Import-Module $extract -Force

    $breakpoints = [Collections.Generic.List[object]]::new()
    $timestamps = @{}
    try {
        foreach ($marker in $markers) {
            $key = $marker.Key
            $anchor = $marker.Anchor
            $matches = @(Select-String -LiteralPath $marker.File -Pattern ('^\s*' + [regex]::Escape($anchor)))
            if ($matches.Count -ne 1) { throw "Expected one timing point for $key, found $($matches.Count)." }
            $timestamps[$key] = [Collections.Generic.List[long]]::new()
            $action = { $timestamps[$key].Add([Diagnostics.Stopwatch]::GetTimestamp()) }.GetNewClosure()
            $breakpoints.Add((Set-PSBreakpoint -Script $marker.File -Line $matches[0].LineNumber -Action $action))
        }
        $frequency = [Diagnostics.Stopwatch]::Frequency
        $samples = @(for ($run = 1; $run -le $Runs; $run++) {
            foreach ($mode in $modes) {
                foreach ($points in $timestamps.Values) { $points.Clear() }
                $directory = [IO.Directory]::CreateDirectory((Join-Path $output "$($mode.Mode)-$run-$([guid]::NewGuid().ToString('N'))")).FullName
                $settings = @{ Range = $range; Directory = $directory; Format = 'csv'; Sources = $mode.Sources }
                $timer = [Diagnostics.Stopwatch]::StartNew()
                if ($isWindowsHost) {
                    $result = Invoke-WindowsLogExport @settings -MaxEvents $MaxEvents -Quick:$mode.Quick -Silent -LogPath (Join-Path $directory 'export.log')
                    $history = @($result.ExportHistory)
                }
                else { $history = @(Invoke-UbuntuLogExtraction @settings) }
                $timer.Stop()
                if ($timestamps.QueryStart.Count -ne $history.Count -or $timestamps.QueryEnd.Count -ne $history.Count) {
                    throw "Query timing is incomplete for $($mode.Mode), run $run."
                }
                $channels = @(if ($isWindowsHost) { $history | ForEach-Object Channels })
                if ($isWindowsHost -and ($timestamps.ReadStart.Count -ne $channels.Count -or $timestamps.ReadEnd.Count -ne $channels.Count)) {
                    throw "Channel timing does not match the export history for $($mode.Mode), run $run."
                }
                $exportIndex = 0
                $phases = @(for ($i = 0; $i -lt $history.Count; $i++) {
                    $entry = $history[$i]
                    [pscustomobject]@{ Phase = 'Query'; Source = $entry.Source; Ms = 1000 * ($timestamps.QueryEnd[$i] - $timestamps.QueryStart[$i]) / $frequency }
                    if ($isWindowsHost) {
                        [pscustomobject]@{ Phase = 'Channel discovery'; Source = $entry.Source; Ms = 1000 * ($timestamps.DiscoveryEnd[$i] - $timestamps.DiscoveryStart[$i]) / $frequency }
                        [pscustomobject]@{ Phase = 'Final sort'; Source = $entry.Source; Ms = 1000 * ($timestamps.QueryEnd[$i] - $timestamps.SortStart[$i]) / $frequency }
                    }
                    if ($entry.Files.Count) {
                        [pscustomobject]@{ Phase = 'CSV write'; Source = $entry.Source; Ms = 1000 * ($timestamps.ExportEnd[$exportIndex] - $timestamps.ExportStart[$exportIndex]) / $frequency }
                        $exportIndex++
                    }
                })
                if ($exportIndex -ne $timestamps.ExportStart.Count -or $exportIndex -ne $timestamps.ExportEnd.Count) {
                    throw "CSV timing does not match publication for $($mode.Mode), run $run."
                }
                $reads = @(for ($i = 0; $i -lt $channels.Count; $i++) {
                    $channel = $channels[$i]
                    [pscustomobject]@{ Source = $channel.Source; Status = $channel.Status; Records = $channel.RecordsRead
                        Ms = 1000 * ($timestamps.ReadEnd[$i] - $timestamps.ReadStart[$i]) / $frequency }
                })
                $files = @($history | ForEach-Object Files)
                $rows = 0
                foreach ($file in $files) { $rows += @(Import-Csv -LiteralPath $file).Count }
                [pscustomobject]@{
                    Mode = $mode.Mode; Run = $run; DurationMs = $timer.Elapsed.TotalMilliseconds
                    Records = $rows; PeakProcessBytes = (Get-Process -Id $PID).PeakWorkingSet64
                    Sources = @($history | Select-Object Source,Status); Phases = $phases; Reads = $reads
                    OutputSha256 = @($files | ForEach-Object { (Get-FileHash -LiteralPath $_).Hash })
                }
            }
        })
        [pscustomobject]@{
            PowerShell = $PSVersionTable.PSVersion.ToString(); Platform = if ($isWindowsHost) { 'Windows' } else { 'Ubuntu' }
            StartUtc = $startUtc.ToString('o'); EndUtc = $endUtc.ToString('o'); Limit = $MaxEvents; Format = 'CSV'; Samples = $samples
        } | ConvertTo-Json -Depth 8
    }
    finally { foreach ($breakpoint in $breakpoints) { Remove-PSBreakpoint -Breakpoint $breakpoint } }
    return
}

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
