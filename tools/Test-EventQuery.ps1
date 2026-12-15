[CmdletBinding()]
param(
    [switch]$Native,
    [datetime]$SystemStart = [datetime]'2026-12-07',
    [datetime]$SystemEnd = [datetime]'2026-12-14'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$eventQueryPath = Join-Path $PSScriptRoot '../src/Windows/EventQuery.psm1'
$module = Import-Module -Name $eventQueryPath -PassThru -Force
$start = [datetime]'2020-01-01'
$end = $start.AddHours(1)

& $module {
    $script:TestVisitedChannels = [Collections.Generic.List[string]]::new()
    function script:Get-WinEvent {
        [CmdletBinding()]
        param([string]$ListLog, [switch]$Force, [hashtable]$FilterHashtable, [switch]$Oldest, [int]$MaxEvents)

        if ($ListLog) {
            foreach ($name in 'EmptyBefore','First','EmptyAfter','Denied','Last') {
                $config = [pscustomobject]@{ LogName = $name; LogType = 'Operational'; IsEnabled = $true; RecordCount = 1 }
                $config | Add-Member -MemberType ScriptMethod -Name Dispose -Value {}
                $config
            }
            return
        }

        $name = $FilterHashtable.LogName
        $script:TestVisitedChannels.Add($name)
        if ($name -like 'Empty*') { Write-Error -Message 'empty fixture' -ErrorId 'NoMatchingEventsFound'; return }
        if ($name -eq 'Denied') {
            Write-Error -Exception ([UnauthorizedAccessException]::new('access denied fixture')) -ErrorId 'AccessDenied'
            return
        }
        if ($name -eq 'Cancelled') { throw [OperationCanceledException]::new('cancelled fixture') }
        if ($FilterHashtable.Id[0] -ne 123 -or $FilterHashtable.Level[0] -ne 4 -or $MaxEvents -ne 1) {
            throw 'The query changed the ID, level or event limit.'
        }
        $recordId = if ($name -eq 'Last') { 11 } else { 10 }
        $event = [pscustomobject]@{
            LogName = $name; RecordId = $recordId; TimeCreated = $FilterHashtable.StartTime.AddMinutes(1)
            Id = 123; Level = 4; ProviderName = 'fixture'; MachineName = 'fixture'; UserId = $null
        }
        $event | Add-Member -MemberType ScriptMethod -Name Dispose -Value {}
        $event
    }
}

try {
    $query = @{ Start = $start; End = $end; Id = @(123); Level = @(4); Silent = $true; Quick = $true; MaxEvents = 1 }
    $warnings = @()
    $channels = @()
    $records = @(Invoke-LogQuery @query -LogName '*' -WarningVariable warnings -ChannelResults ([ref]$channels))
    $visited = & $module { $script:TestVisitedChannels -join ',' }
    if ($visited -ne 'EmptyBefore,First,EmptyAfter,Denied,Last') { throw "Incomplete channel traversal: $visited" }
    if ($records.Count -ne 1 -or $records[0].LogName -ne 'Last' -or $records[0].RecordId -ne 11) {
        throw 'Aggregate limit or order changed.'
    }
    if ($warnings.Count -ne 1 -or $warnings[0].Message -notmatch 'Denied') { throw 'Access failure was lost or a blank query was reported as a failure.' }
    if ($channels.Count -ne 5 -or $channels[0].RecordsRead -ne 0 -or $channels[0].ErrorIds.Count -ne 0 -or
        $channels[3].ErrorIds[0] -notlike 'AccessDenied,*' -or $channels[4].RecordsRead -ne 1) {
        throw 'Coverage does not distinguish empty, unavailable and successful channels.'
    }

    $available = [pscustomobject]@{ Available = $true; Oldest = $false }
    $empty = @(Invoke-LogQuery @query -LogName 'EmptyBefore' -ChannelStatus $available)
    if ($empty.Count) { throw 'An empty source did not return an empty result.' }

    try {
        Invoke-LogQuery @query -LogName 'Denied' -ChannelStatus $available
        throw 'Access denial in an individual source became a success.'
    }
    catch [InvalidOperationException] {
        if ($_.Exception.InnerException -isnot [UnauthorizedAccessException]) { throw }
    }

    try {
        Invoke-LogQuery @query -LogName 'Cancelled' -ChannelStatus $available
        throw 'Cancellation was lost.'
    }
    catch [OperationCanceledException] {}

    "OK EventQuery on PowerShell $($PSVersionTable.PSVersion)"
}
finally {
    Remove-Module -ModuleInfo $module
}

$extractionPath = Join-Path $PSScriptRoot '../src/Windows/Extraction.psm1'
$extraction = Import-Module -Name $extractionPath -PassThru -Force
try {
    & $extraction {
        function script:Write-ToolLog {}
        function script:Invoke-LogQuery {
            [CmdletBinding()]
            param($LogName, $Start, $End, $MaxEvents, $Silent, $SkipDetails, $Quick, [ref]$ChannelResults)
            if ($LogName -ne 'Empty') { Write-Warning 'Coverage warning' -WarningAction SilentlyContinue }
            $ChannelResults.Value = if ($LogName -ne 'Denied') {
                @([pscustomobject]@{ Source = $LogName; Status = ('Sem resultados'); RecordsRead = 0; ErrorIds = @() })
            }
            else { @([pscustomobject]@{ Source = $LogName; Status = 'Falhou'; RecordsRead = 0; ErrorIds = @('AccessDenied') }) }
        }
    }
    $sources = @(
        @{ Key = 'Empty'; Nome = 'Empty'; LogName = 'Empty' }
        @{ Key = 'Mixed'; Nome = 'Mixed'; LogName = '*' }
        @{ Key = 'Denied'; Nome = 'Denied'; LogName = 'Denied' }
    )
    $result = Invoke-WindowsLogExport -Sources $sources -Range @{ Start = $start; End = $end } -Directory . -Format txt -LogPath unused -Silent
    if (($result.ExportHistory.Status -join ',') -ne 'Sem resultados,Parcial,Falhou' -or $result.Files.Count) {
        throw 'Final history misclassified an empty or limited query.'
    }
    "OK Extraction on PowerShell $($PSVersionTable.PSVersion)"
}
finally {
    Remove-Module -ModuleInfo $extraction
}

if (-not $Native) { return }
Import-Module -Name $extractionPath

$base = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../output'))
[void][IO.Directory]::CreateDirectory($base)
$dir = Join-Path $base ('review-fixture-' + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($dir)
try {
    $range = @{ Start = $SystemStart; End = $SystemEnd }
    $source = @{ Nome='System'; Key='System'; LogName='System' }
    foreach ($format in 'txt','evtx') {
        $result = Invoke-WindowsLogExport -Sources @($source) -Range $range -Directory $dir -LogPath (Join-Path $dir 'diagnostic.log') -Format $format -MaxEvents 2 -Silent
        if ($result.Events -ne 2 -or $result.Files.Count -ne 1 -or $result.ExportHistory[0].Status -ne 'Completa') {
            throw "Format $format failed: $($result.Errors -join ' / ')"
        }
        if (-not (Test-Path -LiteralPath $result.Files[0] -PathType Leaf)) { throw "$format was not published" }
        "Native $format OK: $($result.Events) records"
    }
    Import-Module -Name $eventQueryPath -Force
    Import-Module -Name (Join-Path $PSScriptRoot '../src/Windows/EventExport.psm1')
    $reads = [Collections.Generic.List[int]]::new()
    $onRead = { param($state) $reads.Add($state.Processed) }.GetNewClosure()
    $sample = @(Invoke-LogQuery -LogName System @range -MaxEvents 3 -Silent -OnProgress $onRead | Sort-Object RecordId)
    if ($sample.Count -ne 3) { throw 'The native EVTX mismatch test needs three eligible System records.' }
    if ($reads.Count -lt 2 -or $reads[0] -ne 0 -or $reads[-1] -ne 3) {
        throw "Incorrect Full query progress: $($reads -join ',')"
    }

    $validations = [Collections.Generic.List[int]]::new()
    $onValidation = {
        param($validated,$expected)
        if ($expected -ne 3) { throw "Incorrect EVTX progress total: $expected" }
        $validations.Add($validated)
    }.GetNewClosure()
    $path = Export-LogEvent -LogName System -LogType Progress @range -Directory $dir -Format evtx -Events $sample -OnValidationProgress $onValidation
    if (-not (Test-Path -LiteralPath $path -PathType Leaf) -or
        $validations.Count -lt 2 -or $validations[0] -ne 0 -or $validations[-1] -ne 3) {
        throw "Incorrect EVTX validation progress: $($validations -join ',')"
    }
    'Native Full reading and EVTX validation progress OK'

    $before = @(Get-ChildItem -LiteralPath $dir -File -Filter '*.evtx').Count
    $rejected = $false
    try {
        $null = Export-LogEvent -LogName System -LogType Divergent @range -Directory $dir -Format evtx -Events @($sample[0],$sample[2])
    }
    catch {
        if ($_.Exception.Message -notlike '*registros mudaram*') { throw }
        $rejected = $true
    }
    if (-not $rejected -or @(Get-ChildItem -LiteralPath $dir -File -Filter '*.evtx').Count -ne $before) {
        throw 'A divergent EVTX was published.'
    }
    'Native divergent EVTX rejected'

    $cancelled = $false
    try {
        $null = Export-LogEvent -LogName System -LogType Cancelled @range -Directory $dir -Format evtx -Events $sample -OnValidationProgress {
            param($validated,$expected)
            if ($validated -eq $expected) { throw [OperationCanceledException]::new('fixture cancellation') }
        }
    }
    catch [OperationCanceledException] { $cancelled = $true }
    if (-not $cancelled -or @(Get-ChildItem -LiteralPath $dir -File -Force -Filter '*.evtx').Count -ne $before) {
        throw 'A cancelled EVTX was published or its temporary file was left behind.'
    }
    'Native EVTX cancellation cleaned up the unpublished export'

    $emptyRange = @{ Start = [datetime]'2000-01-01'; End = [datetime]'2000-01-02' }
    $source = @{ Nome='All'; Key='All'; LogName='*' }
    $result = Invoke-WindowsLogExport -Sources @($source) -Range $emptyRange -Directory $dir -LogPath (Join-Path $dir 'diagnostic.log') -Format txt -MaxEvents 1 -Silent
    if ($result.Errors.Count -or $result.Files.Count -or $result.ExportHistory[0].Channels.Count -lt 2) { throw 'All exited early.' }
    "Native empty All OK: $($result.ExportHistory[0].Channels.Count) channels, $($result.Warnings.Count) warnings, $($result.ExportHistory[0].Status) status"
}
finally {
    $resolved = (Resolve-Path -LiteralPath $dir).Path
    if ($resolved -eq $dir -and $resolved.StartsWith($base + '\review-fixture-', [StringComparison]::OrdinalIgnoreCase)) { Remove-Item -LiteralPath $resolved -Recurse -Force }
}
