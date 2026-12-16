Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:Utf8 = [Text.UTF8Encoding]::new($false)

function New-HarvestHistory {
    param([Parameter(Mandatory)][string]$Root)

    $rootPath = [IO.Path]::GetFullPath($Root)
    $file = Join-Path $rootPath '00_manifest/harvest-history.jsonl'
    [IO.File]::Open($file, [IO.FileMode]::CreateNew).Dispose()
    @{
        Root = $rootPath; Path = $file; RunId = [guid]::NewGuid().ToString('N'); Sequence = 0L; WriteMs = 0.0
    }
}

function Add-HarvestRecord {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$History,
        [Parameter(Mandatory)][string]$Phase,
        [Parameter(Mandatory)][string]$SourceKey,
        [string]$ChannelOrPath,
        [Parameter(Mandatory)][ValidateSet('Completa','Parcial','Vazio','Ignorado','Falhou','Cancelado')][string]$Status,
        [string]$Reason,
        [string]$Code,
        [string]$Method,
        [ValidateSet('Query','LastWriteUtc','WholeFile','Snapshot')][string]$TimeCriterion,
        [object]$Window,
        [Nullable[long]]$RecordCount,
        [string[]]$Files = @(),
        [Nullable[long]]$DurationMs,
        [string]$Validation,
        [object]$Limits
    )

    if ($Status -eq 'Completa' -and -not $Files.Count) { throw 'Verified output is required for a complete acquisition.' }
    if ($Status -ne 'Completa' -and -not $Reason) { throw 'A reason is required for this acquisition state.' }
    $timer = [Diagnostics.Stopwatch]::StartNew()

    $outputs = @(foreach ($relative in ($Files | Select-Object -Unique)) {
        if ([IO.Path]::IsPathRooted($relative) -or
            ($relative -ne '00_manifest/log-coverage.json' -and $relative -notmatch '^(?:01_volatile|02_events|03_raw|04_report)/') -or
            $relative -match '(^|[/\\])[.]{1,2}([/\\]|$)') {
            throw "Invalid evidence path: $relative"
        }
        $file = Get-Item -LiteralPath (Join-Path $History.Root $relative) -Force -ErrorAction Stop
        if ($file -isnot [IO.FileInfo] -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Evidence is not a regular file: $relative"
        }
        $handle = [IO.File]::OpenRead($file.FullName)
        try {
            $hash = (Get-FileHash -InputStream $handle -Algorithm SHA256).Hash.ToLowerInvariant()
            [ordered]@{ path = $relative; bytes = $handle.Length; sha256 = $hash }
        }
        finally { $handle.Dispose() }
    })

    $record = [ordered]@{
        seq = $History.Sequence + 1; runId = $History.RunId; utcTime = [datetime]::UtcNow.ToString('o')
        phase = $Phase; sourceKey = $SourceKey; channelOrPath = $ChannelOrPath; status = $Status
        reason = $Reason; code = $Code; method = $Method; timeCriterion = $TimeCriterion; window = $Window
        recordCount = $RecordCount; outputFiles = $outputs; durationMs = $DurationMs; validation = $Validation; limits = $Limits
    }
    $bytes = $script:Utf8.GetBytes((ConvertTo-Json -InputObject $record -Depth 8 -Compress) + "`n")
    $stream = [IO.File]::Open($History.Path, [IO.FileMode]::Append, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    try {
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush($true)
        $History.Sequence = $record.seq
    }
    finally { $stream.Dispose() }
    $History.WriteMs += $timer.Elapsed.TotalMilliseconds
}

function Read-HarvestHistory {
    param([Parameter(Mandatory)][string]$Path)

    $records = [Collections.Generic.List[object]]::new()
    $truncated = $false
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
    try {
        if ($stream.Length) {
            [void]$stream.Seek(-1, [IO.SeekOrigin]::End)
            $unterminated = $stream.ReadByte() -ne 10
            $stream.Position = 0
            $reader = [IO.StreamReader]::new($stream, $script:Utf8)
            try {
                while ($null -ne ($line = $reader.ReadLine())) {
                    if ($reader.EndOfStream -and $unterminated) { $truncated = $true; break }
                    $record = ConvertFrom-Json -InputObject $line -ErrorAction Stop
                    if ($record.seq -ne ($records.Count + 1) -or ($records.Count -and $record.runId -ne $records[0].runId)) {
                        throw 'Invalid acquisition history sequence.'
                    }
                    $records.Add($record)
                }
            }
            finally { $reader.Dispose() }
        }
    }
    finally { $stream.Dispose() }
    [pscustomobject]@{ Records = $records.ToArray(); Truncated = $truncated }
}

Export-ModuleMember -Function New-HarvestHistory, Add-HarvestRecord, Read-HarvestHistory
