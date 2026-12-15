$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$source = Join-Path $PSScriptRoot '../src/Forensics'
Import-Module (Join-Path $source 'HarvestHistory.psm1')
$caseModule = Import-Module (Join-Path $source 'CaseArtifacts.psm1') -PassThru
$parent = [IO.Path]::GetTempPath()
$root = Join-Path $parent ('logharvest-history-test-' + [guid]::NewGuid().ToString('N'))
try {
    foreach ($folder in '00_manifest','01_volatile') { [void][IO.Directory]::CreateDirectory((Join-Path $root $folder)) }
    $ledger = New-HarvestHistory -Root $root
    $eventFile = '01_volatile/fixture.json'
    $path = Join-Path $root $eventFile
    $publication = @{ History = $ledger; Phase = 'Tier 0'; SourceKey = 'fixture'; Status = 'Completa'; Files = @($eventFile) }
    $rejected = $false
    try { Add-HarvestRecord @publication }
    catch { $rejected = $true }
    if (-not $rejected -or (Get-Item -LiteralPath $ledger.Path).Length) { throw 'An unpublished file was recorded.' }
    Write-CaseJson -Path $path -Value @{ Value = 'baseline' }
    Write-CaseJson -Path $path -Value @{ Value = 'updated' }
    Add-HarvestRecord @publication
    Add-HarvestRecord -History $ledger -Phase 'Tier 1' -SourceKey 'empty' -Status Vazio -Reason 'No matching events.' -RecordCount 0

    $snapshot = Read-HarvestHistory $ledger.Path
    if (($snapshot.Records.seq -join ',') -ne '1,2' -or $snapshot.Truncated -or $snapshot.Records[1].recordCount -ne 0 -or
        (Get-FileHash -LiteralPath $path).Hash -ne $snapshot.Records[0].outputFiles[0].sha256) {
        throw 'The flushed history, sequence or hashes are incorrect.'
    }
    [IO.File]::AppendAllText($ledger.Path, '{"seq":3')
    $snapshot = Read-HarvestHistory $ledger.Path
    if (-not $snapshot.Truncated -or $snapshot.Records.Count -ne 2) { throw 'A torn tail invalidated earlier entries.' }
    [IO.File]::AppendAllText($ledger.Path, "`n")
    $rejected = $false
    try { $null = Read-HarvestHistory $ledger.Path }
    catch { $rejected = $true }
    if (-not $rejected) { throw 'A corrupt complete line was silently accepted.' }

    & $caseModule { function script:Publish-CaseFile { throw [IO.IOException]::new('Simulated publish failure') } }
    $rejected = $false
    try { Write-CaseJson -Path $path -Value @{ Value = 'unpublished' } }
    catch [IO.IOException] { $rejected = $true }
    $current = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
    if (-not $rejected -or $current.Value -ne 'updated' -or
        @(Get-ChildItem -LiteralPath (Join-Path $root '01_volatile') -Filter '*.tmp').Count) {
        throw 'An I/O failure changed the published JSON or left a temporary file.'
    }
    $childRoot = Join-Path $root 'child'
    $worker = Join-Path $root 'worker.ps1'
    [IO.File]::WriteAllText($worker, @'
param($Source, $Root)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $Source 'HarvestHistory.psm1')
foreach ($folder in '00_manifest','01_volatile') { [void][IO.Directory]::CreateDirectory((Join-Path $Root $folder)) }
$history = New-HarvestHistory $Root
$file = '01_volatile/fixture.txt'
[IO.File]::WriteAllText((Join-Path $Root $file), 'durable evidence')
Add-HarvestRecord -History $history -Phase 'Tier 0' -SourceKey 'worker' -Status Completa -Files $file
[IO.File]::WriteAllText((Join-Path $Root 'ready'), 'ready')
[Threading.Thread]::Sleep([Threading.Timeout]::Infinite)
'@)
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = (Get-Process -Id $PID).Path
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.Arguments = '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" "{1}" "{2}"' -f $worker,$source,$childRoot
    $child = [Diagnostics.Process]::Start($info)
    try {
        $deadline = [datetime]::UtcNow.AddSeconds(15)
        while (-not [IO.File]::Exists((Join-Path $childRoot 'ready'))) {
            if ($child.HasExited -or [datetime]::UtcNow -gt $deadline) { throw 'Worker failed to publish the fixture.' }
            Start-Sleep -Milliseconds 100
        }
        $child.Kill()
        $child.WaitForExit()
        $interrupted = Read-HarvestHistory (Join-Path $childRoot '00_manifest/harvest-history.jsonl')
        $file = $interrupted.Records[0].outputFiles[0]
        if ($interrupted.Records.Count -ne 1 -or (Get-FileHash -LiteralPath (Join-Path $childRoot $file.path)).Hash -ne $file.sha256) {
            throw 'The published record or its evidence was lost after forced termination.'
        }
    }
    finally {
        if (-not $child.HasExited) { $child.Kill(); $child.WaitForExit() }
        $child.Dispose()
    }
    "OK durable history, torn tail and atomic publication on PowerShell $($PSVersionTable.PSVersion)"
}
finally {
    Remove-Module -ModuleInfo $caseModule
    $resolved = (Resolve-Path -LiteralPath $root).Path
    if ($resolved -eq $root -and $resolved.StartsWith((Join-Path $parent 'logharvest-history-test-'), [StringComparison]::OrdinalIgnoreCase)) {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
