$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$module = Import-Module (Join-Path $PSScriptRoot '../src/Forensics/FileArtifacts.psm1') -PassThru -Force
$temporary = [IO.Path]::GetTempPath()
$directory = Join-Path $temporary ('logharvest-activity-test-' + [guid]::NewGuid().ToString('N'))
$source = Join-Path $directory 'source'
$target = Join-Path $directory 'out'
try {
    $stable = Join-Path $source 'stable'
    $orphan = Join-Path $source 'orphan'
    $unstable = Join-Path $source 'unstable'
    foreach ($folder in $stable, $orphan, $unstable, $target) { [void][IO.Directory]::CreateDirectory($folder) }
    foreach ($name in 'ActivitiesCache.db','ActivitiesCache.db-wal','ActivitiesCache.db-shm') {
        [IO.File]::WriteAllText((Join-Path $stable $name), "fixture: $name")
    }
    [IO.File]::WriteAllText((Join-Path $orphan 'ActivitiesCache.db-wal'), 'orphan WAL')
    [IO.File]::WriteAllText((Join-Path $unstable 'ActivitiesCache.db'), 'unstable database')
    $changingWal = Join-Path $unstable 'ActivitiesCache.db-wal'
    [IO.File]::WriteAllText($changingWal, 'WAL')
    & $module {
        param($Source)
        $script:ActivityFixture = $Source
        function script:Get-ForensicArtifactSource {
            [CmdletBinding()]
            param($Platform,$Profile)
            @{ Key='windows-activity'; Path=$script:ActivityFixture; Pattern='ActivitiesCache.db*'; Depth=1; Filter='Snapshot' }
        }
    } $source
    $snapshotModule = & $module { Get-Module SqliteSnapshot }
    & $snapshotModule {
        param($ChangingWal)
        $script:FixtureWal = $ChangingWal
        $script:FixtureHash = (Get-Command Get-SqliteSnapshotHash).ScriptBlock
        function script:Get-SqliteSnapshotHash {
            param([string]$Path)
            if ($Path -eq $script:FixtureWal) { [IO.File]::AppendAllText($Path, '+') }
            & $script:FixtureHash $Path
        }
    } $changingWal
    $range = [pscustomobject]@{ Start=(Get-Date).AddDays(-1); End=Get-Date }
    $result = Export-ForensicFileArtifacts -Platform Windows -Profile Full -Range $range -Directory $target
    if ($result.Files.Count -ne 3 -or @($result.Steps | Where-Object Detail -like '*orphan*').Count -ne 1) {
        throw "The incomplete Activity Cache group was published or the stable one was lost: $($result.Steps | ConvertTo-Json -Compress)"
    }
    if (@($result.Steps | Where-Object Detail -like '*unstable*').Count -ne 1 -or
        [IO.File]::ReadAllText($changingWal) -ne 'WAL++++') {
        throw 'The changing WAL was not retried once and discarded as a group.'
    }
    $folders = @($result.Files | ForEach-Object { Split-Path -Parent $_.File } | Select-Object -Unique)
    if ($folders.Count -ne 1) { throw 'The database and its sidecars are not in the same directory.' }
    foreach ($file in $result.Files) {
        $copy = Join-Path $target $file.File
        if ([IO.Path]::GetFileName($copy) -cne [IO.Path]::GetFileName($file.SourcePath) -or
            (Get-FileHash -LiteralPath $copy).Hash -ne (Get-FileHash -LiteralPath $file.SourcePath).Hash) {
            throw 'A published Activity Cache file does not match its source.'
        }
    }
    if (Get-ChildItem -LiteralPath $target -Recurse -Directory -Force -Filter '.sqlite-*') { throw 'A temporary group was left behind.' }
    "OK Activity Cache group integrity and omission of an incomplete group, PowerShell $($PSVersionTable.PSVersion)"
}
finally {
    Remove-Module -ModuleInfo $module
    $resolved = (Resolve-Path -LiteralPath $directory).Path
    $expectedPrefix = [IO.Path]::Combine($temporary, 'logharvest-activity-test-')
    if ($resolved -eq $directory -and $resolved.StartsWith($expectedPrefix, [StringComparison]::OrdinalIgnoreCase)) {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
