$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw 'This test exercises the Windows SQLite library.'
}

# The executable builds the synthetic fixture and provides a comparison result.
$sqlite = (Get-Command sqlite3 -CommandType Application | Select-Object -First 1).Source
$module = Import-Module (Join-Path $PSScriptRoot '../src/Forensics/BrowserHistory.psm1') -Force -PassThru
$temporary = [IO.Path]::GetTempPath()
$directory = Join-Path $temporary ("logharvest-test-$([char]0x00E7)-" + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($directory)
$originalPath = $env:PATH
try {
    $database = Join-Path $directory 'History'
    $epoch = [datetime]::new(1601, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)
    $start = [datetime]::new(2025, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)
    $range = [pscustomobject]@{ Start = $start; End = $start.AddMinutes(4) }
    $time = [long](($start.Ticks - $epoch.Ticks) / 10)
    $fixture = @"
CREATE TABLE urls(id INTEGER, url TEXT, title TEXT);
CREATE TABLE visits(id INTEGER, url INTEGER, visit_time INTEGER);
INSERT INTO urls VALUES(1, 'https://example.test/', 'Title ' || char(231, 28450));
INSERT INTO visits VALUES(10, 1, $time - 1), (11, 1, $time), (12, 1, $time + 60000000), (13, 1, $time + 300000000);
CREATE TABLE downloads(id INTEGER, start_time INTEGER, end_time INTEGER, target_path TEXT, received_bytes INTEGER, total_bytes INTEGER, state INTEGER);
CREATE TABLE downloads_url_chains(id INTEGER, chain_index INTEGER, url TEXT);
INSERT INTO downloads VALUES(20, $time, $time + 60000000, 'sample.txt', 42, 42, 1);
INSERT INTO downloads_url_chains VALUES(20, 0, 'https://example.test/start'), (20, 1, 'https://example.test/end');
CREATE TABLE keyword_search_terms(url_id INTEGER, term TEXT);
INSERT INTO keyword_search_terms VALUES(1, 'test');
"@
    $fixture | & $sqlite -batch -bail ([uri]$database).AbsoluteUri
    if ($LASTEXITCODE) { throw 'Could not create the synthetic database.' }
    $before = (Get-FileHash -LiteralPath $database).Hash

    & $module {
        param($Path)
        $script:FixtureDatabase = $Path
        function script:Get-HistoryDatabase {
            [CmdletBinding()]
            param($Platform, $Browsers)
            foreach ($browser in 'Chrome', 'Edge') {
                [pscustomobject]@{ Browser = $browser; Engine = 'Chromium'; Profile = 'Default'
                    UserProfile = 'fixture'; Database = $script:FixtureDatabase }
            }
        }
    } $database
    $expected = Get-ForensicBrowserHistory -Platform Windows -Range $range -MaxEvents 1
    if ($expected.Visits.Count -ne 2 -or $expected.Downloads.Count -ne 2 -or $expected.Context.Count -ne 2) {
        throw "The SQLite CLI baseline did not produce the expected rows: $($expected.Steps | ConvertTo-Json -Compress)"
    }

    $env:PATH = [Environment]::SystemDirectory
    if (Get-Command sqlite3 -CommandType Application -ErrorAction SilentlyContinue) { throw 'sqlite3 is still on PATH.' }
    $actual = Get-ForensicBrowserHistory -Platform Windows -Range $range -MaxEvents 1
    foreach ($property in 'Visits', 'Downloads', 'Context') {
        $expectedRows = ConvertTo-Json -InputObject $expected.$property -Depth 6 -Compress
        $actualRows = ConvertTo-Json -InputObject $actual.$property -Depth 6 -Compress
        if ($actualRows -cne $expectedRows) {
            throw "$property differs from the SQLite CLI: $($actual.Steps | ConvertTo-Json -Compress)"
        }
    }
    if (($actual.Visits.VisitId -join ',') -ne '12,12' -or $actual.Visits[0].Title -cne "Title $([char]231)$([char]28450)") {
        throw 'The visit limit, period or Unicode text was not preserved.'
    }
    if ((Get-FileHash -LiteralPath $database).Hash -ne $before) { throw 'The browser database was modified.' }
    "OK Chrome and Edge without sqlite3 on PATH, PowerShell $($PSVersionTable.PSVersion)"

    # Keep a committed value in WAL and hold SQLite's exclusive lock.
    $env:PATH = $originalPath
    $processInfo = [Diagnostics.ProcessStartInfo]::new()
    $processInfo.FileName = $sqlite
    $processInfo.Arguments = '-batch -bail "' + ([uri]$database).AbsoluteUri + '"'
    $processInfo.UseShellExecute = $false
    $processInfo.RedirectStandardInput = $true
    $processInfo.RedirectStandardOutput = $true
    $processInfo.RedirectStandardError = $true
    $writer = [Diagnostics.Process]::Start($processInfo)
    try {
        $writer.StandardInput.WriteLine("PRAGMA locking_mode=EXCLUSIVE; PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; UPDATE urls SET title=title||' WAL'; SELECT 'ready';")
        $writer.StandardInput.Flush()
        foreach ($expectedLine in 'exclusive','wal','0','ready') {
            $line = $writer.StandardOutput.ReadLineAsync()
            if (-not $line.Wait(5000) -or $line.Result -ne $expectedLine) { throw "Could not start WAL fixture: $expectedLine" }
        }
        foreach ($useCli in $true,$false) {
            $env:PATH = if ($useCli) { $originalPath } else { [Environment]::SystemDirectory }
            $locked = Get-ForensicBrowserHistory -Platform Windows -Range $range -MaxEvents 1
            $diagnostics = @($locked.Steps | Where-Object Detail -like '*verificada*')
            if ($locked.Visits.Count -ne 2 -or $locked.Visits[0].Title -notlike '* WAL' -or
                $locked.Downloads.Count -ne 2 -or $locked.Context.Count -ne 2 -or $diagnostics.Count -ne 6) {
                throw "The locked database was not recovered (CLI: $useCli, copy steps: $($diagnostics.Count)): $($locked.Steps | ConvertTo-Json -Compress)"
            }
        }
        "OK locked browser database with committed WAL data, PowerShell $($PSVersionTable.PSVersion)"
    }
    finally {
        $writer.StandardInput.Close()
        if (-not $writer.WaitForExit(5000)) { $writer.Kill(); $writer.WaitForExit() }
        $writer.Dispose()
        $env:PATH = $originalPath
    }
}
finally {
    $env:PATH = $originalPath
    Remove-Module -ModuleInfo $module
    $resolved = (Resolve-Path -LiteralPath $directory).Path
    $expectedPrefix = [IO.Path]::Combine($temporary, 'logharvest-test-')
    if ($resolved -eq $directory -and $resolved.StartsWith($expectedPrefix, [StringComparison]::OrdinalIgnoreCase)) {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
